"""Project docker responsibilities."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from server.contracts import Invalid
from server.settings import load_settings
from .paths import ROOT


PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")


LOG_LEVEL_KEY = "SINGBOX_LOG_LEVEL"


LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")


DEPLOY_ACTIONS = ("build", "up", "down", "logs", "logs-follow", "status", "diagnose")


def proxy_environment():
    """Only the standard proxy variables ever cross a privilege boundary."""
    env = {}
    for key in PROXY_KEYS:
        value = os.environ.get(key) or os.environ.get(key.lower())
        if value:
            env[key] = value
    return env


def log_level_environment():
    value = os.environ.get(LOG_LEVEL_KEY) or os.environ.get(LOG_LEVEL_KEY.lower())
    if not value:
        return {}
    value = value.upper()
    if value not in LOG_LEVELS:
        raise Invalid("log_level")
    return {LOG_LEVEL_KEY: value}


def _child_environment():
    env = dict(os.environ)
    env.update(proxy_environment())
    env.update(log_level_environment())
    return env


def _sudo_ready():
    """Only sudo itself owns the terminal password prompt."""
    if not shutil.which('sudo'):
        raise Invalid('sudo_missing')
    if not sys.stdin.isatty():
        result = subprocess.run(['sudo', '-n', 'true'], capture_output=True)
        if result.returncode:
            raise Invalid('sudo_terminal_required')
        return True
    if subprocess.run(['sudo', '-v']).returncode:
        raise Invalid('sudo_authentication_failed')
    return True


def _docker_target():
    """Resolve once before elevation; never switch to root's default daemon."""
    context = None
    if os.environ.get('DOCKER_CONTEXT') or not os.environ.get('DOCKER_HOST'):
        context = os.environ.get('DOCKER_CONTEXT')
        if not context:
            result = subprocess.run(['docker', 'context', 'show'], capture_output=True, text=True)
            if result.returncode:
                raise Invalid('docker_context_unavailable')
            context = result.stdout.strip()
        result = subprocess.run(['docker', 'context', 'inspect', context], capture_output=True, text=True)
        try:
            host = json.loads(result.stdout)[0]['Endpoints']['docker']['Host']
        except (ValueError, KeyError, IndexError):
            raise Invalid('docker_context_unavailable') from None
    else:
        host = os.environ['DOCKER_HOST']
    if not isinstance(host, str) or not host:
        raise Invalid('docker_context_unavailable')
    config = str(Path(os.environ.get('DOCKER_CONFIG', str(Path.home() / '.docker'))).resolve())
    return ['docker', '--config', config] + (['--context', context] if context else ['--host', host]), host


def docker_commands(root, *, local_only=False):
    """Resolve and authorize one daemon for both Engine and Compose operations."""
    if not shutil.which('docker'):
        raise Invalid('compose_unavailable')
    docker, host = _docker_target()
    if local_only and host not in ("unix:///var/run/docker.sock", "unix:///run/docker.sock"):
        raise Invalid("ipv6_local_daemon")
    env = _child_environment()
    probe = subprocess.run(docker + ['info', '--format', '{{.ServerVersion}}'],
                           capture_output=True, text=True, env=env)
    elevated = False
    if probe.returncode:
        # Stopped daemons, remote authentication and TLS errors must not trigger sudo.
        local_permission = host.startswith('unix://') and 'permission denied' in probe.stderr.lower()
        if not local_permission:
            raise Invalid('docker_daemon_unreachable')
        _sudo_ready()
        keys = sorted(set(proxy_environment()) | set(log_level_environment()) |
                      {k for k in ('DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'SINGBOX_BOOTSTRAP_DOH') if k in env})
        sudo = ['sudo', '--preserve-env=' + ','.join(keys)] if keys else ['sudo']
        docker = sudo + docker
        probe = subprocess.run(docker + ['info', '--format', '{{.ServerVersion}}'],
                               capture_output=True, text=True, env=env)
        if probe.returncode:
            raise Invalid('docker_daemon_unreachable')
        elevated = True
    if subprocess.run(docker + ['compose', 'version'], capture_output=True, env=env).returncode:
        raise Invalid('compose_unavailable')
    if subprocess.run(docker + ['compose', 'exec', '-T', '--help'], capture_output=True, env=env).returncode:
        raise Invalid('compose_exec_probe_failed')
    print('Docker mode: ' + ('sudo (same daemon)' if elevated else 'current user'), file=sys.stderr)
    compose = docker + ['compose', '--project-directory', str(root), '-f', str(root / 'compose.yml')]
    return docker, compose, elevated


def compose_prefix(root=ROOT):
    _, compose, elevated = docker_commands(root)
    return compose, elevated


def deploy(action, root=ROOT, run=subprocess.run, *, wait=0):
    if action not in DEPLOY_ACTIONS:
        raise Invalid('unknown_action')
    env = _child_environment()
    if action in ('up', 'build'):
        if not (root / 'runtime/settings.json').is_file() or not (root / '.env').is_file():
            raise Invalid('render_required')
        load_settings(root / 'runtime/settings.json')
    prefix, _ = compose_prefix(root)
    if action in ('up', 'build'):
        result = run(prefix + ['config', '--quiet'], env=env, cwd=root, capture_output=True)
        if result.returncode:
            raise Invalid('compose_configuration_invalid')
    extra = {'build': ['build'], 'up': ['up', '--detach'], 'down': ['down'],
             'logs': ['logs', '--tail', '100'], 'logs-follow': ['logs', '--follow', '--tail', '100'],
             'status': ['ps'], 'diagnose': ['exec', '-T', 'config', 'python3', '-m', 'server', 'diagnose']}[action]
    result = run(prefix + extra, env=env, cwd=root)
    if action == "status" and result.returncode == 0:
        from .health import report
        running = run(prefix + ["ps", "--status", "running", "--services", "config"],
                      env=env, cwd=root, capture_output=True, text=True)
        if running.returncode or "config" not in running.stdout.splitlines():
            print("Publisher stopped. Run bash start.sh setup.")
            return subprocess.CompletedProcess(result.args, 1)
        return subprocess.CompletedProcess(result.args, report(wait))
    return result
