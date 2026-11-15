#!/usr/bin/env python3
"""Local private settings init/render, plus one-click Compose build/up/down.

Direct actions (init/render/build/up/down/logs/logs-follow/status/diagnose) use the standard library
only. The interactive menu additionally needs requirements-menu.txt.
Nothing here rewrites host configuration; the deploy actions only drive the
single service declared in compose.yml.
"""

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from client_build import build_clients

from service import Invalid, atomic_write, encode, load_settings, device_settings

ROOT = Path(__file__).resolve().parent
PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")
LOG_LEVEL_KEY = "SINGBOX_LOG_LEVEL"
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
DEPLOY_ACTIONS = ("build", "up", "down", "logs", "logs-follow", "status", "diagnose")

# Static error identifiers mapped to actionable English, so the menu never
# shows a bare code and never echoes user-supplied values.
ERROR_HELP = {
    "subscriptions_list": "subscriptions must contain 1-32 source objects",
    "subscription_source": "each source needs url; name/user_agent/fetch_method/rename_rules are optional",
    "subscription_source_conflict": "use subscriptions OR legacy subscription_url, not both",
    "subscription_source_name": "source names must be unique, with 1-64 ASCII letters, digits, underscores or hyphens",
    "subscription_fetch_method": "fetch_method must be curl or urllib",
    "subscription_fetch_failed": "subscription fetch failed; check access and the per-source user_agent",
    "all_subscriptions_failed": "no subscription produced nodes; the previous publication is retained",
    "rename_rules": "rename_rules must be a list of at most 100 rules",
    "rename_rule": "each rename rule needs pattern/replacement; capture_defaults is optional",
    "rename_pattern": "rename pattern must be a valid regex of 1-1024 characters",
    "rename_replacement": "use capture references $1, $2, ..., $index and escaped $$ in replacement",
    "rename_capture_defaults": "capture_defaults maps existing capture numbers to literal strings",
    "rename_capture": "a replacement refers to a capture group absent from its pattern",
    "renamed_node_tag": "renamed tags must be nonempty, at most 512 characters and contain no control characters",
    "invalid_probe_interval_seconds": "probe_interval_seconds must be an integer between 30 and 86400",
    "unfilled_template": "settings.json still contains <PLACEHOLDER> values",
    "api_key_format": "api_key must be 32-128 URL-safe characters: A-Z a-z 0-9 _ -",
    "settings_owner_permissions": "private-config/settings.json must be owned by you, mode 0600",
    "settings_fields": "settings.json has missing or unexpected top-level keys",
    "invalid_public_base_url": "public_base_url must be an HTTPS origin with an optional plain path prefix, and no query or fragment",
    "devices_list": "devices must contain 1-64 device objects",
    "device_fields": "each client needs id/api_key and services when a catalog is present; mode/ingress/wireguard are optional",
    "services_object": "services must be a named capability catalog",
    "service_type": "service type must be proxy, singapore, dns, direct or wireguard",
    "service_fields": "direct/singapore require rules; dns requires hosts; proxy/wireguard only take type",
    "client_services": "client services must reference distinct names in the service catalog",
    "duplicate_service_type": "select at most one service of each type per client",
    "composition_legacy_conflict": "move shared direct/singapore/dns_hosts into named services before enabling composition",
    "wireguard_service_config": "select a wireguard service and provide client wireguard credentials together",
    "client_ingress": "ingress must be mixed, tun or both, independently of WireGuard",
    "mode_requires_proxy": "blacklist/whitelist require the proxy capability; otherwise use global",
    "subscription_update_policy": "update_policy must be poll or startup",
    "subscription_interval": "interval_seconds must be an integer between 30 and 86400",
    "startup_interval_conflict": "a startup source has no polling interval; remove interval_seconds",
    "wireguard_not_configured": "this device has no WireGuard; use a proxyonly config URL",
    "device_id": "device id must be unique and use 1-64 URL-safe characters",
    "shared_settings": "shared must contain exactly the server-wide settings",
    "duplicate_api_key": "each device needs a distinct api_key",
    "duplicate_wireguard_address": "each device needs a distinct WireGuard address",
    "duplicate_wireguard_private_key": "each device needs a distinct WireGuard private key",
    "rule_fields": "direct/singapore need ip_cidr, domain and domain_suffix; domain_regex is optional",
    "dns_hosts_object": "shared.dns_hosts must be an object with at most 10000 exact domains",
    "dns_hosts_domain": "dns_hosts keys must be plain domains (ASCII or punycode), not URLs, IPs or wildcards",
    "dns_hosts_duplicate": "dns_hosts has duplicate domains after case and trailing-dot normalization",
    "dns_hosts_addresses": "each dns_hosts value must be a list of 1-64 IP address strings",
    "dns_hosts_ip": "dns_hosts addresses must be IPv4 or IPv6 literals without CIDR, port or zone suffix",
    "manual_nodes_list": "manual_nodes must be a list of at most 200 URI strings",
    "manual_node_entry": "each manual_nodes entry must be one single-line URI string",
    "manual_node_scheme": "manual_nodes entry scheme must be one of vmess/vless/trojan/hysteria2/hysteria/tuic/anytls/ss/socks/http",
    "manual_node_rejected": "the local converter dropped a manual_nodes entry; check that link",
    "singapore_unavailable": "no usable Singapore node: fix the subscription or the sg_pattern",
    "candidate_limit": "more total nodes than max_candidates; raise the limit (max 5000) or reduce subscriptions",
    "ambiguous_region": "a node name matches both hk_pattern and sg_pattern; make the patterns disjoint",
    "no_nodes": "the subscription and manual_nodes produced no usable outbound",
    "unsupported_node": "the subscription contains a protocol the service will not publish",
    "rule_list": "a rule list is missing, not a list, or too long",
    "invalid_domain": "one rule entry is not a plain domain",
    "invalid_domain_regex": "one domain_regex entry is not a valid regular expression (max 1024 characters)",
    "domain_is_ip": "use ip_cidr for IP addresses, not domain/domain_suffix",
    "invalid_ip_cidr": "one ip_cidr entry is not a valid IP or CIDR",
    "subscription_https_required": "subscription_url must be a plain https:// URL without credentials",
    "wireguard_address_must_be_host_32": "wireguard.address must be a host address inside 10.77.0.0/24 (a bare IP is read as /32)",
    "wireguard_key": "wireguard private_key/peer_public_key must be 32-byte base64 keys",
    "wireguard_public_ipv6_required": "wireguard.endpoint must be a domain or a global IPv6 address (IPv4 is rejected)",
    "wireguard_mtu": "wireguard.mtu must be an integer between 1280 and 1420",
    "hy2_tls": "own_hy2.tls must be {enabled: true, server_name: ...}",
    "invalid_top_k": "top_k must be an integer between 1 and 50",
    "directory_ownership": "private directories must be owned by you and must not be symlinks",
    "render_required": "run 'render' first: runtime/settings.json and .env are missing",
    "compose_unavailable": "the maintained docker compose plugin is not installed",
    "docker_daemon_unreachable": "the Docker daemon is not reachable with or without sudo",
    "log_level": "SINGBOX_LOG_LEVEL must be DEBUG, INFO, WARNING or ERROR",
    "bootstrap_doh": "SINGBOX_BOOTSTRAP_DOH must be an https:// URL",
    "bootstrap_doh_ip": "SINGBOX_BOOTSTRAP_DOH must use an IP address: a hostname would need DNS to resolve itself",
    "unknown_action": "unknown action",
}


def explain(error):
    """Render a static error code plus fixed guidance, never raw exception text."""
    code = error if isinstance(error, str) else "operation_failed"
    help_text = ERROR_HELP.get(code)
    return code if not help_text else code + " - " + help_text


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise Invalid("directory_ownership")
    path.chmod(0o700)


def initialize(root=ROOT):
    path = root / "private-config"
    private_dir(path)
    target = path / "settings.json"
    template = (root / "templates/private-config/settings.json").read_bytes()
    # Never overwrite a user-populated file: keep the original private settings.
    with target.open("xb") as f:
        os.chmod(target, 0o600)
        f.write(template)
    return target


def render(root=ROOT):
    s = copy.deepcopy(load_settings(root / "private-config/settings.json"))
    builtin = json.loads((root / "data/direct.json").read_bytes())
    direct_rules = ([item['rules'] for item in s['services'].values() if item['type'] == 'direct']
                    if 'services' in s else [s['shared']['direct']])
    for rules in direct_rules:
        for field in builtin:
            rules[field] = sorted(set(builtin[field] + rules[field]))
    device_settings(s)
    for name in ("runtime", "state"):
        private_dir(root / name)
    # Atomic replace: the read-only bind mount always sees a complete file.
    atomic_write(root / "runtime/settings.json", encode(s))
    # Compose runs the service as the same owner as the host 0600 settings.
    atomic_write(root / ".env", f"LOCAL_UID={os.getuid()}\nLOCAL_GID={os.getgid()}\n".encode())
    return root / "runtime/settings.json"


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


def compose_prefix(root=ROOT):
    if not shutil.which('docker'):
        raise Invalid('compose_unavailable')
    docker, host = _docker_target()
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
    return docker + ['compose', '--project-directory', str(root), '-f', str(root / 'compose.yml')], elevated


def deploy(action, root=ROOT, run=subprocess.run):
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
             'status': ['ps'], 'diagnose': ['exec', '-T', 'config', 'python3', '/app/service.py', 'diagnose']}[action]
    return run(prefix + extra, env=env, cwd=root)


MENU = [
    ("Initialize private settings template", "init",
     "Create private-config/settings.json from the placeholder template? An existing file is never overwritten."),
    ("Render private runtime settings", "render",
     "Validate the private settings and refresh runtime/? No container is started."),
    ("Build service image", "build", "Build the pinned image now?"),
    ("Start service", "up", "Start the Compose service now?"),
    ("Stop service", "down", "Stop and remove the Compose service now?"),
    ("Show service logs", "logs", "Show the last 100 log lines?"),
    ("Follow service logs", "logs-follow", "Stream logs until you press Ctrl+C?"),
    ("Show service status", "status", "Show Compose service status?"),
    ("Show last refresh error detail", "diagnose",
     "Print the container's recorded tool-failure detail? It can contain node names and endpoints."),
    ("Build Linux and Windows Rust clients", "build-clients",
     "Build client binaries locally? This does not start or deploy any service."),
    ("Exit", None, None),
]


def menu():
    try:
        import questionary
        from rich.console import Console
    except ImportError:
        print("The menu needs the optional dependencies in requirements-menu.txt "
              "(install them in a virtual environment). Install requirements-menu.txt in a virtual environment.")
        return 1
    console = Console()
    while True:
        console.print("[bold]marko-interconnect-dispatcher - local operations[/bold]")
        labels = [entry[0] for entry in MENU]
        label = questionary.select("Select an action", choices=labels).ask()
        if not label or label == "Exit":
            return 0
        _, action, prompt = next(entry for entry in MENU if entry[0] == label)
        if not questionary.confirm(prompt, default=True).ask():
            continue
        try:
            if action in ("init", "render"):
                console.print(str(initialize() if action == "init" else render()))
            elif action == 'build-clients':
                platform = questionary.select("Target platform", choices=['all', 'linux', 'windows', 'native', 'Back']).ask()
                if not platform or platform == 'Back':
                    continue
                backend = questionary.select("Build backend", choices=['cargo', 'zig', 'cross', 'Back']).ask()
                if not backend or backend == 'Back':
                    continue
                install = backend != 'cross' and questionary.confirm("Install missing Rust target standard libraries with rustup?", default=True).ask()
                console.print(build_clients(ROOT, platform, backend, bool(install)))
            else:
                deploy(action)  # Compose and the service print through inherited stdio.
        except FileExistsError:
            console.print("[yellow]Private settings already exist; left untouched.[/yellow]")
        except Invalid as exc:
            console.print("[red]failed: " + explain(str(exc)) + "[/red]")
        except Exception:
            console.print("[red]failed: operation_failed - check local files, JSON syntax and permissions[/red]")


def execute_action(action):
    try:
        if action == "menu":
            return menu()
        if action == "init":
            print(initialize())
        elif action == "render":
            print(render())
        else:
            return deploy(action).returncode
    except Invalid as exc:
        print("failed: " + explain(str(exc)), file=sys.stderr)
        return 1
    except FileExistsError:
        print("failed: private settings already exist; left untouched", file=sys.stderr)
        return 1
    except Exception:
        print("failed: operation_failed - check local files, tools and permissions", file=sys.stderr)
        return 1
    return 0


def main():
    os.umask(0o077)
    try:
        import typer
        from rich.console import Console
    except ImportError:
        print("CLI dependencies are missing; use requirements-menu.txt in a virtual environment.", file=sys.stderr)
        return 1
    app = typer.Typer(help="marko-interconnect-dispatcher service and Rust client builds.",
                      no_args_is_help=False, invoke_without_command=True)

    @app.callback()
    def entry(ctx: typer.Context):
        if ctx.invoked_subcommand is None:
            raise typer.Exit(menu())

    def command_for(action):
        def command():
            raise typer.Exit(execute_action(action))
        return command

    for action in ('init', 'render', 'menu', *DEPLOY_ACTIONS):
        app.command(name=action)(command_for(action))

    @app.command('build-clients')
    def clients(platform: str = typer.Option('all', '--platform'),
                backend: str = typer.Option('cargo', '--backend'),
                install_targets: bool = typer.Option(False, '--install-targets')):
        """Build Linux/Windows/native clients without private service settings."""
        try:
            Console().print(build_clients(ROOT, platform, backend, install_targets))
        except Invalid as exc:
            Console(stderr=True).print('Build failed: ' + str(exc), markup=False)
            raise typer.Exit(1)
        except (OSError, subprocess.CalledProcessError):
            Console(stderr=True).print('Build failed: inspect Cargo/linker output; no artifact was published.')
            raise typer.Exit(1)
    app()
    return 0


if __name__ == "__main__":
    sys.exit(main())
