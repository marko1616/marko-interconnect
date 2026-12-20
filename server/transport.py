"""Dispatcher transport responsibilities."""
from .constants import CONVERTER, LIMIT, LOG
from .contracts import Invalid
from .redaction import scrub
from .validation import require
from pathlib import Path
import copy
import json
import re
import subprocess
import tempfile
import time
import urllib.request


def checked(args, timeout=30, *, private=False):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if result.returncode != 0:
        if private:
            LOG.error('subscription converter failed (exit=%d)', result.returncode)
            raise Invalid('tool_failed')
        detail = scrub((result.stderr or b'').decode('utf-8', 'replace'))[:4000]
        LOG.error('tool failed: %s | %s', ' '.join(map(str, args)), detail)
        raise Invalid('tool_failed')
    return result


def fetch(s, attempts=3, backoff=(1, 3)):
    """Subscription fetch with bounded retries: the inherited proxy path drops connections."""
    request = urllib.request.Request(s['subscription_url'], headers={'User-Agent': s['subscription_user_agent']})
    # urllib inherits standard HTTP(S)_PROXY; no subscription is handed to a third-party converter.
    last = None
    for attempt in range(1, attempts + 1):
        start = time.monotonic()
        try:
            if s.get('subscription_fetch_method', 'urllib') == 'curl':
                config = 'url = "' + s['subscription_url'].replace('\\', '\\\\').replace('"', '\\"') + '"\n'
                command = ['curl', '--disable', '--globoff', '--silent', '--fail', '--location',
                           '--proto', '=https', '--proto-redir', '=https',
                           '--max-time', '30', '--max-filesize', str(LIMIT),
                           '--write-out', '\n%{http_code}', '--config', '-']
                if s['subscription_user_agent']:
                    command += ['--user-agent', s['subscription_user_agent']]
                result = subprocess.run(command, input=config.encode(), capture_output=True, timeout=35)
                data, separator, status = result.stdout.rpartition(b'\n')
                require(bool(separator) and len(status) == 3 and status.isdigit(), 'subscription_fetch_failed')
                require(result.returncode == 0 and 200 <= int(status) < 300, 'subscription_fetch_failed')
            else:
                with urllib.request.urlopen(request, timeout=30) as r:
                    require(urllib.parse.urlsplit(r.url).scheme == 'https', 'subscription_redirect_https')
                    data = r.read(LIMIT + 1)
            require(0 < len(data) <= LIMIT, 'subscription_size')
            if attempt > 1:
                LOG.info('fetch recovered attempt=%d elapsed=%.1fs', attempt, time.monotonic() - start)
            return data
        except Exception as exc:
            if isinstance(exc, Invalid) and str(exc) != 'subscription_fetch_failed':
                raise  # Settings and payload problems do not improve on a retry.
            last = exc
            LOG.warning('fetch attempt %d/%d failed after %.1fs: %s',
                        attempt, attempts, time.monotonic() - start, type(exc).__name__)
            if attempt < attempts:
                time.sleep(backoff[min(attempt - 1, len(backoff) - 1)])
    raise last


def protocol_skips(stderr):
    """Only v1.0.4's explicit per-protocol skips are recoverable.

    Names are untrusted and may contain secrets or newlines. Never log the
    converter's diagnostics or infer success from a substring in one line.
    """
    if b'warning' not in stderr.lower():
        return 0
    lines = stderr.splitlines()
    summary = re.fullmatch(rb'generated \d+ nodes with (\d+) warnings', lines[0])
    warnings = lines[2:]
    require(summary and len(lines) >= 3 and lines[1].startswith(b'config path: ')
            and summary[1] == str(len(warnings)).encode(), 'conversion_warning')
    for line in warnings:
        require(re.fullmatch(
            rb'warning: skip .+: (?:protocol [\w.+-]+ excluded|unsupported (?:URI )?protocol [\w.+-]+)',
            line), 'conversion_warning')
    return len(warnings)


def convert(data, converter=CONVERTER):
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / 'subscription'
        output = Path(tmp) / 'nodes.json'
        source.write_bytes(data)
        result = checked([converter, str(source), '--only-nodes', '--out', str(output)], 60, private=True)
        skipped = protocol_skips(result.stderr)
        obj = json.loads(output.read_bytes())
    nodes = obj if isinstance(obj, list) else obj.get('outbounds')
    require(isinstance(nodes, list) and nodes, 'no_nodes')
    allowed = {'shadowsocks', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls', 'socks', 'http'}
    result = []
    for n in nodes:
        require(isinstance(n, dict) and n.get('type') in allowed and isinstance(n.get('tag'), str), 'unsupported_node')
        require('detour' not in n and 'domain_resolver' not in n, 'dependent_node')
        # Subscription data cannot introduce routes, resolver choices or outbound groups.
        node = copy.deepcopy(n)
        require(isinstance(node.get('server'), str) and node['server'], 'node_server')
        result.append(node)
    if skipped:
        LOG.warning('subscription protocol skips=%d converted=%d', skipped, len(result))
    return result
