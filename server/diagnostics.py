"""Dispatcher diagnostics responsibilities."""
from .constants import LOG, SETTINGS_PATH
from .contracts import Invalid
from .nodes import node_log_tag
from .settings import load_settings
from .subscriptions import subscription_sources
from .transport import fetch
import json
import os
import time


def trace_probe(node, target, result, status='-', size='-', elapsed='-', curl_exit='-'):
    LOG.debug('probe target=%s tag=%s result=%s http=%s bytes=%s ms=%s curl_exit=%s',
              target, node_log_tag(node), result, status, size, elapsed, curl_exit)


def diagnose_report(settings_path=None, fetcher=None):
    """Safe to print: no secrets, proxy values reported as set/unset only."""
    lines = []
    proxy_keys = ('HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy')
    lines.append('--- container proxy environment (values hidden) ---')
    lines.append(json.dumps({k: ('set' if os.environ.get(k) else 'unset') for k in proxy_keys}))
    lines.append('--- live subscription fetch (uses this container network) ---')
    try:
        s = load_settings(settings_path or SETTINGS_PATH)['shared']
    except Exception as exc:
        lines.append('settings unusable: ' + type(exc).__name__ + ': ' +
                     (str(exc) if isinstance(exc, Invalid) else 'load_failed'))
    else:
        for index, source in enumerate(subscription_sources(s), 1):
            if source['update_policy'] == 'startup':
                lines.append(f'source {index} skipped: startup-only policy; diagnostics never reopen this feed')
                continue
            start = time.monotonic()
            try:
                data = (fetcher or fetch)(source)
            except Exception as exc:
                # Static source index and exception class; never reflect an URL.
                lines.append(f'source {index} fetch failed: ' + type(exc).__name__)
            else:
                lines.append(f'source {index} fetch ok: bytes={len(data)} seconds={time.monotonic() - start:.1f}')
    lines.append('--- recent failures live in the container log ---')
    lines.append('docker compose logs --tail=100 config')
    return '\n'.join(lines) + '\n'
