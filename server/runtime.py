"""Dispatcher runtime responsibilities."""
from .constants import CORE, LOG, LOG_LEVELS, SETTINGS_PATH, SNAPSHOT_PATH
from .diagnostics import diagnose_report
from .http_api import handler_for
from .publisher import Publisher
from .rule_assets import RuleAssets
from pathlib import Path
from .transport import checked
from .validation import require
from http.server import ThreadingHTTPServer
import json
import logging
import os
import sys
import threading
import urllib.request


def main():
    os.umask(0o077)
    # Diagnostics go to stdout so `docker compose logs` shows them.
    level = os.environ.get('SINGBOX_LOG_LEVEL', 'INFO').upper()
    require(level in LOG_LEVELS, 'log_level')
    logging.basicConfig(stream=sys.stdout, level=LOG_LEVELS[level],
                        format='%(asctime)s %(levelname)s %(name)s %(message)s')
    if len(sys.argv) > 1 and sys.argv[1] == 'health':
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open('http://127.0.0.1:8787/healthz', timeout=3) as r:
                return 0 if json.load(r)['ready'] else 1
        except Exception:
            return 1
    if len(sys.argv) > 1 and sys.argv[1] == 'diagnose':
        sys.stdout.write(diagnose_report())
        return 0
    # Refuse a different major/minor/patch rather than validate against the wrong core.
    version = checked([CORE, 'version']).stdout.splitlines()[0].decode()
    require(version == 'sing-box version 1.14.12', 'core_version')
    LOG.info('starting: %s with %s', SETTINGS_PATH, version)
    p = Publisher(SETTINGS_PATH, SNAPSHOT_PATH,
                  rule_assets=RuleAssets(Path(SNAPSHOT_PATH).parent / "rule-assets"))
    p.restore()
    stop = threading.Event()
    threading.Thread(target=p.loop, args=(stop,), daemon=True).start()
    server = ThreadingHTTPServer(('0.0.0.0', 8787), handler_for(p))
    try:
        server.serve_forever()
    finally:
        stop.set()
        server.server_close()
    return 0
