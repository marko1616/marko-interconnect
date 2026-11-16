"""Dispatcher probes responsibilities."""
from .constants import BOOTSTRAP_DOH, CACHEFLY_BYTES, CACHEFLY_SHA256, CACHEFLY_URL, CORE, PROBE_URL
from .diagnostics import trace_probe
from .storage import encode
from .transport import checked
from .validation import is_ip_literal, require
from pathlib import Path
import hashlib
import socket
import subprocess
import tempfile
import time
import urllib.request


def check_profile(profile, core=CORE):
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / 'check.json'
        p.write_bytes(encode(profile))
        checked([core, 'check', '-c', str(p)])


def probe(node, s, core=CORE, url=PROBE_URL, expected_status=204):
    """Check the exact HTTP response through this outbound, on the container network."""
    return _http_probe(node, s, core, url, expected_status, 0 if expected_status == 204 else None)


def probe_cachefly(node, s, core=CORE):
    """Download and verify a bounded CacheFly range through the candidate node."""
    return _http_probe(node, s, core, CACHEFLY_URL, 206, CACHEFLY_BYTES,
                       CACHEFLY_SHA256, f'0-{CACHEFLY_BYTES - 1}')


def _http_probe(node, s, core, url, expected_status, expected_bytes=None,
                expected_sha256=None, byte_range=None):
    target = 'google' if expected_status == 204 else 'cachefly' if expected_status == 206 else 'custom'
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    # The bootstrap DoH bypasses the tested node: resolving the node's own hostname
    # through that node would be circular, and plain DNS would leak every lookup.
    p = {'log': {'disabled': True},
         'dns': {'servers': [bootstrap_dns('direct')]},
         'inbounds': [{'type': 'http', 'listen': '127.0.0.1', 'listen_port': port}],
         'outbounds': [node, {'type': 'direct', 'tag': 'direct', 'domain_resolver': 'bootstrap'}],
         'route': {'final': node['tag'], 'default_domain_resolver': 'bootstrap'}}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'probe.json'
        path.write_bytes(encode(p))
        proc = subprocess.Popen([core, 'run', '-c', str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 5
            while True:
                if proc.poll() is not None or time.monotonic() >= deadline:
                    trace_probe(node, target, 'core_start_failed')
                    return None
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.05)
            # Explicit proxy and noproxy prevent environment proxy/bypass leakage.
            output = Path(tmp) / 'response'
            args = ['curl', '--silent', '--fail', '--output', str(output),
                    '--write-out', '%{http_code} %{size_download} %{time_total}',
                    '--proxy', f'http://127.0.0.1:{port}', '--noproxy', '',
                    '--max-time', str(s['probe_timeout_seconds']),
                    '--max-filesize', str(expected_bytes if expected_bytes else 1024)]
            if byte_range is not None:
                args += ['--range', byte_range]
            r = subprocess.run(args + [url], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=s['probe_timeout_seconds'] + 2)
            fields = r.stdout.decode('ascii').split()
            status = fields[0] if len(fields) == 3 else '-'
            size = fields[1] if len(fields) == 3 else '-'
            if r.returncode != 0:
                trace_probe(node, target, 'curl_failed', status, size, curl_exit=r.returncode)
                return None
            status, size, seconds = fields
            if int(status) != expected_status:
                trace_probe(node, target, 'http_status', status, size)
                return None
            if expected_bytes is not None and (int(size) != expected_bytes or output.stat().st_size != expected_bytes):
                trace_probe(node, target, 'body_size', status, size)
                return None
            if expected_sha256 is not None and hashlib.sha256(output.read_bytes()).hexdigest() != expected_sha256:
                trace_probe(node, target, 'body_sha256', status, size)
                return None
            elapsed = round(float(seconds) * 1000, 3)
            trace_probe(node, target, 'ok', status, size, elapsed)
            return elapsed
        except subprocess.TimeoutExpired:
            trace_probe(node, target, 'process_timeout')
            return None
        except (OSError, ValueError, UnicodeError):
            trace_probe(node, target, 'invalid_response_or_io')
            return None
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def bootstrap_dns(detour=None):
    """Bootstrap over DoH: the tag stays 'bootstrap' so every route rule keeps working."""
    parts = urllib.parse.urlsplit(BOOTSTRAP_DOH)
    require(parts.scheme == 'https' and bool(parts.hostname), 'bootstrap_doh')
    require(is_ip_literal(parts.hostname), 'bootstrap_doh_ip')
    server = {'type': 'https', 'tag': 'bootstrap', 'server': parts.hostname,
              'path': parts.path or '/dns-query'}
    if parts.port:
        server['server_port'] = parts.port
    if detour:
        server['detour'] = detour
    return server
