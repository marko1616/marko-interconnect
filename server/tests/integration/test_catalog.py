"""Multi-source, naming, clock separation and fail-safe publication regressions."""
import base64
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from server import contracts as s_contracts
from server import probes as s_probes
from server import publisher as s_publisher
from server import redaction as s_redaction
from server import settings as s_settings
from server import storage as s_storage
from server import subscriptions as s_subscriptions
from server import transport as s_transport
from server.tests.fixtures.catalog import documented_rules, multi_settings
from server.tests.fixtures.config import no_check, nodes, root_settings, settings
from server.tests.fixtures.v2_helpers import (
    compile_effective,
    measured_catalog,
    published_profiles,
)


class CatalogTests(unittest.TestCase):
    def test_tag_and_aws_source_rules_are_independent_and_no_hk_selector_is_emitted(self):
        s = multi_settings()
        tag_rules, aws_rules = documented_rules()
        s['rename_rules'] = [{'pattern': '(.*)', 'replacement': 'WRONG-$1'}]
        s['subscriptions'][0]['rename_rules'] = tag_rules
        s['subscriptions'][1]['rename_rules'] = aws_rules
        s_settings.validate(s)
        fixtures = {
            b'first': [{'type': 'shadowsocks', 'tag': '🇭🇰 香港家宽 01丨1x HK',
                        'server': 'node.example.invalid', 'server_port': 443,
                        'method': 'aes-128-gcm', 'password': 'synthetic'}],
            b'second': [{'type': 'vless', 'tag': name, 'server': 'other.example.invalid',
                        'server_port': port, 'uuid': '00000000-0000-4000-8000-000000000001'}
                       for port, name in enumerate(
                           ['🇸🇬AWS新加坡04 | 电信移动优化', '🇸🇬AWS新加坡03丨电信移动', '🇯🇵AWS日本09 | 电信移动'], 443)]}
        converted, metadata, _ = s_subscriptions.collect_subscriptions(s, lambda src: src['name'].encode(),
                                                        lambda data: fixtures[data])
        chosen, _ = measured_catalog(converted, s, lambda *_: 1, no_check, metadata=metadata)
        sg = [r['connection'] for r in chosen.document()['nodes'] if r['country'] == 'SG']
        self.assertCountEqual([n['tag'] for n in sg], ['新加坡-AWS-001', '新加坡-AWS-002'])
        self.assertEqual({n['type'] for n in sg}, {'vless'})
        profile = compile_effective(s, chosen)
        selectors = {n['tag']: n for n in profile['outbounds'] if n['type'] == 'selector'}
        self.assertEqual(set(selectors), {'proxy', 'sg', 'country-HKG', 'country-SGP', 'country-JPN'})
        self.assertEqual(selectors['proxy']['default'], '香港-家宽-001')
        self.assertIn('日本-AWS-001', selectors['proxy']['outbounds'])
        self.assertCountEqual(selectors['sg']['outbounds'], ['新加坡-AWS-001', '新加坡-AWS-002'])
        self.assertFalse(any(str(v).startswith('WRONG-') for v in s_redaction.walk(profile)))
        for mode in ('global', 'blacklist', 'whitelist'):
            for full in (True, False):
                p = compile_effective(s, chosen, variant=mode + ('-full' if full else '-proxyonly'))
                self.assertNotIn('hk', list(s_redaction.walk(p)))
                s_probes.check_profile(p)

    def test_real_https_curl_base64_converter_and_publisher_failure_recovery(self):
        if not shutil.which('openssl'):
            self.skipTest('openssl needed only to issue a loopback test certificate')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key, cert = root / 'key.pem', root / 'cert.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=localhost',
                '-addext', 'subjectAltName=IP:127.0.0.1'], check=True, capture_output=True)
            state = {'failed': set(), 'agents': [], 'paths': []}
            bodies = {
                '/first': base64.b64encode('trojan://synthetic@node.example.invalid:443#香港家宽%2001'.encode()),
                '/second': 'anytls://synthetic@sg.example.invalid:443#新加坡家宽%2001'.encode()}
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_): pass
                def do_GET(self):
                    agent = self.headers.get('User-Agent', '')
                    state['agents'].append(agent)
                    state['paths'].append(self.path)
                    path = self.path.split('?', 1)[0]
                    status = 403 if agent == 'v2rayNG' else 503 if path in state['failed'] else 200
                    body = bodies[path] if status == 200 else b'unavailable'
                    self.send_response(status); self.send_header('Content-Length', str(len(body)))
                    self.end_headers(); self.wfile.write(body)
            server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                s = multi_settings()
                for src, path in zip(s['subscriptions'], ('/first', '/second')):
                    src['url'] = f'https://127.0.0.1:{server.server_port}{path}'
                for src in s['subscriptions']:
                    src['rename_rules'] = [{'pattern': r'(香港|新加坡)(家宽).*', 'replacement': '$1-$2-$index'}]
                path = root / 'settings.json'; s_storage.atomic_write(path, s_storage.encode(root_settings(s)))
                publisher = s_publisher.Publisher(path, root / 'snapshot.json', measure=lambda *_: 1)
                with patch.dict(os.environ, {'CURL_CA_BUNDLE': str(cert), 'NO_PROXY': '127.0.0.1', 'no_proxy': '127.0.0.1'}), \
                        patch.object(time, 'sleep'):
                    literal = s_subscriptions.subscription_sources(s)[0]
                    literal['subscription_url'] += '?filter[region]={hk,sg}'
                    self.assertEqual(s_transport.fetch(literal), bodies['/first'])
                    self.assertEqual(state['paths'], ['/first?filter[region]={hk,sg}'])
                    self.assertTrue(publisher.refresh(), publisher.status())
                    profile = json.loads(published_profiles(publisher)['phone'])
                    pool = next(n for n in profile['outbounds'] if n['tag'] == 'proxy')
                    self.assertIn('香港-家宽-001', pool['outbounds'])
                    self.assertIn('新加坡-家宽-001', pool['outbounds'])
                    self.assertTrue(all(agent.startswith('curl/') for agent in state['agents']))
                    state['failed'] = {'/first'}
                    self.assertTrue(publisher.refresh(), publisher.status())
                    self.assertIn('香港-家宽-001', published_profiles(publisher)['phone'].decode())
                    self.assertEqual(publisher.status()['selection']['sources'][0]['status'], 'stale')
                    previous = publisher.snapshot.read_bytes(), published_profiles(publisher)
                    state['failed'] = {'/first', '/second'}
                    self.assertFalse(publisher.refresh())
                    self.assertEqual(previous, (publisher.snapshot.read_bytes(), published_profiles(publisher)))
                    state['failed'] = set()
                    self.assertTrue(publisher.refresh(), publisher.status())
                    self.assertFalse(publisher.status()['stale'])
                    blocked = s_subscriptions.subscription_sources(s)[0]; blocked['subscription_user_agent'] = 'v2rayNG'
                    with self.assertRaisesRegex(s_contracts.Invalid, 'subscription_fetch_failed'):
                        s_transport.fetch(blocked)
            finally:
                server.shutdown(); server.server_close()

    def test_real_converter_base64_multiple_sources(self):
        s = multi_settings()
        uri = b'trojan://synthetic-password@node.example.invalid:443#HK%20home\n'
        result, _, _ = s_subscriptions.collect_subscriptions(s,
            lambda src: base64.b64encode(uri) if src['name'] == 'first' else
                b'anytls://synthetic-password@sg.example.invalid:443#SG%20normal\n', s_transport.convert)
        self.assertEqual([n['type'] for n in result], ['trojan', 'anytls'])
        self.assertEqual([n['tag'] for n in result], ['HK home', 'SG normal'])


class RenameAndPoolTests(unittest.TestCase):
    def test_endpoint_name_is_reserved_for_full_profile(self):
        reserved = compile_effective(settings(), nodes())['endpoints'][0]['tag']
        data = nodes() + [dict(nodes()[0], tag=reserved, server_port=12345)]
        chosen, _ = measured_catalog(data, settings(), lambda *_: 1, no_check)
        p = compile_effective(settings(), chosen)
        names = [n['tag'] for n in p['outbounds'] + p['endpoints']]
        self.assertEqual(len(names), len(set(names)))
        self.assertIn(reserved, names)
        self.assertIn('node ' + reserved, names)
        s_probes.check_profile(p)

    def test_rename_preserves_protocol_and_singapore_classification(self):
        s = settings(); s['rename_rules'] = [
            {'pattern': '(HK|SG) (.*)', 'replacement': 'display-$2-$index'}]
        chosen, _ = measured_catalog(nodes(), s, lambda *_: 1, no_check)
        sg = [r['connection'] for r in chosen.document()['nodes'] if r['country'] == 'SG']
        self.assertCountEqual([n['tag'] for n in sg], ['display-a-002', 'display-b-002'])
        self.assertEqual({n['type'] for n in sg}, {'socks'})
        p = compile_effective(s, chosen)
        self.assertCountEqual(next(n for n in p['outbounds'] if n['tag'] == 'sg')['outbounds'],
                              [n['tag'] for n in sg])
        self.assertEqual(next(d for d in p['dns']['servers'] if d['tag'] == 'dispatcher-dns-sg')['detour'], 'sg')
        s_probes.check_profile(p)

    def test_global_selector_has_all_healthy_regions_not_top_k(self):
        s = settings(); s['top_k'] = 1
        data = nodes() + [dict(nodes()[0], tag='Japan', server_port=19),
                          dict(nodes()[0], tag='United States', server_port=20)]
        chosen, _ = measured_catalog(data, s, lambda n, _: None if n['tag'] == 'United States' else 1, no_check)
        self.assertEqual(len(chosen.document()['nodes']), 7)  # 6 subscription nodes plus verified own_hy2.
        p = compile_effective(s, chosen)
        self.assertEqual(len(next(n for n in p['outbounds'] if n['tag'] == 'sg')['outbounds']), 1)
        pool = next(n for n in p['outbounds'] if n['tag'] == 'proxy')
        self.assertIn('Japan', pool['outbounds'])
        self.assertTrue({'HK c', 'SG a', 'SG b'} <= set(pool['outbounds']))
        self.assertNotIn('United States', pool['outbounds'])
        self.assertEqual(len(pool['outbounds']), len(set(pool['outbounds'])))
        s_probes.check_profile(p)


class ClockAndRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.s = root_settings(); self.s['shared']['probe_interval_seconds'] = 60
        self.s['shared']['refresh_seconds'] = 300
        self.settings_path = self.path / 'settings.json'
        s_storage.atomic_write(self.settings_path, s_storage.encode(self.s))
        self.now = 0
        self.fetch_count, self.probes = 0, []
        def fetch(_):
            self.fetch_count += 1
            return b'fixture'
        fixtures = [dict(node, server_port=20+i) for i, node in enumerate(nodes())]
        self.p = s_publisher.Publisher(self.settings_path, self.path / 'snapshot.json', fetcher=fetch,
            converter=lambda _: fixtures, measure=lambda n, _: self.probes.append(n['tag']) or 1,
            checker=no_check, clock=lambda: self.now)

    def test_legacy_hk_snapshot_is_not_served_as_new_proxy_layout(self):
        self.assertTrue(self.p.refresh())
        snapshot = json.loads(self.p.snapshot.read_bytes())
        def legacy(value):
            if isinstance(value, dict):
                return {k: legacy(v) for k, v in value.items()}
            if isinstance(value, list):
                return [legacy(v) for v in value]
            return {'proxy': 'hk', 'dns-proxy': 'dns-hk'}.get(value, value) if isinstance(value, str) else value
        snapshot['profiles'] = {a['device_id']:legacy(a['profile']) for a in snapshot['generation']['artifacts'] if a['variant']=='canonical'}
        snapshot.pop('version', None)  # GitHub HEAD snapshots have no version field.
        for profile in snapshot['profiles'].values():
            s_probes.check_profile(profile)  # Old profile is valid by itself, but not as a new variant.
        s_storage.atomic_write(self.p.snapshot, s_storage.encode(snapshot))
        old = self.p.snapshot.read_bytes()
        q = s_publisher.Publisher(self.settings_path, self.p.snapshot, fetcher=lambda _: b'fixture',
                        converter=lambda _: nodes(), measure=lambda *_: 1)
        q.restore()
        self.assertIsNone(published_profiles(q))
        self.assertEqual(q.snapshot.read_bytes(), old)
        self.assertTrue(q.refresh(), q.status())
        profile = json.loads(published_profiles(q)['phone'])
        self.assertEqual({n['tag'] for n in profile['outbounds'] if n['type'] == 'selector'}, {'proxy', 'sg', 'country-HKG', 'country-SGP'})

    def test_probe_exceptions_are_negative_cached_until_expiry(self):
        calls = []
        def broken(*_):
            calls.append(1)
            raise OSError('synthetic failure')
        for now in (0, 30, 59):
            self.now = now
            self.p.catalog.measure=broken
            self.assertIsNone(self.p.catalog.measured('google', nodes()[0], self.s['shared'], False))
        self.assertEqual(len(calls), 1)
        self.now = 60
        self.assertIsNone(self.p.catalog.measured('google', nodes()[0], self.s['shared'], False))
        self.assertEqual(len(calls), 2)

    def test_shared_manual_rename_change_is_not_hidden_by_source_cache(self):
        shared = self.s['shared']
        shared.pop('subscription_url'); shared.pop('subscription_user_agent')
        shared['subscriptions'] = [{'url': 'https://example.invalid/feed', 'rename_rules': []}]
        shared['manual_nodes'] = ['socks://127.0.0.1:4444#Japan']
        shared['rename_rules'] = [{'pattern': '(Japan)', 'replacement': 'OLD-$1'}]
        original = self.p.sources.converter
        self.p.sources.converter = lambda data: ([dict(nodes()[0], tag='Japan', server_port=4444)]
                                         if data.startswith(b'socks://') else original(data))
        s_storage.atomic_write(self.settings_path, s_storage.encode(self.s))
        self.assertTrue(self.p.refresh(False, False))
        self.assertIn('OLD-Japan', published_profiles(self.p)['phone'].decode())
        self.now = 30
        shared['rename_rules'][0]['replacement'] = 'NEW-$1'
        s_storage.atomic_write(self.settings_path, s_storage.encode(self.s))
        self.assertTrue(self.p.refresh(False, False))
        self.assertIn('NEW-Japan', published_profiles(self.p)['phone'].decode())
        self.assertNotIn('OLD-Japan', published_profiles(self.p)['phone'].decode())
        self.assertEqual(self.fetch_count, 1)

    def test_fetch_and_probe_clocks_are_independent(self):
        self.assertTrue(self.p.refresh(False, False), self.p.status())
        initial = len(self.probes)
        self.now = 30; self.assertTrue(self.p.refresh(False, False))
        self.assertEqual(len(self.probes), initial)
        self.assertEqual(self.fetch_count, 1)
        self.now = 60; self.assertTrue(self.p.refresh(False, False))
        self.assertEqual(len(self.probes), initial * 2)
        self.assertEqual(self.fetch_count, 1)
        self.now = 300; self.assertTrue(self.p.refresh(False, False))
        self.assertEqual(self.fetch_count, 2)

    def test_negative_probe_cache_expires_and_configuration_change_bypasses_cache(self):
        node = nodes()[0]
        calls = []
        def fail(*_):
            calls.append(1); return None
        s = self.s['shared']
        self.p.catalog.measure=fail
        self.assertIsNone(self.p.catalog.measured('google', node, s, False))
        self.now = 59
        self.p.catalog.measured('google', dict(node, tag='renamed'), s, False)
        self.assertEqual(len(calls), 1)
        self.p.catalog.measured('google', dict(node, server_port=10), s, False)
        self.assertEqual(len(calls), 2)
        self.now = 60; self.p.catalog.measured('google', node, s, False)
        self.assertEqual(len(calls), 3)

    def test_all_sources_failed_preserves_exact_snapshot_and_recovers(self):
        self.assertTrue(self.p.refresh())
        old = self.p.snapshot.read_bytes(), published_profiles(self.p)
        original = self.p.sources.fetcher
        self.p.sources.fetcher = lambda _: (_ for _ in ()).throw(RuntimeError('private-url-must-not-escape'))
        self.assertFalse(self.p.refresh())
        self.assertEqual(self.p.status()['error'], 'all_subscriptions_failed')
        self.assertEqual(old, (self.p.snapshot.read_bytes(), published_profiles(self.p)))
        self.assertNotIn('private-url', json.dumps(self.p.status()))
        self.p.sources.fetcher = original
        self.assertTrue(self.p.refresh())
        self.assertFalse(self.p.status()['stale'])

    def test_sg_failure_retains_previous_batch(self):
        self.assertTrue(self.p.refresh())
        old = self.p.snapshot.read_bytes(), published_profiles(self.p)
        self.p.catalog.measure = lambda n, _: None if n['tag'].startswith('SG ') else 1
        self.assertFalse(self.p.refresh())
        self.assertEqual(self.p.status()['error'], 'singapore_unavailable')
        self.assertEqual(old, (self.p.snapshot.read_bytes(), published_profiles(self.p)))


if __name__ == '__main__':
    unittest.main()
