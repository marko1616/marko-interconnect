"""Selection, settings, manual nodes and diagnostic redaction."""

import copy
import json
import unittest

from management import messages as cli_messages
from server import constants as s_constants
from server import contracts as s_contracts
from server import nodes as s_nodes
from server import projection
from server import redaction as s_redaction
from server import settings as s_settings
from server import subscriptions as s_subscriptions
from server.tests.fixtures import ROOT
from server.tests.fixtures.config import (
    add_second_device,
    no_check,
    nodes,
    root_settings,
    settings,
)
from server.tests.fixtures.v2_helpers import compile_effective, measured_catalog


class SelectionTests(unittest.TestCase):
    def test_node_fingerprint_is_stable_across_order_and_tag_changes(self):
        original = {'type': 'vmess', 'tag': 'HK first', 'server': 'node.example.invalid',
                    'server_port': 443, 'uuid': 'synthetic-private-uuid'}
        reordered = {'uuid': 'synthetic-private-uuid', 'server_port': 443,
                     'server': 'node.example.invalid', 'tag': 'HK renamed', 'type': 'vmess'}
        changed = dict(original, server_port=8443)
        self.assertEqual(s_nodes.node_fingerprint(original), s_nodes.node_fingerprint(reordered))
        self.assertNotEqual(s_nodes.node_fingerprint(original), s_nodes.node_fingerprint(changed))
        self.assertRegex(s_nodes.node_fingerprint(original), r'^[0-9a-f]{12}$')
        self.assertNotIn('synthetic-private-uuid', s_nodes.node_log_tag(original))

    def test_all_candidates_measured_and_only_sg_limited(self):
        s = settings()
        s['top_k'] = 1
        seen = []
        def measure(n, _):
            seen.append(n['tag'])
            return {'HK a': 90, 'HK b': 10, 'HK c': 30, 'SG a': 20, 'SG b': 15, 'hk-own-hy2': 1}[n['tag']]
        catalog, info = measured_catalog(nodes(), s, measure, no_check)
        self.assertCountEqual(seen, [n['tag'] for n in nodes()] * 2 + ['hk-own-hy2'] * 2)
        self.assertFalse(info['hk_fallback'])
        self.assertEqual(info['counts']['hk'], {'tested': 3, 'healthy': 3, 'retained': 3})
        groups = {n['tag']: n for n in compile_effective(s, catalog)['outbounds']}
        self.assertNotIn('hk', groups)
        self.assertEqual(groups['proxy']['default'], 'HK b')
        self.assertEqual(groups['sg']['outbounds'], ['SG b'])
        self.assertEqual(set(groups['proxy']['outbounds']), {'HK a', 'HK b', 'HK c', 'SG a', 'SG b', 'hk-own-hy2', 'country-HKG', 'country-SGP'})

    def test_cachefly_weight_and_partial_failures(self):
        s = settings()
        google = {'HK a': 100, 'HK b': 150, 'HK c': None, 'SG a': 100, 'SG b': 150, 'hk-own-hy2': 1}
        download = {'HK a': 800, 'HK b': 100, 'SG a': None, 'SG b': 100, 'hk-own-hy2': None}
        seen = []
        def measure_download(n, _):
            seen.append(n['tag'])
            return download[n['tag']]
        catalog, info = measured_catalog(nodes(), s, lambda n, _: google[n['tag']], no_check,
                               measure_download=measure_download)
        self.assertCountEqual(seen, download.keys())
        scores = {r['display_name']: r['health']['score_ms'] for r in catalog.document()['nodes']}
        self.assertEqual(scores, {'HK b': 130, 'HK a': 380, 'SG b': 130})
        self.assertFalse(info['hk_fallback'])
        self.assertEqual(info['counts']['sg']['healthy'], 1)

    def test_all_hk_failed_backup_then_recovery(self):
        for available, live, default in [(nodes(), False, 'hk-own-hy2'),
                                         (nodes(), True, 'HK a'),
                                         (nodes()[3:], True, 'hk-own-hy2')]:
            s = settings()
            catalog, info = measured_catalog(available, s,
                lambda n, _: n['server_port'] if live or not n['tag'].startswith('HK ') else None, no_check)
            self.assertEqual(info['hk_fallback'], default == 'hk-own-hy2')
            pool = next(n for n in compile_effective(s, catalog)['outbounds'] if n['tag']=='proxy')
            self.assertEqual(pool['default'], default)
        catalog, info = measured_catalog(nodes()[3:], s, lambda n, _: None if n['tag']=='hk-own-hy2' else 2, no_check)
        self.assertEqual(info['counts']['hk']['tested'], 0)
        self.assertFalse(info['hk_fallback'])
        self.assertEqual(len(catalog.document()['nodes']), 2)

    def test_missing_region_policy(self):
        with self.assertRaisesRegex(s_contracts.Invalid, 'singapore_unavailable'):
            compile_effective(settings(), nodes()[:3])

    def test_candidate_limit_refuses_truncation(self):
        s = settings(); s['max_candidates'] = 2
        probes = []
        with self.assertRaisesRegex(s_contracts.Invalid, 'candidate_limit'):
            measured_catalog(nodes(), s, lambda n, _: probes.append(n), no_check)
        self.assertEqual(probes, [])


class ConfigTests(unittest.TestCase):
    def test_dns_hosts_legacy_and_validation(self):
        s = settings(); s.pop('dns_hosts', None)
        baseline = copy.deepcopy(s)
        s_settings.validate(s)
        self.assertNotIn('dns_hosts', s)
        self.assertEqual(s, baseline)
        s_settings.device_settings(root_settings(s))
        s['dns_hosts'] = {'EXAMPLE.invalid.': ['192.0.2.9', '2001:0db8::9', '192.0.2.9']}
        effective = s_settings.device_settings(root_settings(s))['phone']
        self.assertEqual(effective['dns_hosts'], {'example.invalid': ['192.0.2.9', '2001:db8::9']})
        bad = [([], 'object'), ({'https://secret.invalid': ['192.0.2.1']}, 'domain'),
               ({'*.example.invalid': ['192.0.2.1']}, 'domain'),
               ({'192.0.2.1': ['192.0.2.1']}, 'domain'),
               ({'x.invalid': []}, 'addresses'), ({'x.invalid': '192.0.2.1'}, 'addresses'),
               ({'x.invalid': [1]}, 'ip'), ({'x.invalid': ['192.0.2.1/32']}, 'ip'),
               ({'x.invalid': ['fe80::1%eth0']}, 'ip'),
               ({'x.invalid': ['secret-invalid-value']}, 'ip'),
               ({'X.invalid.': ['::1'], 'x.invalid': ['::1']}, 'duplicate')]
        for value, code in bad:
            with self.subTest(value=value):
                s['dns_hosts'] = value
                with self.assertRaisesRegex(s_contracts.Invalid, '^dns_hosts_' + code + '$'):
                    s_settings.device_settings(root_settings(s))
                self.assertIn('dns_hosts_' + code, cli_messages.ERROR_HELP)

    def test_public_base_url_with_proxy_prefix(self):
        root = root_settings()
        root['public_base_url'] = 'https://example.invalid/sfa/'
        s_settings.device_settings(root)
        self.assertEqual(projection.foreign_rule_url('internal.invalid:8787', 'test_key', root['public_base_url']),
                         'https://example.invalid/sfa/api/rules/geoip-foreign.srs?key=test_key')
        self.assertEqual(projection.foreign_rule_url('example.invalid', 'test_key'),
                         'https://example.invalid/api/rules/geoip-foreign.srs?key=test_key')
        for url in ('http://example.invalid/sfa/', 'https://example.invalid/sfa/?x=1',
                    'https://example.invalid/sfa/../x', 'https://example.invalid:99999/sfa/',
                    'https://user@example.invalid/sfa/'):
            root['public_base_url'] = url
            with self.assertRaisesRegex(s_contracts.Invalid, '^invalid_public_base_url$'):
                s_settings.device_settings(root)

    def test_domain_regex_invalid_fails_with_static_error(self):
        for value in ('[', '', 42, 'a' * 1025):
            s = settings()
            s['direct']['domain_regex'] = [value]
            with self.assertRaisesRegex(s_contracts.Invalid, '^invalid_domain_regex$'):
                s_settings.validate(s)

    def test_multidevice_identity_uniqueness_and_shape(self):
        root = add_second_device(root_settings())
        self.assertEqual(set(s_settings.device_settings(root)), {'phone', 'tablet'})
        for field, value, error in [('api_key', root['devices'][0]['api_key'], 'duplicate_api_key'),
                                    ('id', 'phone', 'device_id')]:
            bad = copy.deepcopy(root); bad['devices'][1][field] = value
            with self.assertRaisesRegex(s_contracts.Invalid, error): s_settings.device_settings(bad)
        bad = copy.deepcopy(root)
        bad['devices'][1]['wireguard']['address'] = '10.77.0.2'
        with self.assertRaisesRegex(s_contracts.Invalid, 'duplicate_wireguard_address'): s_settings.device_settings(bad)
        root['devices'].append({'id': 'server', 'api_key': 'server_' + 'z' * 40})
        self.assertIsNone(s_settings.device_settings(root)['server']['wireguard'])
        root['devices'][-1]['wireguard'] = None
        self.assertIsNone(s_settings.device_settings(root)['server']['wireguard'])

    def test_validate_rejects_placeholders_ipv4_endpoint_bad_key(self):
        with self.assertRaises(s_contracts.Invalid):
            s_settings.device_settings(json.loads((ROOT / 'server/templates/private-config/settings.json').read_bytes()))
        s = settings(); s_settings.validate(s)
        s['wireguard']['endpoint'] = '192.0.2.1'
        with self.assertRaises(s_contracts.Invalid): s_settings.validate(s)
        s = settings(); s['api_key'] = 'weak'
        with self.assertRaises(s_contracts.Invalid): s_settings.validate(s)

    def test_route_order_or_semantics_and_ipv6_only(self):
        s = settings()
        c, _ = measured_catalog(nodes(), s, lambda n, s: 1, no_check)
        p = compile_effective(s, c)
        r = p['route']['rules']
        routes = [x for x in r if x['action'] == 'route']
        self.assertEqual(routes[0]['outbound'], p['endpoints'][0]['tag'])
        self.assertEqual(list(dict.fromkeys(x['outbound'] for x in routes))[1:], ['direct', 'sg'])
        for rule in routes:
            self.assertEqual(len(set(rule) - {'action','outbound'}), 1)
        self.assertEqual(p['route']['final'], 'proxy')
        self.assertNotIn('geosite', json.dumps(p))
        w = p['endpoints'][0]
        self.assertEqual(w['domain_resolver']['strategy'], 'ipv6_only')
        self.assertEqual(w['peers'][0]['allowed_ips'], [s_constants.OVERLAY])
        self.assertFalse(any(n['type'] == 'urltest' for n in p['outbounds']))
        self.assertIn('hk-own-hy2', json.dumps(p))


class DiagnosticsTests(unittest.TestCase):
    def test_register_secrets_covers_manual_credentials(self):
        s = settings()
        s["manual_nodes"] = ["hysteria2://sup3r-s3cret-pw@hk.example.invalid:443#HK own"]
        s_settings.validate(s)
        self.assertIn("sup3r-s3cret-pw", s_constants.SECRETS)
        self.assertNotIn("sup3r-s3cret-pw", s_redaction.scrub("auth sup3r-s3cret-pw used"))

    def test_scrub_hides_subscription_url_and_key(self):
        s = settings()
        text = "URLError: "
        text += s["subscription_url"] + " with key " + s["api_key"]
        out = s_redaction.scrub(text, s)
        self.assertNotIn(s["subscription_url"], out)
        self.assertNotIn(s["api_key"], out)
        self.assertIn("<redacted>", out)


class ManualNodeTests(unittest.TestCase):
    def test_validate_manual_entries(self):
        s = settings()
        s["manual_nodes"] = ["vmess://example", "hysteria2://hk.example.invalid:443?sni=hk.example.invalid#HK own"]
        s_settings.validate(s)
        for bad in ([1], ["ftp://host"], ["vmess://a\nvmess://b"], "vmess://x", ["noscheme"], ["a" * 4097]):
            s2 = settings(); s2["manual_nodes"] = bad
            with self.subTest(bad=str(bad)[:20]), self.assertRaises(s_contracts.Invalid):
                s_settings.validate(s2)
        s3 = settings(); s3["manual_nodes"] = ["vmess://x"] * 201
        with self.assertRaisesRegex(s_contracts.Invalid, "manual_nodes_list"):
            s_settings.validate(s3)

    def test_merge_nodes_keeps_tags_unique(self):
        base = [{"type": "socks", "tag": "HK a", "server": "127.0.0.1", "server_port": 9, "version": "5"}]
        merged = s_subscriptions.merge_nodes(base, [{"tag": "HK a"}, {"tag": "SG b"}])
        self.assertEqual([n["tag"] for n in merged], ["HK a", "HK a -m1", "SG b"])


if __name__ == '__main__':
    unittest.main()
