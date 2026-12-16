"""Selection, settings, manual nodes and diagnostic redaction."""

import copy
import json
import unittest

from management import messages as cli_messages
from server import constants as s_constants
from server import contracts as s_contracts
from server import nodes as s_nodes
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
from server.tests.reference import profiles as s_profiles
from server.tests.reference import selection as s_selection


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

    def test_all_candidates_measured_topk_sorted_no_backup_competition(self):
        s = settings(); s['top_k'] = 2
        seen = []
        def measure(n, s):
            seen.append(n['tag'])
            return {'hk-001': 90, 'hk-002': 10, 'hk-003': 30, 'sg-001': 20, 'sg-002': 15, 'hk-own-hy2': 999}[n['tag']]
        c, info = s_selection.select(nodes(), s, measure, no_check)
        self.assertEqual(len(seen), 12)  # Google and CacheFly stages for five candidates.
        self.assertEqual(seen.count('hk-own-hy2'), 2)
        self.assertEqual([n['tag'] for n in c['hk']], ['HK b', 'HK c', 'hk-own-hy2'])
        self.assertFalse(info['hk_fallback'])
        self.assertEqual(info['counts']['hk'], {'tested': 3, 'healthy': 3, 'retained': 2})
        profile = s_profiles.build_profile(s, c)
        self.assertFalse(any(n['tag'] == 'hk' for n in profile['outbounds']))
        pool = next(n for n in profile['outbounds'] if n['tag'] == 'proxy')
        self.assertEqual(pool['default'], 'HK b')
        self.assertEqual(set(pool['outbounds']), {'HK a', 'HK b', 'HK c', 'SG a', 'SG b', 'hk-own-hy2', 'country-HKG', 'country-SGP'})

    def test_partial_failure_does_not_trigger_backup(self):
        c, info = s_selection.select(nodes(), settings(), lambda n, s: 3 if n['tag'] in ['hk-002', 'sg-001'] else None, no_check)
        self.assertEqual(c['hk'][0]['tag'], 'HK b')
        self.assertFalse(info['hk_fallback'])

    def test_cachefly_weight_changes_order_and_rejects_failed_download(self):
        s = settings(); s['top_k'] = 1
        google = {'hk-001': 100, 'hk-002': 150, 'hk-003': 300,
                  'sg-001': 100, 'sg-002': 150}
        download = {'hk-001': 800, 'hk-002': 100, 'hk-003': 10,
                    'sg-001': None, 'sg-002': 100, 'hk-own-hy2': None}
        seen = []
        def measure_download(node, settings_arg):
            seen.append(node['tag'])
            return download[node['tag']]
        chosen, info = s_selection.select(nodes(), s, lambda n, s: google[n['tag']], no_check,
                                measure_download=measure_download)
        self.assertEqual(chosen['hk'][0]['tag'], 'HK b')
        self.assertEqual(chosen['sg'][0]['tag'], 'SG b')
        self.assertEqual(info['counts']['sg']['healthy'], 1)
        self.assertEqual(set(seen), set(download) - {'hk-own-hy2'})

    def test_debug_explains_every_candidate_decision(self):
        s = settings(); s['top_k'] = 1
        candidates = nodes() + [
            {'type': 'socks', 'tag': 'HK d', 'server': 'node.example.invalid',
             'server_port': 1080, 'version': '5'},
            {'type': 'socks', 'tag': 'HK e', 'server': 'other.example.invalid',
             'server_port': 1080, 'version': '5'}]
        google = {'hk-001': 100, 'hk-002': 150, 'hk-003': None, 'hk-004': 400,
                  'hk-005': 500,
                  'sg-001': 100, 'sg-002': 200}
        download = {'hk-001': 500, 'hk-002': 100, 'hk-004': 200, 'hk-005': None,
                    'sg-001': None, 'sg-002': 100, 'hk-own-hy2': None}
        with self.assertLogs(s_constants.LOG, level='DEBUG') as captured:
            chosen, _ = s_selection.select(candidates, s, lambda n, s: google[n['tag']], no_check,
                                 measure_download=lambda n, s: download[n['tag']])
        self.assertEqual([n['tag'] for n in chosen['hk'][:1]], ['HK b'])
        self.assertEqual([n['tag'] for n in chosen['sg']], ['SG b'])
        logs = '\n'.join(captured.output)
        by_tag = {n['tag']: s_nodes.node_log_tag(n) for n in chosen['hk'] + chosen['sg']}
        # The original node config, not the selected set, supplies identifiers
        # for candidates excluded from the final profile.
        for tag, node in [('hk-001', candidates[0]), ('hk-002', candidates[1]),
                          ('hk-003', candidates[2]), ('sg-001', candidates[3]),
                          ('sg-002', candidates[4]), ('hk-004', candidates[5]),
                          ('hk-005', candidates[6])]:
            by_tag[tag] = tag + '@' + s_nodes.node_fingerprint(node)
        self.assertIn('tag=' + by_tag['hk-004'], logs)
        for tag, result in [('hk-001', 'selected'), ('hk-002', 'selected'),
                            ('hk-003', 'google_failed'), ('hk-005', 'cachefly_failed'),
                            ('sg-001', 'cachefly_failed'), ('sg-002', 'selected')]:
            self.assertIn('tag=' + by_tag[tag] + ' result=' + result, logs)
        self.assertIn('cachefly tag=' + by_tag['hk-002'] +
                      ' result=ok ms=100 score_ms=130.000', logs)
        self.assertNotIn('synthetic-private-uuid', logs)

    def test_all_hk_failed_backup_then_recovery(self):
        c, info = s_selection.select(nodes(), settings(), lambda n, s: None if n['tag'].startswith('hk-0') else 12, no_check)
        self.assertTrue(info['hk_fallback'])
        self.assertEqual(c['hk'][0]['tag'], 'hk-own-hy2')
        c, info = s_selection.select(nodes(), settings(), lambda n, s: 20, no_check)
        self.assertFalse(info['hk_fallback'])
        self.assertEqual(c['hk'][-1]['tag'], 'hk-own-hy2')
        self.assertNotEqual(c['hk'][0]['tag'], 'hk-own-hy2')

    def test_missing_region_policy(self):
        hk_only = [n for n in nodes() if n['tag'].startswith('HK')]
        # No Singapore candidates: fail closed, Singapore has no backup.
        with self.assertRaisesRegex(s_contracts.Invalid, 'singapore_unavailable'):
            s_selection.select(hk_only, settings(), lambda n, s: 2, no_check)
        # No all-failed/failed SG: fail closed too.
        with self.assertRaisesRegex(s_contracts.Invalid, 'singapore_unavailable'):
            s_selection.select(nodes(), settings(), lambda n, s: None, no_check)
        chosen, _ = s_selection.select(nodes(), settings(), lambda n, s: 2 if n['tag'].startswith('sg') else None, no_check)
        self.assertEqual(chosen['hk'], [])
        self.assertTrue(chosen['all'])

    def test_no_hong_kong_candidates_uses_backup(self):
        sg_only = [n for n in nodes() if n['tag'].startswith('SG')]
        chosen, info = s_selection.select(sg_only, settings(), lambda n, s: 2, no_check)
        self.assertTrue(info['hk_fallback'])
        self.assertEqual([n['tag'] for n in chosen['hk']], ['hk-own-hy2'])
        self.assertEqual(info['counts']['hk']['retained'], 0)
        self.assertEqual(info['counts']['own_hy2']['retained'], 1)
        self.assertEqual(info['counts']['hk']['tested'], 0)
        # Backup unreachable as well: still fail closed.
        chosen, _ = s_selection.select(sg_only, settings(),
            lambda n, s: None if n['tag'] == 'hk-own-hy2' else 2, no_check)
        self.assertEqual(chosen['hk'], [])
        self.assertEqual(len(chosen['all']), 2)

    def test_candidate_limit_refuses_truncation(self):
        s = settings(); s['max_candidates'] = 2
        with self.assertRaisesRegex(s_contracts.Invalid, 'candidate_limit'):
            s_selection.select(nodes(), s, lambda n, s: self.fail('must not probe'), no_check)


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
        self.assertEqual(s_profiles.foreign_rule_url('internal.invalid:8787', 'test_key', root['public_base_url']),
                         'https://example.invalid/sfa/api/rules/geoip-foreign.srs?key=test_key')
        self.assertEqual(s_profiles.foreign_rule_url('example.invalid', 'test_key'),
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
        c, _ = s_selection.select(nodes(), s, lambda n, s: 1, no_check)
        p = s_profiles.build_profile(s, c)
        r = p['route']['rules']
        self.assertEqual([x.get('outbound') for x in r[1:4]], ['wg-ipv6', 'direct', 'sg'])
        self.assertEqual(p['route']['final'], 'proxy')
        direct = p['route']['rule_set'][0]
        self.assertEqual(direct['tag'], 'force-direct')
        self.assertTrue(all(len(x) == 1 for x in direct['rules']))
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

    def test_file_based_diagnostics_are_fully_removed(self):
        for gone in ("DEBUG_LOG", "FAILED_PROFILE", "record_failure", "check_profile_or_record"):
            self.assertFalse(hasattr(s_constants, gone), gone + " should be gone")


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
