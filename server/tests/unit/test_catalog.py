"""Subscription parsing, naming, transport doubles and pool selection."""

import copy
import json
import subprocess
import time
import unittest
from unittest.mock import patch

from server import constants as s_constants
from server import contracts as s_contracts
from server import settings as s_settings
from server import subscriptions as s_subscriptions
from server import transport as s_transport
from server.tests.fixtures.catalog import documented_rules, multi_settings
from server.tests.fixtures.config import no_check, nodes, settings
from server.tests.fixtures.v2_helpers import compile_effective, measured_catalog


class CatalogTests(unittest.TestCase):
    def test_protocol_skip_never_bypasses_node_checks(self):
        summary = b'generated 1 nodes with 1 warnings\nconfig path: nodes.json\n'
        warning = b'warning: skip name: protocol ssr excluded\n'
        for bad in [warning, summary + warning * 2, summary + b'warning: bad data',
                    summary + warning + b'unexpected line']:
            with self.assertRaisesRegex(s_contracts.Invalid, 'conversion_warning'):
                s_transport.protocol_skips(bad)
        for field in ['detour', 'domain_resolver']:
            def checked(args, *a, **kw):
                with open(args[-1], 'w') as output:
                    json.dump([{'type': 'vmess', 'tag': 'n', 'server': 'localhost', field: 'x'}], output)
                return subprocess.CompletedProcess(args, 0, stderr=summary + warning)
            with patch.object(s_transport, 'checked', checked):
                with self.assertRaisesRegex(s_contracts.Invalid, 'dependent_node'):
                    s_transport.convert(b'feed')

    def test_source_rules_do_not_inherit_shared_but_legacy_does(self):
        s = multi_settings()
        s['rename_rules'] = [{'pattern': '(.*)', 'replacement': 'SHARED-$1'}]
        s['subscriptions'][1]['rename_rules'] = []
        self.assertEqual([v['rename_rules'] for v in s_subscriptions.subscription_sources(s)], [[], []])
        converted, metadata, _ = s_subscriptions.collect_subscriptions(s, lambda _: b'feed', lambda _: nodes())
        chosen, _ = measured_catalog(converted, s, lambda *_: 1, no_check, metadata=metadata)
        self.assertIn('HK a', [r['display_name'] for r in chosen.document()['nodes']])
        legacy = settings(); legacy['rename_rules'] = s['rename_rules']
        self.assertEqual(s_subscriptions.subscription_sources(legacy)[0]['rename_rules'], s['rename_rules'])

    def test_source_counters_are_independent_and_collisions_remain_unique(self):
        s = multi_settings()
        for src in s['subscriptions']:
            src['rename_rules'] = [{'pattern': '(HK|SG).*', 'replacement': '$1-$index'}]
        def convert(data):
            offset = 100 if data == b'first' else 200
            return [dict(n, server_port=offset + i) for i, n in enumerate(nodes())]
        def names():
            converted, metadata, _ = s_subscriptions.collect_subscriptions(
                s, lambda src: src['name'].encode(), convert)
            chosen, _ = measured_catalog(converted, s, lambda *_: 1, no_check, metadata=metadata)
            return {n['server_port']: n['tag'] for n in [r['connection'] for r in chosen.document()['nodes']] if n['type'] == 'socks'}
        both = names()
        self.assertEqual(both[100], 'HK-001')
        self.assertEqual(both[200], 'HK-001 [2]')
        self.assertEqual(both[202], 'HK-003 [2]')
        self.assertEqual(len(set(both.values())), len(both))
        s['subscriptions'].pop(0)
        alone = names()
        self.assertEqual(alone[200], 'HK-001')
        self.assertEqual(alone[202], 'HK-003')

    def test_curl_treats_braces_and_brackets_as_one_literal_url(self):
        source = s_subscriptions.subscription_sources(multi_settings())[0]
        source['subscription_url'] += '?filter[region]={hk,sg}'
        def run(command, **kwargs):
            self.assertIn('--globoff', command)
            self.assertIn(source['subscription_url'], kwargs['input'].decode())
            return subprocess.CompletedProcess(command, 0, b'body\n200', b'')
        with patch.object(subprocess, 'run', side_effect=run):
            self.assertEqual(s_transport.fetch(source, attempts=1), b'body')

    def test_explicit_curl_user_agent_is_forwarded_without_exposing_url(self):
        s = multi_settings()
        s['subscriptions'][0]['user_agent'] = 'curl/8.10.1'
        source = s_subscriptions.subscription_sources(s)[0]
        def run(command, **kwargs):
            self.assertEqual(command[command.index('--user-agent') + 1], 'curl/8.10.1')
            self.assertNotIn(source['subscription_url'], repr(command))
            self.assertIn(source['subscription_url'], kwargs['input'].decode())
            return subprocess.CompletedProcess(command, 0, b'body\n200', b'')
        with patch.object(subprocess, 'run', side_effect=run):
            self.assertEqual(s_transport.fetch(source), b'body')

    def test_legacy_and_multi_source_validation(self):
        s_settings.validate(settings())
        s = multi_settings()
        s_settings.validate(s)
        source = s_subscriptions.subscription_sources(s)[0]
        self.assertEqual(source['subscription_fetch_method'], 'curl')
        self.assertEqual(source['subscription_user_agent'], '')
        for update, code in [({'subscriptions': []}, 'subscriptions_list'),
                             ({'subscription_url': 'https://bad.invalid'}, 'subscription_source_conflict'),
                             ({'probe_interval_seconds': 0}, 'invalid_probe_interval_seconds'),
                             ({'rename_rules': [{'pattern': '(', 'replacement': '$1'}]}, 'rename_pattern'),
                             ({'rename_rules': [{'pattern': '(a)', 'replacement': '$2'}]}, 'rename_capture'),
                             ({'rename_rules': [{'pattern': '(a)', 'replacement': '$bogus'}]}, 'rename_replacement')]:
            bad = copy.deepcopy(s); bad.update(update)
            with self.subTest(code=code), self.assertRaisesRegex(s_contracts.Invalid, '^' + code + '$'):
                s_settings.validate(bad)

    def test_source_urls_names_and_agents_fail_safely(self):
        for entry in ({'url': 'http://bad.invalid'}, {'url': 'https://user:pass@bad.invalid'},
                      {'url': 'https://bad.invalid:99999'}, {'url': 'https://bad.invalid', 'user_agent': 'x\ny'},
                      {'url': 'https://bad.invalid', 'name': 'space name'},
                      {'url': 'https://bad.invalid', 'fetch_method': 'shell'}):
            s = multi_settings(); s['subscriptions'] = [entry]
            with self.subTest(entry=entry), self.assertRaises(s_contracts.Invalid):
                s_settings.validate(s)

    def test_merge_sources_deduplicate_exact_aliases_without_losing_regions(self):
        s = multi_settings()
        result, metadata, reports = s_subscriptions.collect_subscriptions(s, lambda _: b'fixture', lambda _: nodes())
        self.assertEqual(len(result), 10)  # acquisition retains source provenance; CatalogService deduplicates
        self.assertEqual(len(reports), 2)
        self.assertEqual(metadata['SG a']['original'], 'SG a')
        self.assertEqual(len({n['tag'] for n in result}), 10)

    def test_source_name_collision_and_per_source_rename(self):
        s = multi_settings()
        s['subscriptions'][0]['rename_rules'] = [{'pattern': '(HK) (a)', 'replacement': '$2-$1-$index'}]
        def convert(data):
            return [dict(nodes()[0], server_port=9 if data == b'first' else 10)]
        result, metadata, _ = s_subscriptions.collect_subscriptions(s, lambda src: src['name'].encode(), convert)
        self.assertEqual(len({n['tag'] for n in result}), 2)
        self.assertEqual({v['original'] for v in metadata.values()}, {'HK a'})
        self.assertEqual(metadata['HK a']['rename_rules'][0]['replacement'], '$2-$1-$index')

    def test_partial_outage_does_not_expose_subscription(self):
        s = multi_settings()
        def fetch(src):
            if src['name'] == 'first':
                raise RuntimeError(src['subscription_url'])
            return b'fixture'
        with self.assertLogs(s_constants.LOG, level='WARNING') as captured:
            result, _, reports = s_subscriptions.collect_subscriptions(s, fetch, lambda _: nodes())
        self.assertEqual(len(result), 5)
        self.assertEqual([x['status'] for x in reports], ['failed', 'ok'])
        self.assertNotIn('private-token', '\n'.join(captured.output) + json.dumps(reports))

    def test_curl_input_hides_url_and_preserves_empty_user_agent(self):
        source = s_subscriptions.subscription_sources(multi_settings())[0]
        def run(command, **kwargs):
            self.assertNotIn(source['subscription_url'], repr(command))
            self.assertIn(source['subscription_url'], kwargs['input'].decode())
            self.assertNotIn('--user-agent', command)
            return subprocess.CompletedProcess(command, 0, b'base64-body\n200', b'')
        with patch.object(subprocess, 'run', side_effect=run):
            self.assertEqual(s_transport.fetch(source), b'base64-body')

    def test_curl_failure_retries_without_echoing_stderr(self):
        source = s_subscriptions.subscription_sources(multi_settings())[0]
        response = subprocess.CompletedProcess([], 22, b'\n403', source['subscription_url'].encode())
        with patch.object(subprocess, 'run', return_value=response) as run, \
                patch.object(time, 'sleep'), self.assertLogs(s_constants.LOG, level='WARNING') as logs:
            with self.assertRaisesRegex(s_contracts.Invalid, 'subscription_fetch_failed'):
                s_transport.fetch(source)
        self.assertEqual(run.call_count, 3)
        self.assertNotIn('private-token', '\n'.join(logs.output))


class RenameAndPoolTests(unittest.TestCase):
    def test_documented_rules_cover_both_feeds_and_display_types(self):
        tag_rules, aws_rules = documented_rules()
        s_subscriptions.validate_rename_rules(tag_rules); s_subscriptions.validate_rename_rules(aws_rules)
        tag_cases = [
            ('🇭🇰 香港 01丨1x HK', '香港-普通-001', '普通'),
            ('🇭🇰 香港家宽 01丨1x HK', '香港-家宽-001', '家宽'),
            ('🇭🇰 香港家宽 02丨1x HK', '香港-家宽-002', '家宽'),
            ('🇸🇬 新加坡家宽 01丨10x SG', '新加坡-家宽-001', '家宽'),
            ('🇺🇸 美国-纽约 01丨1x US', '美国-纽约-普通-001', '普通'),
            ('🇺🇸 美国-家宽 01丨5x US', '美国-家宽-001', '家宽'),
            ('🇯🇵 日本蜂窝5G丨10x JP', '日本-蜂窝5G-001', '蜂窝5G'),
            ('🇯🇵 日本星链丨10x JP', '日本-星链-001', '星链'),
            ('🇺🇸 美国-实验节点丨1x US', '美国-实验节点-001', '实验节点'),
            ('🇨🇦 加拿大-家宽 02丨1x CA', '加拿大-家宽-001', '家宽'),
            ('🇧🇴 玻利维亚住宅丨5x BO', '玻利维亚-住宅-001', '住宅'),
            ('🇭🇰 香港游戏丨2x HK', '香港-游戏-001', '游戏'),
            ('香港 01丨1x HK', '香港-普通-002', '普通'),
            ('🇭🇰香港家宽 03丨1x HK', '香港-家宽-003', '家宽')]
        counters = {}
        for raw, name, kind in tag_cases:
            with self.subTest(raw=raw):
                self.assertEqual(s_subscriptions.rename_node(raw, tag_rules, counters), (name, kind))
        counters = {}
        for raw, expected in [('🇸🇬AWS新加坡04 | 电信移动', '新加坡-AWS-001'),
                              ('🇸🇬 AWS 新加坡03丨电信', '新加坡-AWS-002'),
                              ('🇯🇵AWS日本09 | 电信移动', '日本-AWS-001')]:
            self.assertEqual(s_subscriptions.rename_node(raw, aws_rules, counters), (expected, 'AWS'))
        self.assertEqual(s_subscriptions.rename_node('unmatched name', aws_rules, counters), ('unmatched name', ''))

    def test_capture_validation_rejects_missing_defaults_and_oversized_references(self):
        for defaults in ([], {'0': 'x'}, {'3': 'x'}, {'02': 'x'}, {'2': 3}, {'2': 'bad\n'}):
            with self.subTest(defaults=defaults), self.assertRaisesRegex(s_contracts.Invalid, 'rename_capture_defaults'):
                s_subscriptions.validate_rename_rules([{'pattern': '(a)(b)?', 'replacement': '$1-$2',
                                         'capture_defaults': defaults}])
        with self.assertRaisesRegex(s_contracts.Invalid, 'rename_replacement'):
            s_subscriptions.validate_rename_rules([{'pattern': '(a)' * 10, 'replacement': '$100'}])

    def test_empty_capture_defaults_drive_both_name_and_display_type(self):
        rule = {'pattern': r'^(香港)(家宽)? .*$', 'replacement': '$1-$2-$index',
                'capture_defaults': {'2': '普通'}}
        s_subscriptions.validate_rename_rules([rule])
        self.assertEqual(s_subscriptions.rename_node('香港 01', [rule], {}), ('香港-普通-001', '普通'))
        self.assertEqual(s_subscriptions.rename_node('香港家宽 01', [rule], {}), ('香港-家宽-001', '家宽'))
        # Capture contents and defaults are literal; never recursively expanded.
        rule['capture_defaults']['2'] = '$index'
        self.assertEqual(s_subscriptions.rename_node('香港 01', [rule], {}), ('香港-$index-001', '$index'))

    def test_configurable_captures_replacement_and_per_type_numbering(self):
        rules = [{'pattern': r'^(香港|新加坡)(家宽|普通).*$', 'replacement': '$1-$2-$index'}]
        counters = {}
        self.assertEqual(s_subscriptions.rename_node('香港家宽 01', rules, counters), ('香港-家宽-001', '家宽'))
        self.assertEqual(s_subscriptions.rename_node('香港家宽 02', rules, counters), ('香港-家宽-002', '家宽'))
        self.assertEqual(s_subscriptions.rename_node('新加坡普通 01', rules, counters), ('新加坡-普通-001', '普通'))
        swapped = [{'pattern': '(a)(b)', 'replacement': '$2/$1/$index/$$'}]
        self.assertEqual(s_subscriptions.rename_node('ab', swapped, {}), ('b/a/001/$', 'b'))

    def test_health_counts_do_not_mix_own_hy2_with_subscription_hk(self):
        for own_live in (True, False):
            chosen, report = measured_catalog(nodes(), settings(),
                lambda n, _: None if n['tag'] == 'hk-own-hy2' and not own_live else 1, no_check)
            counts = report['counts']
            for group in ('hk', 'sg', 'other', 'own_hy2', 'all'):
                self.assertLessEqual(counts[group]['retained'], counts[group]['healthy'])
                self.assertLessEqual(counts[group]['healthy'], counts[group]['tested'])
            self.assertEqual(counts['all']['healthy'],
                             sum(counts[group]['healthy'] for group in ('hk', 'sg', 'other', 'own_hy2')))
            self.assertEqual(counts['all']['retained'], len(chosen.document()['nodes']))

    def test_dead_own_hy2_is_not_in_any_selector(self):
        chosen, info = measured_catalog(nodes(), settings(),
            lambda n, _: None if n['tag'] == 'hk-own-hy2' else 1, no_check)
        self.assertFalse(info['own_hy2_healthy'])
        self.assertNotIn('hk-own-hy2', json.dumps(compile_effective(settings(), chosen)))

    def test_missing_or_failed_sg_never_uses_general_pool(self):
        with self.assertRaisesRegex(s_contracts.Invalid, 'singapore_unavailable'):
            s = settings()
            catalog, _ = measured_catalog(nodes() + [dict(nodes()[0], tag='Japan',server_port=5432)], s,
                lambda n, _: None if n['tag'].startswith('SG ') else 1, no_check)
            compile_effective(s, catalog)


if __name__ == '__main__':
    unittest.main()
