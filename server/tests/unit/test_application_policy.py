"""Application rule validation, precedence and redaction."""

import json
import unittest

from server import contracts as s_contracts
from server import redaction as s_redaction
from server import settings as s_settings
from server.explain import decision
from server.tests.fixtures.config import application_root, nodes
from server.tests.fixtures.v2_helpers import artifact


class PolicyTests(unittest.TestCase):
    def test_invalid_policies_are_rejected(self):
        mutations = [
            lambda r: r['devices'][0].pop('platform'),
            lambda r: r['devices'][0]['application_rules'][0].update(route='direct'),
            lambda r: r['devices'][0]['application_rules'][0].update(route='chain:missing'),
            lambda r: r['devices'][0]['application_rules'][0].update(force_proxy_chain='false'),
            lambda r: r['devices'][0]['application_rules'][0].update(package_name=['org.example.app']),
            lambda r: r['devices'][0]['application_rules'][0].update(process_name=[]),
            lambda r: r['shared']['proxy_chains']['private']['hops'][0].update(type='direct'),
            lambda r: r['shared']['proxy_chains']['private']['hops'][0].update(detour='direct'),
            lambda r: r['shared']['proxy_chains']['private'].update(hops=[]),
            lambda r: r['devices'][0]['services'].remove('resolver'),
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                root = application_root(); mutation(root)
                with self.assertRaises(s_contracts.Invalid): s_settings.device_settings(root)

    def test_forced_rules_precede_soft_rules_and_api_matches(self):
        root = application_root()
        root['devices'][0]['application_rules'].insert(0, {'id': 'path-direct', 'process_path': ['/usr/bin/curl'],
            'route': 'direct', 'force_proxy_chain': False})
        settings = s_settings.device_settings(root)['phone']
        ir = json.loads(artifact(settings, nodes()).ir)
        result = decision(ir, {'process_name': ['curl'], 'process_path': ['/usr/bin/curl']})
        self.assertTrue(result['force_proxy_chain'])
        self.assertEqual(result['rule_id'], 'browser')
        self.assertEqual(decision(ir, {'process_name': ['other']})['outcome'], 'unknown')
        with self.assertRaises(s_contracts.Invalid): decision(ir, {'process_name': ['curl', 'other']})
        root['devices'][0]['application_rules'].append(dict(root['devices'][0]['application_rules'][1], id='duplicate'))
        with self.assertRaisesRegex(s_contracts.Invalid, 'identity_conflict'): s_settings.device_settings(root)

    def test_chain_secrets_redacted(self):
        root = application_root()
        root['shared']['proxy_chains']['private']['hops'][0]['password'] = 'secret-chain-password'
        s_settings.device_settings(root)
        self.assertNotIn('secret-chain-password', s_redaction.scrub('error secret-chain-password'))
