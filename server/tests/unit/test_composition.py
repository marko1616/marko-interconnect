"""Service reference and policy validation."""

import copy
import unittest

from server import contracts as s_contracts
from server import settings as s_settings
from server.tests.fixtures.config import composed


class CompositionTests(unittest.TestCase):
    def test_bad_references_duplicate_kinds_and_conflicting_legacy_settings_rejected(self):
        cases = [(['missing'], 'client_services'), (['normal', 'normal'], 'client_services'),
                 (['normal', 'other-proxy'], 'duplicate_service_type')]
        for names, code in cases:
            root = composed(names); root['services']['other-proxy'] = {'type': 'proxy'}
            with self.assertRaisesRegex(s_contracts.Invalid, code): s_settings.device_settings(root)
        root = composed(); root['shared']['direct'] = copy.deepcopy(s_settings.EMPTY_RULES)
        with self.assertRaisesRegex(s_contracts.Invalid, 'composition_legacy_conflict'): s_settings.device_settings(root)
        root = composed(['overlay'])
        with self.assertRaisesRegex(s_contracts.Invalid, 'wireguard_service_config'): s_settings.device_settings(root)
        root = composed(['resolver']); root['devices'][0]['mode'] = 'blacklist'
        with self.assertRaisesRegex(s_contracts.Invalid, 'mode_requires_proxy'): s_settings.device_settings(root)

    def test_invalid_source_policy_and_startup_interval_rejected(self):
        for fields, code in [({'update_policy': 'start'}, 'subscription_update_policy'),
                             ({'update_policy': 'startup', 'interval_seconds': 60}, 'startup_interval_conflict'),
                             ({'update_policy': 'poll', 'interval_seconds': True}, 'subscription_interval')]:
            root = composed(); root['shared']['subscriptions'][0].update(fields)
            with self.assertRaisesRegex(s_contracts.Invalid, code): s_settings.device_settings(root)


if __name__ == '__main__':
    unittest.main()
