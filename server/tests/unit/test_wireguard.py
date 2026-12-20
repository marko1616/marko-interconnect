"""Validation and client contracts for host WireGuard interfaces."""

import copy
import unittest

from server import contracts as s_contracts
from server import settings as s_settings
from server.tests.fixtures.config import (
    settings,
    system_settings,
)
from server.tests.fixtures.v2_helpers import model_for, plan_for


class SystemWireGuardTests(unittest.TestCase):
    def test_system_switch_is_strictly_boolean(self):
        for value in (None, 0, 1, 'true', 'false', [], {}):
            with self.subTest(value=value):
                config = system_settings()
                config['wireguard']['system'] = value
                with self.assertRaises(s_contracts.Invalid):
                    s_settings.validate(config)

    def test_system_mode_requires_a_supported_explicit_desktop_platform(self):
        for platform in (None, 'android', 'macos'):
            with self.subTest(platform=platform):
                config = system_settings(platform)
                with self.assertRaises(s_contracts.Invalid):
                    s_settings.validate(config)
        config = system_settings()
        config.pop('platform')
        with self.assertRaises(s_contracts.Invalid):
            s_settings.validate(config)

    def test_interface_name_requires_system_mode(self):
        for explicit_false in (False, True):
            with self.subTest(explicit_false=explicit_false):
                config = settings()
                config['platform'] = 'windows'
                config['wireguard']['name'] = 'wg0'
                if explicit_false:
                    config['wireguard']['system'] = False
                with self.assertRaises(s_contracts.Invalid):
                    s_settings.validate(config)

    def test_invalid_interface_names_are_rejected(self):
        for name in (None, 0, True, [], {}, '', 'a' * 16, 'lo', 'Lo', 'tun0', 'TUN0', 'wg 0', 'wg.0',
                     'wg/0', 'wg\\0', 'wg:0', 'wg0\n', '網卡', 'ｗｇ０'):
            with self.subTest(name=name):
                with self.assertRaises(s_contracts.Invalid):
                    s_settings.validate(system_settings(name=name))

    def test_unknown_wireguard_options_are_not_forwarded_to_core(self):
        for field in ('interface_name', 'auto_route', 'listen_port', 'unexpected'):
            with self.subTest(field=field):
                config = system_settings()
                config['wireguard'][field] = 'wg0'
                with self.assertRaises(s_contracts.Invalid):
                    s_settings.validate(config)

    def test_system_settings_change_the_client_contract(self):
        legacy = settings()
        legacy['platform'] = 'windows'
        system = copy.deepcopy(legacy)
        system['wireguard']['system'] = True
        named = copy.deepcopy(system)
        named['wireguard']['name'] = 'wg-private'
        contracts = {plan_for(model_for(value)).contract for value in (legacy, system, named)}
        self.assertEqual(len(contracts), 3)


if __name__ == '__main__':
    unittest.main()
