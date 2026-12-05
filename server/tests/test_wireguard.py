"""Opt-in host WireGuard interfaces, without changing the legacy internal mode.

The real-core checks validate generated configuration, not Windows adapter
creation or peer-to-service reachability; those require a privileged host.
"""
import copy
import unittest

from server import constants as s_constants
from server import contracts as s_contracts
from server import probes as s_probes
from server.tests.reference import profiles as s_profiles
from server.tests.reference import selection as s_selection
from server import settings as s_settings
from server.tests.test_composition import composed
from server.tests.test_service import no_check, nodes, settings


class SystemWireGuardTests(unittest.TestCase):
    def system_settings(self, platform='windows', **wireguard):
        value = settings()
        value['platform'] = platform
        value['wireguard'].update(system=True, **wireguard)
        return value

    def profile(self, value):
        s_settings.validate(value)
        chosen, _ = s_selection.select(nodes(), value, lambda *_: 1, no_check)
        return s_profiles.build_profile(value, chosen)

    def assert_system_endpoint(self, profile, name='wg0', address='10.77.0.2/24'):
        endpoint, = profile['endpoints']
        self.assertEqual(endpoint['type'], 'wireguard')
        self.assertIs(endpoint['system'], True)
        self.assertEqual(endpoint['name'], name)
        self.assertEqual(endpoint['address'], [address])
        self.assertEqual(endpoint['peers'][0]['allowed_ips'], [s_constants.OVERLAY])
        for inbound in profile['inbounds']:
            if inbound['type'] == 'tun':
                self.assertIn(s_constants.OVERLAY, inbound['route_exclude_address'])

    def test_legacy_internal_mode_still_has_no_host_interface_or_tun_exclusion(self):
        for platform in (None, 'android', 'windows', 'linux'):
            for explicit_false in (False, True):
                with self.subTest(platform=platform, explicit_false=explicit_false):
                    value = settings()
                    if platform is not None:
                        value['platform'] = platform
                    if explicit_false:
                        value['wireguard']['system'] = False
                    profile = self.profile(value)
                    endpoint, = profile['endpoints']
                    self.assertIs(endpoint['system'], False)
                    self.assertNotIn('name', endpoint)
                    self.assertEqual(endpoint['address'], ['10.77.0.2/32'])
                    self.assertNotIn('route_exclude_address', profile['inbounds'][0])
                    s_probes.check_profile(profile)

    def test_windows_and_linux_system_mode_create_named_on_link_interface(self):
        for platform in ('windows', 'linux'):
            with self.subTest(platform=platform):
                value = self.system_settings(platform)
                before = copy.deepcopy(value)
                profile = self.profile(value)
                self.assert_system_endpoint(profile)
                self.assertEqual(value, before, 'compilation must not widen the device identity prefix')
                # The existing global-proxy ingress remains separate from wg0.
                self.assertEqual(profile['inbounds'][0]['address'],
                                 ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'])
                self.assertTrue(profile['inbounds'][0]['auto_route'])
                s_probes.check_profile(profile)

    def test_system_name_accepts_portable_ascii_names(self):
        for name in ('wg0', 'wg-private_1', 'a' * 15):
            with self.subTest(name=name):
                profile = self.profile(self.system_settings(name=name))
                self.assert_system_endpoint(profile, name=name)
                s_probes.check_profile(profile)

    def test_system_switch_is_strictly_boolean(self):
        for value in (None, 0, 1, 'true', 'false', [], {}):
            with self.subTest(value=value):
                config = self.system_settings()
                config['wireguard']['system'] = value
                with self.assertRaises(s_contracts.Invalid):
                    s_settings.validate(config)

    def test_system_mode_requires_a_supported_explicit_desktop_platform(self):
        for platform in (None, 'android', 'macos'):
            with self.subTest(platform=platform):
                config = self.system_settings(platform)
                with self.assertRaises(s_contracts.Invalid):
                    s_settings.validate(config)
        config = self.system_settings()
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
                    s_settings.validate(self.system_settings(name=name))

    def test_unknown_wireguard_options_are_not_forwarded_to_core(self):
        for field in ('interface_name', 'auto_route', 'listen_port', 'unexpected'):
            with self.subTest(field=field):
                config = self.system_settings()
                config['wireguard'][field] = 'wg0'
                with self.assertRaises(s_contracts.Invalid):
                    s_settings.validate(config)

    def test_system_compilation_widens_only_the_generated_interface_prefix(self):
        for address in ('10.77.0.5', '10.77.0.5/32'):
            with self.subTest(address=address):
                value = self.system_settings(address=address)
                profile = self.profile(value)
                self.assertEqual(value['wireguard']['address'], '10.77.0.5/32')
                self.assert_system_endpoint(profile, address='10.77.0.5/24')
                s_probes.check_profile(profile)
        with self.assertRaisesRegex(s_contracts.Invalid, 'wireguard_address_must_be_host_32'):
            s_settings.validate(self.system_settings(address='10.77.0.5/24'))

    def test_system_interface_rejects_network_and_broadcast_addresses(self):
        for address in ('10.77.0.0/32', '10.77.0.255/32'):
            with self.subTest(address=address):
                with self.assertRaisesRegex(s_contracts.Invalid, 'wireguard_system_host_address'):
                    s_settings.validate(self.system_settings(address=address))
        for address in ('10.77.0.1/32', '10.77.0.254/32'):
            with self.subTest(address=address):
                value = self.system_settings(address=address)
                profile = self.profile(value)
                self.assert_system_endpoint(profile, address=address.replace('/32', '/24'))
                s_probes.check_profile(profile)

    def test_system_settings_change_the_client_contract(self):
        legacy = settings()
        legacy['platform'] = 'windows'
        system = copy.deepcopy(legacy)
        system['wireguard']['system'] = True
        named = copy.deepcopy(system)
        named['wireguard']['name'] = 'wg-private'
        contracts = {s_profiles.client_contract(value) for value in (legacy, system, named)}
        self.assertEqual(len(contracts), 3)

    def test_full_and_client_variants_preserve_system_interface(self):
        value = self.system_settings(name='wg-private')
        base = self.profile(value)
        untouched = copy.deepcopy(base)
        for mode in ('global', 'blacklist', 'whitelist'):
            with self.subTest(mode=mode):
                value['mode'] = mode
                full = s_profiles.variant_profile(base, mode, True,
                    s_profiles.proxy_options({}), 'https://example.invalid/foreign.srs')
                client = s_profiles.client_variant(base, value,
                    foreign_url='https://example.invalid/foreign.srs')
                for profile in (full, client):
                    self.assert_system_endpoint(profile, name='wg-private')
                    self.assertEqual(profile['endpoints'], base['endpoints'])
                    s_probes.check_profile(profile)
        self.assertEqual(base, untouched)

    def test_legacy_proxyonly_variants_remove_system_interface_and_tun(self):
        base = self.profile(self.system_settings())
        for mode in ('global', 'blacklist', 'whitelist'):
            with self.subTest(mode=mode):
                profile = s_profiles.variant_profile(base, mode, False,
                    s_profiles.proxy_options({}), 'https://example.invalid/foreign.srs')
                self.assertNotIn('endpoints', profile)
                self.assertEqual([inbound['type'] for inbound in profile['inbounds']], ['mixed'])
                self.assertFalse(any(rule.get('outbound') == 'wg-ipv6'
                                     for rule in profile['route']['rules']))
                s_probes.check_profile(profile)
        self.assert_system_endpoint(base)

    def test_composed_devices_preserve_platform_and_system_settings_for_each_ingress(self):
        for platform in ('windows', 'linux'):
            for ingress in ('mixed', 'tun', 'both'):
                with self.subTest(platform=platform, ingress=ingress):
                    root = composed(['normal', 'resolver', 'overlay'])
                    device = root['devices'][0]
                    device.update(platform=platform, ingress=ingress,
                                  wireguard=self.system_settings(name='wg-private')['wireguard'])
                    before = copy.deepcopy(root)
                    value = s_settings.device_settings(root)['phone']
                    self.assertEqual(value['platform'], platform)
                    self.assertEqual(value['wireguard'], device['wireguard'])
                    profile = s_profiles.client_variant(self.profile(value), value)
                    self.assert_system_endpoint(profile, name='wg-private')
                    self.assertEqual([inbound['type'] for inbound in profile['inbounds']],
                                     {'mixed': ['mixed'], 'tun': ['tun'],
                                      'both': ['tun', 'mixed']}[ingress])
                    self.assertEqual(root, before)
                    s_probes.check_profile(profile)


if __name__ == '__main__':
    unittest.main()
