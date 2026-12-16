"""Settings, devices and sample nodes shared by server tests."""

import base64
import copy
import json

from server.tests.fixtures import ROOT


def settings():
    root = json.loads((ROOT / 'server/templates/private-config/settings.json').read_bytes())
    s = root['shared']
    # Exercise legacy compatibility with the new composition-first template.
    s['direct'] = root['services']['bypass']['rules']
    s['dns_hosts'] = root['services']['resolver']['hosts']
    s['own_hy2'] = {'server': '', 'server_port': 443, 'password': '', 'tls': {}}
    s.pop('subscriptions', None)
    s['subscription_user_agent'] = 'v2rayNG'
    s.update(api_key='test_' + 'x' * 40, subscription_url='https://subscription.example.invalid/feed')
    s['wireguard'] = {'address': '10.77.0.2/32', 'private_key': '', 'peer_public_key': '',
                      'endpoint': 'wg.example.invalid', 'port': 51820, 'mtu': 1280}
    s['wireguard'].update(address='10.77.0.2/32', private_key=base64.b64encode(bytes(range(32))).decode(),
                          peer_public_key=base64.b64encode(bytes(range(1, 33))).decode(), endpoint='wg.example.invalid')
    s['own_hy2'].update(server='hk.example.invalid', password='synthetic-password',
                        tls={'enabled': True, 'server_name': 'hk.example.invalid'})
    s['direct'] = json.loads((ROOT / 'server/data/direct.json').read_bytes())
    s['singapore'] = {'domain': ['exact.example.invalid'], 'domain_suffix': ['sg.example.invalid'],
                      'ip_cidr': ['203.0.113.0/24', '2001:db8::/32']}
    return s


def root_settings(s=None):
    s = copy.deepcopy(s if s is not None else settings())
    device = {'id': 'phone', 'api_key': s.pop('api_key')}
    if 'wireguard' in s:
        device['wireguard'] = s.pop('wireguard')
    return {'devices': [device],
            'shared': s}


def add_second_device(root):
    other = copy.deepcopy(root['devices'][0])
    other.update(id='tablet', api_key='tablet_' + 'y' * 40)
    other['wireguard'].update(address='10.77.0.3/32',
                              private_key=base64.b64encode(bytes(range(32, 64))).decode())
    root['devices'].append(other)
    return root


def nodes():
    return [{'type': 'socks', 'tag': tag, 'server': '127.0.0.1', 'server_port': 9+i, 'version': '5'}
            for i,tag in enumerate(['HK a', 'HK b', 'HK c', 'SG a', 'SG b'])]


def no_check(p):
    pass


def composed(names=('normal', 'sg-business', 'resolver', 'bypass')):
    root = root_settings()
    shared = root['shared']
    shared.pop('subscription_url'); shared.pop('subscription_user_agent')
    shared['subscriptions'] = [
        {'name': 'tag', 'url': 'https://tag.example.invalid/secret', 'update_policy': 'startup'},
        {'name': 'other', 'url': 'https://other.example.invalid/secret', 'update_policy': 'poll',
         'interval_seconds': 120}]
    root['services'] = {
        'normal': {'type': 'proxy'},
        'sg-business': {'type': 'singapore', 'rules': shared.pop('singapore')},
        'resolver': {'type': 'dns', 'hosts': shared.pop('dns_hosts', {})},
        'bypass': {'type': 'direct', 'rules': shared.pop('direct')},
        'overlay': {'type': 'wireguard'}}
    root['devices'][0].pop('wireguard')
    root['devices'][0].update(services=list(names), mode='global', ingress='mixed')
    shared['own_hy2'] = None
    shared['probe_interval_seconds'] = 60
    return root


def application_root(platform='linux'):
    root = composed()
    root['shared']['proxy_chains'] = {'private': {'hops': [
        {'type': 'http', 'server': '127.0.0.1', 'server_port': 19001},
        {'type': 'http', 'server': '127.0.0.1', 'server_port': 19002}]}}
    matcher = 'package_name' if platform == 'android' else 'process_name'
    root['devices'][0].update(platform=platform, application_rules=[
        {'id': 'browser', matcher: ['org.example.browser' if platform == 'android' else 'curl'],
         'route': 'chain:private', 'force_proxy_chain': True}])
    return root


def four_devices():
    root = composed(("normal", "resolver", "bypass", "overlay"))
    template = root_settings()["devices"][0]["wireguard"]
    devices = []
    for i in range(4):
        d = copy.deepcopy(root["devices"][0])
        d["id"] = f"device-{i}"
        d["api_key"] = str(i) * 40
        d["destination_rules"] = [
            {
                "match": {
                    "domain": ["fixed.example.invalid"],
                    "ip_cidr": [],
                    "domain_suffix": [],
                },
                "route": "country:SGP",
            }
        ]
        if i:
            d["wireguard"] = dict(
                template,
                address=f"10.77.0.{i + 1}/32",
                private_key=base64.b64encode(bytes([i]) * 32).decode(),
            )
            d["ingress"] = "both"
            if i == 1:
                d.update(platform="windows")
                d["wireguard"].update(system=True, name="wg0")
        else:
            d["services"].remove("overlay")
        devices.append(d)
    root["devices"] = devices
    return root


def system_settings(platform='windows', **wireguard):
    value = settings()
    value['platform'] = platform
    value['wireguard'].update(system=True, **wireguard)
    return value
