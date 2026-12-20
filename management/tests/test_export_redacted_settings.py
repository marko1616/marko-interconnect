"""Synthetic-only exporter confidentiality, structure and filesystem contracts."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from scripts.export_redacted_settings import ExportError, export_settings, main, redact


def sample():
    return {
        'public_base_url': 'https://private-host.example/secret-prefix',
        'shared': {
            'subscriptions': [{'name': 'secret-source', 'url': 'https://secret-feed.example/path?token=secret-token',
                'user_agent': 'private-agent', 'fetch_method': 'curl', 'update_policy': 'startup',
                'rename_rules': [{'pattern': 'private-pattern', 'replacement': 'private-replacement',
                                  'capture_defaults': {'1': 'private-default'}}]}],
            'top_k': 3, 'refresh_seconds': 300, 'country_selectors': {'format': 'alpha3'},
            'manual_nodes': ['vless://private-uuid@private-node.example:443#private-fragment'],
            'own_hy2': {'server': 'private-node.example', 'server_port': 443, 'password': 'private-password',
                        'tls': {'enabled': True, 'server_name': 'private-node.example'}},
            'proxy_chains': {'secret-chain': {'hops': [{'type': 'socks', 'server': 'private-node.example',
                'server_port': 1080, 'username': 'private-user', 'password': 'private-password',
                'unexpected-secret-key': {'Authorization': 'private-token'}}]}}},
        'services': {'secret-service': {'type': 'proxy'}, 'secret-dns': {'type': 'dns',
            'hosts': {'a.private-domain.example': ['192.0.2.42']}}},
        'devices': [{'id': 'secret-device', 'api_key': 'private-api-key', 'services': ['secret-service', 'secret-dns'],
            'mode': 'whitelist', 'platform': 'linux', 'ingress': 'both',
            'wireguard': {'address': '10.77.0.23/32', 'private_key': 'private-wg-key',
                'peer_public_key': 'private-peer-key', 'endpoint': '2001:db8::123', 'port': 51820,
                'mtu': 1280, 'system': True, 'name': 'private-interface'},
            'application_rules': [{'id': 'private-rule-id', 'process_path': ['/home/private-user/private-app'],
                                  'route': 'chain:secret-chain', 'force_proxy_chain': True}],
            'destination_rules': [{'match': {'domain': ['a.private-domain.example'],
                'domain_suffix': ['private-domain.example'], 'ip_cidr': ['192.0.2.0/24'],
                'domain_regex': ['private-regex']}, 'route': 'country:SGP'}]}],
        'unknown-private-field': {'nested-private-name': [123456789, 'private-extra', True]}}


class ExportTests(unittest.TestCase):
    def test_free_text_and_unknown_names_do_not_escape(self):
        text = json.dumps(redact(sample()))
        for sentinel in ('private-', 'secret-', '192.0.2', '10.77.0.23', '2001:db8',
                         'Authorization', '123456789'):
            self.assertNotIn(sentinel, text)

    def test_shape_order_enums_and_numeric_options(self):
        data = redact(sample()); s = data['settings']
        self.assertFalse(data['_export']['deployable'])
        self.assertEqual(s['shared']['top_k'], 3)
        self.assertEqual(s['shared']['subscriptions'][0]['update_policy'], 'startup')
        self.assertEqual(s['devices'][0]['mode'], 'whitelist')
        self.assertEqual(s['devices'][0]['wireguard']['address']['prefixlen'], 32)
        self.assertEqual(s['devices'][0]['wireguard']['endpoint']['family'], 6)
        self.assertEqual(s['shared']['manual_nodes'][0]['scheme'], 'vless')
        self.assertEqual(list(s)[:4], ['public_base_url', 'shared', 'services', 'devices'])
        self.assertTrue(list(s)[4].startswith('UNKNOWN_FIELD_'))

    def test_references_and_repeated_secrets(self):
        s = redact(sample())['settings']
        self.assertEqual(s['devices'][0]['services'], list(s['services']))
        chain = next(iter(s['shared']['proxy_chains']))
        self.assertEqual(s['devices'][0]['application_rules'][0]['route'], 'chain:' + chain)
        self.assertEqual(s['shared']['own_hy2']['password'], s['shared']['proxy_chains'][chain]['hops'][0]['password'])

    def test_domain_suffix_and_hosts_relationship(self):
        s = redact(sample())['settings']
        match = s['devices'][0]['destination_rules'][0]['match']
        self.assertTrue(match['domain'][0].endswith('.' + match['domain_suffix'][0]))
        self.assertEqual(next(iter(s['services']['SERVICE_0002']['hosts'])), match['domain'][0])

    def test_original_object_is_unchanged(self):
        root=sample(); before=copy.deepcopy(root)
        redact(root)
        self.assertEqual(root,before)

    def test_bad_values_in_known_fields_are_hidden(self):
        root=sample(); root['devices'][0]['mode']='private-mode'
        root['shared']['top_k']='private-number';root['devices'][0]['wireguard']['system']='private-bool'
        text=json.dumps(redact(root)); self.assertNotIn('private-',text)

    def test_legacy_fields_and_empty_values(self):
        root={'devices':[{'id':'secret-device','api_key':'secret-api'}],
              'shared':{'subscription_url':'https://private.example/token', 'subscription_user_agent':'',
                        'direct':{'ip_cidr':[],'domain':[],'domain_suffix':[]}, 'singapore':{},'own_hy2':None}}
        s=redact(root)['settings'];self.assertEqual(s['shared']['subscription_user_agent'],'')
        self.assertIsNone(s['shared']['own_hy2']);self.assertEqual(s['shared']['direct']['domain'],[])
        self.assertNotIn('private.example',json.dumps(s))

    def test_unknown_containers_and_secret_numeric_values(self):
        root=sample();root['devices'][0]['api_key']=1234567890123
        root['shared']['own_hy2']['server_port']=987654321
        self.assertNotIn('1234567890123',json.dumps(redact(root)))
        self.assertNotIn('987654321',json.dumps(redact(root)))

    def test_file_export_preserves_original_and_is_private(self):
        with tempfile.TemporaryDirectory() as td:
            source=Path(td)/'settings.json';raw=json.dumps(sample()).encode();source.write_bytes(raw)
            before=source.stat().st_mtime_ns
            out=export_settings(source)
            self.assertEqual(out.name,'settings.redacted.json')
            self.assertEqual(source.read_bytes(),raw);self.assertEqual(source.stat().st_mtime_ns,before)
            self.assertFalse(json.loads(out.read_bytes())['_export']['deployable'])
            if os.name=='posix': self.assertEqual(out.stat().st_mode & 0o777,0o600)

    def test_existing_output_and_source_are_never_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            source=Path(td)/'settings.json';source.write_text(json.dumps(sample()))
            out=export_settings(source);original=out.read_bytes()
            with self.assertRaises(FileExistsError):export_settings(source)
            with self.assertRaises(ExportError):export_settings(source,source)
            self.assertEqual(out.read_bytes(),original)

    def test_symlink_input_and_output_refused(self):
        with tempfile.TemporaryDirectory() as td:
            source=Path(td)/'settings.json';source.write_text(json.dumps(sample()))
            link=Path(td)/'link';link.symlink_to(source)
            with self.assertRaises(ExportError):export_settings(link)
            with self.assertRaises(ExportError):export_settings(source,link)

    def test_hardlink_output_refused(self):
        with tempfile.TemporaryDirectory() as td:
            source=Path(td)/'settings.json';source.write_text(json.dumps(sample()))
            out=Path(td)/'copy';os.link(source,out);raw=source.read_bytes()
            with self.assertRaises(FileExistsError):export_settings(source,out)
            self.assertEqual(source.read_bytes(),raw)

    def test_duplicate_keys_and_nonfinite_json_refused(self):
        for raw in ('{"shared":{},"devices":[],"shared":{}}', '{"shared":{},"devices":[],"x":NaN}'):
            with tempfile.TemporaryDirectory() as td:
                source=Path(td)/'settings.json';source.write_text(raw)
                with self.assertRaises(ExportError):export_settings(source)
                self.assertFalse((Path(td)/'settings.redacted.json').exists())

    def test_invalid_input_errors_never_echo_values(self):
        with tempfile.TemporaryDirectory() as td:
            source=Path(td)/'settings.json';source.write_text('{"secret-material":broken}')
            capture=io.StringIO()
            with contextlib.redirect_stdout(capture):code=main(['--source',str(source)])
            self.assertEqual(code,1);self.assertNotIn('secret-material',capture.getvalue())
            self.assertNotIn(td,capture.getvalue())

    def test_wrong_root_is_rejected(self):
        for root in ([],{}, {'shared':{},'devices':'private-value'}):
            with self.assertRaises(ExportError):redact(root)
