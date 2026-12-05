"""Application contracts and genuine loopback two-hop/process routing."""
from server import constants as s_constants
from server import contracts as s_contracts
from server import http_api as s_http_api
from server import probes as s_probes
from server.tests.reference import profiles as s_profiles
from server import publisher as s_publisher
from server import redaction as s_redaction
from server.tests.reference import selection as s_selection
from server import settings as s_settings
from server import storage as s_storage
from server.tests.reference import queries as p_policy_queries
import copy
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

from server.tests.test_composition import composed
from server.tests.test_service import no_check, nodes
from server.tests.test_network import Proxy
from server.tests.v2_helpers import compile_effective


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


class PolicyTests(unittest.TestCase):
    def test_platforms_modes_and_legacy_variants_pass_real_core(self):
        chosen = s_selection.select(nodes(), s_settings.device_settings(composed())['phone'], lambda *_: 1, no_check)[0]
        for platform in ('android', 'linux', 'windows'):
            settings = s_settings.device_settings(application_root(platform))['phone']
            for mode in ('global', 'blacklist', 'whitelist'):
                settings['mode'] = mode
                base = s_profiles.build_profile(settings, chosen)
                profile = s_profiles.client_variant(base, settings, foreign_url='https://example.invalid/rule.srs')
                s_probes.check_profile(profile)
                rules = profile['route']['rules']
                app = next(i for i, r in enumerate(rules) if r.get('outbound') == 'dispatcher-chain-private-1')
                direct = next(i for i, r in enumerate(rules) if r.get('outbound') == 'direct')
                self.assertLess(app, direct)
                self.assertEqual(next(n for n in profile['outbounds'] if n['tag'] == 'dispatcher-chain-private-1')['detour'],
                                 'dispatcher-chain-private-0')
                self.assertTrue(any(r.get('server') == 'dispatcher-dns-chain-private' for r in profile['dns']['rules']))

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
        result = p_policy_queries.decision(settings, {'process_name': ['curl'], 'process_path': ['/usr/bin/curl']})
        self.assertTrue(result['force_proxy_chain'])
        self.assertEqual(result['rule_id'], 'browser')
        self.assertFalse(p_policy_queries.decision(settings, {'process_name': ['other']})['matched'])
        with self.assertRaises(s_contracts.Invalid): p_policy_queries.decision(settings, {'process_name': ['curl', 'other']})
        root['devices'][0]['application_rules'].append(dict(root['devices'][0]['application_rules'][1], id='duplicate'))
        with self.assertRaisesRegex(s_contracts.Invalid, 'identity_conflict'): s_settings.device_settings(root)

    def test_chain_secrets_redacted(self):
        root = application_root()
        root['shared']['proxy_chains']['private']['hops'][0]['password'] = 'secret-chain-password'
        s_settings.device_settings(root)
        self.assertNotIn('secret-chain-password', s_redaction.scrub('error secret-chain-password'))


class PolicyApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name); self.root = application_root()
        s_storage.atomic_write(self.path / 'settings.json', s_storage.encode(self.root))
        self.publisher = s_publisher.Publisher(self.path / 'settings.json', self.path / 'snapshot.json',
            fetcher=lambda _: b'feed', converter=lambda _: nodes(), measure=lambda *_: 1, checker=no_check)
        self.assertTrue(self.publisher.refresh())
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), s_http_api.handler_for(self.publisher))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start()
        self.addCleanup(self.stop)

    def stop(self): self.server.shutdown(); self.server.server_close(); self.thread.join()

    def get(self, path, token=None):
        req = urllib.request.Request(f'http://127.0.0.1:{self.server.server_port}{path}',
            headers={'Authorization': 'Bearer ' + (token or self.root['devices'][0]['api_key'])})
        with urllib.request.urlopen(req) as response:
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            return json.load(response)

    def test_bundle_policy_and_resolve_share_revision_and_auth(self):
        bundle = self.get('/api/client-bundle'); doc = self.get('/api/policy')
        self.assertEqual(bundle['revision'], doc['revision'])
        self.assertEqual(bundle['revision'], p_policy_queries.revision(bundle['profile'], bundle['policy']))
        self.assertFalse(doc['host_kill_switch'])
        self.assertNotIn('server_port', json.dumps(doc))
        result = self.get('/api/policy/resolve?process_name=curl')
        self.assertEqual(result['route'], 'chain:private')
        for endpoint in ('/api/client-bundle', '/api/policy', '/api/policy/resolve?process_name=curl'):
            with self.assertRaises(urllib.error.HTTPError) as error: self.get(endpoint, 'wrong')
            self.assertEqual(error.exception.code, 401)
        for url in ('/api/policy?process_name=curl', '/api/policy/resolve?process_name=curl&process_name=x'):
            with self.assertRaises(urllib.error.HTTPError) as error: self.get(url)
            self.assertEqual(error.exception.code, 400)

    def test_policy_change_blocks_old_bundle_until_successful_publish(self):
        old = self.get('/api/client-bundle')['revision']
        self.root['devices'][0]['application_rules'][0]['process_name'] = ['wget']
        s_storage.atomic_write(self.path / 'settings.json', s_storage.encode(self.root))
        for endpoint in ('/api/config', '/api/policy', '/api/client-bundle', '/api/policy/resolve?process_name=curl'):
            with self.assertRaises(urllib.error.HTTPError) as error: self.get(endpoint)
            self.assertEqual(error.exception.code, 503)
        self.assertTrue(self.publisher.refresh())
        self.assertNotEqual(old, self.get('/api/client-bundle')['revision'])
        self.assertFalse(self.get('/api/policy/resolve?process_name=curl')['matched'])

    def test_second_device_does_not_receive_other_policy_or_chain(self):
        device = copy.deepcopy(self.root['devices'][0]); device.update(id='other', api_key='other_'+'y'*40, application_rules=[])
        self.root['devices'].append(device); s_storage.atomic_write(self.path/'settings.json',s_storage.encode(self.root))
        self.assertTrue(self.publisher.refresh())
        bundle=self.get('/api/client-bundle',device['api_key'])
        self.assertEqual(bundle['policy']['application_rules'],[])
        self.assertFalse(any(n['tag'].startswith('dispatcher-chain') for n in bundle['profile']['outbounds']))

    def test_unreadable_settings_is_outage_not_revocation(self):
        (self.path/'settings.json').write_bytes(b'broken')
        with self.assertRaises(urllib.error.HTTPError) as error: self.get('/api/client-bundle')
        self.assertEqual(error.exception.code, 503)
        s_storage.atomic_write(self.path/'settings.json',s_storage.encode(self.root))
        self.assertEqual(self.get('/api/client-bundle')['device_id'],'phone')

    def test_legacy_urls_cannot_drop_application_constraints(self):
        for mode in ('global', 'blacklist', 'whitelist'):
            profile=self.get('/api/config-'+mode+'-proxyonly')
            self.assertTrue(any(r.get('outbound')=='dispatcher-chain-private-1' for r in profile['route']['rules']))


class Tunnel(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            line=self.rfile.readline(); self.server.hits.append(line)
            while self.rfile.readline() not in (b'\r\n', b'', b'\n'): pass
            host, port=line.split()[1].decode().rsplit(':',1)
            if host != '127.0.0.1': return
            with socket.create_connection((host,int(port)),timeout=3) as remote:
                self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n'); self.wfile.flush()
                while True:
                    ready,_,_=select.select([remote,self.connection],[],[],3)
                    if not ready: break
                    for src in ready:
                        data=src.recv(65536)
                        if not data: return
                        (remote if src is self.connection else self.connection).sendall(data)
        except (OSError, ValueError, IndexError): pass


class ChainNetworkTests(unittest.TestCase):
    def server(self, handler, label):
        server=socketserver.ThreadingTCPServer(('127.0.0.1',0),handler)
        server.daemon_threads=True; server.label=label; server.hits=[]
        thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join()))
        return server

    def test_real_process_routing_two_hops_failure_and_recovery(self):
        entry=self.server(Tunnel,'ENTRY'); exit=self.server(Proxy,'EXIT'); direct=self.server(Proxy,'DIRECT')
        root=application_root(); hops=root['shared']['proxy_chains']['private']['hops']
        hops[0]['server_port']=entry.server_address[1]; hops[1]['server_port']=exit.server_address[1]
        settings=s_settings.device_settings(root)['phone']; settings['direct']={'ip_cidr':['127.0.0.0/8'],'domain':[],'domain_suffix':[]}
        chosen={'hk':[{'type':'http','tag':'HK','server':'127.0.0.1','server_port':direct.server_address[1]}], 'sg':[]}
        settings['features']=['proxy','dns','direct']
        with socket.socket() as sock: sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
        profile=compile_effective(settings,chosen,s_profiles.proxy_options({'port':[str(port)]}))
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'config.json'; path.write_bytes(s_storage.encode(profile)); s_probes.check_profile(profile)
            proc=subprocess.Popen([s_constants.CORE,'run','-c',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                for _ in range(100):
                    if proc.poll() is not None: self.fail(proc.stderr.read().decode())
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.1): break
                    except OSError: time.sleep(.03)
                args=['curl','-fsS','--max-time','2','--noproxy','','--proxy',f'http://127.0.0.1:{port}',
                      f'http://127.0.0.1:{direct.server_address[1]}/']
                result=subprocess.run(args,capture_output=True)
                self.assertEqual(result.stdout,b'EXIT',result.stderr)
                self.assertIn(str(exit.server_address[1]).encode(),entry.hits[0]); self.assertFalse(direct.hits)
                # Simulate an entry forwarding outage without touching host routing.
                original=entry.RequestHandlerClass; entry.RequestHandlerClass=socketserver.BaseRequestHandler
                result=subprocess.run(args,capture_output=True)
                self.assertNotEqual(result.returncode,0); self.assertFalse(direct.hits)
                entry.RequestHandlerClass=original
                self.assertEqual(subprocess.run(args,capture_output=True).stdout,b'EXIT')
            finally:
                proc.terminate(); proc.wait(timeout=3); proc.stderr.close()
