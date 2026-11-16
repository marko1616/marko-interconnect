"""Dispatcher http api responsibilities."""
from .constants import CONFIG_PATHS, FOREIGN_RULE_PATH
from .contracts import Invalid
from .policy.compiler import install_policy
from .policy.queries import decision, policy_document, revision
from .profiles import client_contract, client_variant, foreign_rule_url, proxy_options, variant_profile
from .settings import device_settings, load_settings
from .storage import encode
from .validation import require
from http.server import BaseHTTPRequestHandler
import hmac
import json
import urllib.request


def handler_for(publisher):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # URLs may contain credentials. No request logging.

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def reply(self, status, data, content_type='application/json'):
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            if u.path == '/healthz':
                self.reply(200, encode(publisher.status()))
                return
            is_rule = u.path == '/api/rules/geoip-foreign.srs'
            policy_path = u.path in ('/api/policy', '/api/policy/resolve', '/api/client-bundle')
            if u.path not in CONFIG_PATHS and u.path != '/api/config' and not is_rule and not policy_path:
                self.reply(404, b'{"error":"not_found"}')
                return
            try:
                # Auth always uses the current settings, not a cached/old key.
                settings = load_settings(publisher.settings)
            except Exception:
                self.reply(503, b'{"error":"settings_unavailable"}')
                return
            try:
                query = urllib.parse.parse_qs(u.query, strict_parsing=True, keep_blank_values=True, max_num_fields=32)
            except ValueError:
                self.reply(400, b'{"error":"invalid_query_parameter"}')
                return
            try:
                header = self.headers.get('Authorization', '')
                supplied = header[7:] if header.startswith('Bearer ') else query.get('key', [''])[0]
                ident = next((d['id'] for d in settings['devices']
                              if hmac.compare_digest(d['api_key'], supplied)), None)
            except Exception:
                ident = None
            if ident is None:
                self.reply(401, b'{"error":"unauthorized"}')
                return
            if is_rule:
                if set(query) != {'key'} or len(query['key']) != 1:
                    self.reply(400, b'{"error":"invalid_query_parameter"}')
                    return
                self.reply(200, FOREIGN_RULE_PATH.read_bytes(), 'application/octet-stream')
                return
            try:
                inbound = proxy_options({k: v for k, v in query.items() if k == 'key'}) if policy_path else proxy_options(query)
                if policy_path:
                    require(all(len(v) == 1 for v in query.values()), 'invalid_query_parameter')
                    if u.path == '/api/policy/resolve':
                        decision(device_settings(settings)[ident], query)
                    else:
                        require(set(query) <= {'key'}, 'invalid_query_parameter')
            except Invalid as exc:
                self.reply(400, encode({'error': str(exc)}))
                return
            effective = device_settings(settings)[ident]
            with publisher.lock:
                data = publisher.data.get(ident) if publisher.data else None
                contract = publisher.profile_contracts.get(ident)
            if data is not None and contract != client_contract(effective):
                self.reply(503, b'{"error":"client_configuration_pending"}')
                return
            if data is None:
                self.reply(503, b'{"error":"not_ready"}')
                return
            canonical = u.path == '/api/config' or policy_path
            mode, full = (effective.get('mode', 'global'), None) if canonical else CONFIG_PATHS[u.path]
            base = json.loads(data)
            if full and not base.get('endpoints'):
                self.reply(409, b'{"error":"wireguard_not_configured"}')
                return
            try:
                rule_url = foreign_rule_url(self.headers.get('Host'), supplied,
                                            settings.get('public_base_url')) if mode == 'whitelist' else None
                profile = (client_variant(base, effective, inbound, rule_url) if canonical else
                           install_policy(variant_profile(base, mode, full, inbound, rule_url), effective))
            except Invalid as exc:
                self.reply(400, encode({'error': str(exc)}))
                return
            policy = policy_document(effective)
            if u.path == '/api/policy/resolve':
                self.reply(200, encode(decision(effective, query)))
            elif u.path == '/api/policy':
                self.reply(200, encode(dict(policy, revision=revision(profile, policy))))
            elif u.path == '/api/client-bundle':
                self.reply(200, encode({'version': 1, 'device_id': ident, 'profile': profile,
                    'policy': policy, 'revision': revision(profile, policy)}))
            else:
                self.reply(200, encode(profile))

        def do_POST(self):
            self.reply(405, b'{"error":"method_not_allowed"}')
    return Handler
