"""Read-only artifact delivery with bounded projection and a current-auth gate."""

from http.server import BaseHTTPRequestHandler
import json
import urllib.parse
from .constants import CONFIG_PATHS, FOREIGN_RULE_PATH
from .contracts import Invalid
from .explain import decision
from .policy.queries import revision
from .projection import foreign_rule_url, proxy_options
from .storage import encode
from .validation import require

V1_ROOT = "/v1/profiles"
V1_DIAL = V1_ROOT + "/sing-box/"
V1_POLICY = V1_ROOT + "/policy/"
V1_PROFILES = tuple(
    mode + ("-full" if full else "-proxyonly") for mode, full in CONFIG_PATHS.values()
)


def v1_response(control, ident, path):
    plan = control.plans[(ident, "canonical")]
    if path == V1_DIAL + "wireguard":
        entry = control.wireguard.get(ident)
        require(
            entry is not None and entry[0] == control.wg_contracts[ident], "not_ready"
        )
        return entry[1]

    def status(key):
        plan = control.plans.get((ident, key))
        if plan is None or (ident, key) not in control.v1_plans:
            return "not_configured", None
        g = control.generation
        a = (
            g.lookup(ident, key)
            if g and g.config_version == control.model.version
            else None
        )
        if a and a.contract == plan.contract and a.v1_policy and a.v1_dial:
            return "ready", a
        return "pending", None

    if path == V1_ROOT:
        return encode(
            {
                "device_id": plan.device_id,
                "profiles": [
                    {"key": key, "status": status(key)[0]} for key in V1_PROFILES
                ],
            }
        )
    prefix = V1_POLICY if path.startswith(V1_POLICY) else V1_DIAL
    key = path[len(prefix) :]
    state, artifact = status(key)
    require(state != "not_configured", "variant_not_configured")
    require(artifact is not None, "not_ready")
    return artifact.v1_policy if prefix == V1_POLICY else artifact.v1_dial


def handler_for(publisher):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def reply(self, status, data, content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            try:
                u = urllib.parse.urlsplit(self.path)
            except ValueError:
                self.reply(400, b'{"error":"invalid_url"}')
                return
            if u.path == "/healthz":
                self.reply(200, encode(publisher.status()))
                return
            is_rule = u.path == "/api/rules/geoip-foreign.srs"
            policy_path = u.path in (
                "/api/policy",
                "/api/policy/resolve",
                "/api/client-bundle",
            )
            is_v1 = (
                u.path == V1_ROOT
                or u.path == V1_DIAL + "wireguard"
                or any(
                    u.path == prefix + key
                    for prefix in (V1_DIAL, V1_POLICY)
                    for key in V1_PROFILES
                )
            )
            if (
                u.path not in CONFIG_PATHS
                and u.path != "/api/config"
                and not is_rule
                and not policy_path
                and not is_v1
            ):
                self.reply(404, b'{"error":"not_found"}')
                return
            try:
                require(not is_v1 or not u.query, "invalid_query_parameter")
                query = urllib.parse.parse_qs(
                    u.query,
                    strict_parsing=True,
                    keep_blank_values=True,
                    max_num_fields=32,
                )
                require(
                    all(len(v) == 1 for v in query.values()),
                    "duplicate_query_parameter",
                )
            except (Invalid, ValueError):
                self.reply(400, b'{"error":"invalid_query_parameter"}')
                return
            # The lock spans final authentication/contract check and response commit.
            # Socket timeout bounds a slow reader's occupancy; no compilation here.
            with publisher.control.lock:
                try:
                    model = publisher.control.sync()
                except Exception:
                    self.reply(503, b'{"error":"settings_unavailable"}')
                    return
                header = self.headers.get("Authorization", "")
                token = (
                    header[7:]
                    if header.startswith("Bearer ")
                    else ""
                    if is_v1
                    else query.get("key", [""])[0]
                )
                try:
                    ident = publisher.control.authenticate(token)
                except (TypeError, ValueError):
                    ident = None
                if ident is None:
                    self.reply(401, b'{"error":"unauthorized"}')
                    return
                try:
                    if is_v1:
                        self.reply(200, v1_response(publisher.control, ident, u.path))
                        return
                    if is_rule:
                        require(set(query) <= {"key"}, "invalid_query_parameter")
                        self.reply(
                            200,
                            FOREIGN_RULE_PATH.read_bytes(),
                            "application/octet-stream",
                        )
                        return
                    if u.path in CONFIG_PATHS:
                        mode, full = CONFIG_PATHS[u.path]
                        variant = mode + ("-full" if full else "-proxyonly")
                    else:
                        variant = "canonical"
                    a = publisher.control.artifact(ident, variant)
                    profile = json.loads(a.profile)
                    policy = json.loads(a.policy)
                    if u.path == "/api/policy/resolve":
                        self.reply(200, encode(decision(json.loads(a.ir), query)))
                        return
                    if policy_path:
                        require(set(query) <= {"key"}, "invalid_query_parameter")
                    inbound = proxy_options(
                        {k: v for k, v in query.items() if k == "key"}
                        if policy_path
                        else query
                    )
                    for i, original in enumerate(profile["inbounds"]):
                        if original["type"] == "mixed":
                            profile["inbounds"][i] = inbound
                    for r in profile["route"]["rule_set"]:
                        if (
                            r.get("url")
                            == "https://example.invalid/api/rules/geoip-foreign.srs"
                        ):
                            r["url"] = foreign_rule_url(
                                self.headers.get("Host"),
                                token,
                                model.document()["server"].get("public_base_url"),
                            )
                    rev = revision(profile, policy)
                    data = (
                        dict(policy, revision=rev)
                        if u.path == "/api/policy"
                        else {
                            "version": 1,
                            "device_id": ident,
                            "profile": profile,
                            "policy": policy,
                            "revision": rev,
                        }
                        if u.path == "/api/client-bundle"
                        else profile
                    )
                    self.reply(200, encode(data))
                except Invalid as exc:
                    code = str(exc)
                    status = (
                        503
                        if code in ("not_ready", "client_configuration_pending")
                        else 409
                        if code == "variant_not_configured"
                        else 400
                    )
                    self.reply(status, encode({"error": code}))

        def do_POST(self):
            self.reply(405, b'{"error":"method_not_allowed"}')

    return Handler
