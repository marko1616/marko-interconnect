"""Loopback tests of the actual v1 publisher and HTTP response boundary."""

import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from server.constants import CORE
from server.http_api import handler_for
from server.probes import check_profile
from server.publisher import Publisher
from server.rule_assets import RuleAssets, decode_rules
from server.storage import atomic_write, encode
from server.tests.fixtures.selectors import expanded, fixture, selector


class FixtureAssets:
    def read(self, name):
        return decode_rules(
            encode(
                {
                    "version": 1,
                    "rules": [
                        {"ip_cidr": ["192.0.2.0/24"]}
                        if name.startswith("geoip")
                        else {
                            "domain_suffix": ["asset.example.invalid"],
                            "domain_regex": [r"^site[0-9]+\.example\.invalid$"],
                        },
                    ],
                }
            )
        )


class V1Tests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = p = Path(tmp)
        settings, secrets, nodes = fixture()
        settings["targets"]["selectors"].update({
            "spare": selector(expanded("pool", "游戏|日本")),
            "nested": selector({"ref": {"kind": "selector", "name": "spare"}}),
            "flat": selector(expanded("selector", name="spare")),
            "empty": selector(expanded("pool", "not-in-catalog")),
        })
        for network in settings["networks"].values():
            network["peer"].update(endpoint="wg.example.invalid", strategy="ipv6_only")
        settings["dns"]["hosts"]["overlay.example.invalid"] = ["10.77.0.1"]
        atomic_write(p / "settings", encode(settings))
        atomic_write(p / "secrets.json", encode(secrets))
        source = os.environ.get("V1_PUBLIC_ASSETS")
        self.assets = (
            RuleAssets(
                p / "rule-assets",
                fetcher=lambda url: (
                    Path(source) / url.rsplit("/", 1)[-1]
                ).read_bytes(),
            )
            if source
            else FixtureAssets()
        )
        self.publisher = Publisher(
            p / "settings",
            p / "snapshot",
            fetcher=lambda _: b"synthetic",
            converter=lambda _: nodes,
            measure=lambda *_: 1,
            checker=check_profile,
            rule_assets=self.assets,
        )
        server = self.enterContext(
            ThreadingHTTPServer(
                ("127.0.0.1", 0),
                handler_for(self.publisher),
            )
        )
        self.base = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.opener = build_opener(ProxyHandler({}))

    def get(self, path, token="1" * 40):
        request = Request(
            self.base + path, headers={"Authorization": "Bearer " + token}
        )
        try:
            with self.opener.open(request) as response:
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                return response.status, response.read()
        except HTTPError as exc:
            return exc.code, exc.read()

    def test_exchange_and_restore(self):
        root = "/v1/profiles"
        self.assertTrue(
            all(
                p["status"] == "pending"
                for p in json.loads(self.get(root)[1])["profiles"]
            )
        )
        self.assertEqual(self.get(root, "unknown")[0], 401)
        self.assertEqual(self.get(root + "?key=" + "1" * 40)[0], 400)
        self.assertEqual(self.get(root + "/policy/nonexistent")[0], 404)
        self.assertTrue(self.publisher.refresh(), self.publisher.status())
        requests = {
            "directory.json": root,
            "policy.json": root + "/policy/blacklist-full",
            "dial.json": root + "/sing-box/blacklist-full",
            "wireguard.json": root + "/sing-box/wireguard",
        }
        payloads = {}
        for name, request in requests.items():
            status, body = self.get(request)
            self.assertEqual(status, 200, body)
            payloads[name] = body
        directory, policy, dial, wg = map(json.loads, payloads.values())
        self.assertTrue(all(p["status"] == "ready" for p in directory["profiles"]))
        self.assertEqual(
            policy["groups"]["proxy"]["default"], {"group": "hk-residential"}
        )
        self.assertEqual(
            policy["groups"]["proxy"]["members"][1], {"group": "country-SGP"}
        )
        self.assertEqual(
            set(policy["nodes"]) | {"direct"}, {o["tag"] for o in dial["outbounds"]}
        )
        preview = policy["preselection"]
        self.assertEqual(set(preview["groups"]), {"spare", "nested", "flat"})
        self.assertEqual(preview["groups"]["nested"]["members"], [{"group": "spare"}])
        self.assertEqual(preview["groups"]["flat"], preview["groups"]["spare"])
        self.assertEqual(len(preview["groups"]["spare"]["members"]), 2)
        self.assertTrue(preview["nodes"])
        self.assertTrue(all(set(n) == {"display_name"} for n in preview["nodes"].values()))
        self.assertTrue(set(preview["nodes"]).isdisjoint(policy["nodes"]))
        self.assertTrue(any(r["dns"] == "follow-route" for r in policy["rules"]))
        self.assertTrue(
            any("ip_cidr" in a for r in policy["rules"] for a in r["match"]["any"])
        )
        self.assertNotIn("endpoints", dial)
        self.assertEqual(
            set(wg["sing_box_config"]), {"log", "dns", "outbounds", "endpoints"}
        )
        (endpoint,) = wg["sing_box_config"]["endpoints"]
        self.assertEqual(endpoint["address"], ["10.77.0.2/24"])
        self.assertEqual(endpoint["name"], "wg0")
        self.assertEqual(endpoint["domain_resolver"]["strategy"], "ipv6_only")
        self.assertEqual(endpoint["peers"][0]["address"], "wg.example.invalid")
        self.assertEqual(
            json.loads(self.get(requests["wireguard.json"], "0" * 40)[1]),
            {"configured": False},
        )
        self.assertEqual(self.get(requests["policy.json"], "0" * 40)[0], 409)
        self.assertEqual(self.get("/api/config-blacklist-proxyonly", "0" * 40)[0], 200)
        self.publisher.control.generation = None
        self.publisher.restore()
        self.assertEqual(
            self.get(requests["policy.json"]), (200, payloads["policy.json"])
        )
        if destination := os.environ.get("V1_EXPORT_FIXTURES"):
            for name, body in payloads.items():
                atomic_write(Path(destination) / name, body)

    def test_failed_catalog_does_not_block_wg(self):
        from unittest.mock import patch

        with patch.object(self.publisher.catalog, "build", side_effect=ValueError):
            self.assertFalse(self.publisher.refresh())
        self.assertEqual(self.get("/v1/profiles/sing-box/wireguard")[0], 200)
        self.assertEqual(self.get("/v1/profiles/policy/global-full")[0], 503)

    def test_native_dns_starts(self):
        self.assertTrue(self.publisher.refresh(), self.publisher.status())
        root = "/v1/profiles/sing-box/"
        status, body = self.get(root + "blacklist-full")
        self.assertEqual(status, 200, body)
        dial = json.loads(body)
        dial.pop("format_version")
        status, body = self.get(root + "wireguard")
        self.assertEqual(status, 200, body)
        wg = json.loads(body)["sing_box_config"]
        # Check the full configuration, but start only its DNS/outbounds:
        # this test must never create a real system WireGuard interface.
        check_profile(wg)
        wg.pop("endpoints")
        for name, config in (("dial", dial), ("wireguard DNS", wg)):
            with self.subTest(config=name):
                (bootstrap,) = config["dns"]["servers"]
                self.assertNotIn("detour", bootstrap)
                self.assert_native_ready(config)

    def assert_native_ready(self, config):
        with socket.socket() as doh:
            doh.bind(("127.0.0.1", 0))
            doh.listen()
            doh.settimeout(3)
            self.assert_native_bootstrap(config, doh)

    def assert_native_bootstrap(self, config, doh):
        # Replace only the remote address. A SOCKS hostname forces bootstrap
        # to dial; some cores defer detour validation until that first lookup.
        (bootstrap,) = config["dns"]["servers"]
        bootstrap.update(server="127.0.0.1", server_port=doh.getsockname()[1])
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        path = self.path / "native-start.json"
        path.write_bytes(encode(dict(
            config,
            log={"level": "info"},
            route={"final": "direct"},
            inbounds=[{"type": "socks", "listen": "127.0.0.1", "listen_port": port}],
        )))
        # Wait for final startup as well as the listener: bind alone can
        # succeed before all DNS transports have started.
        log_path = self.path / "native-start.log"
        with log_path.open("wb") as log, subprocess.Popen(
            [CORE, "run", "-c", str(path)], stdout=log, stderr=subprocess.STDOUT,
        ) as proc:
            try:
                deadline = time.monotonic() + 5
                while proc.poll() is None and time.monotonic() < deadline:
                    if b"sing-box started" in log_path.read_bytes():
                        with socket.create_connection(("127.0.0.1", port), timeout=1):
                            return
                    time.sleep(.02)
                self.fail(log_path.read_text(errors="replace"))
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()

    def test_failed_srs_preserves_legacy(self):
        from unittest.mock import patch

        with patch.object(self.assets, "read", side_effect=ValueError):
            self.assertTrue(self.publisher.refresh())
        self.assertEqual(self.get("/api/config-blacklist-full")[0], 200)
        self.assertEqual(self.get("/v1/profiles/policy/global-full")[0], 200)
        self.assertEqual(self.get("/v1/profiles/policy/blacklist-full")[0], 503)

    def test_srs_rejects_unsupported_logic(self):
        from server.contracts import Invalid

        with self.assertRaisesRegex(Invalid, "v1_srs_match"):
            decode_rules(encode({"version": 1, "rules": [{"type": "logical"}]}))
        self.assertEqual(
            decode_rules(
                encode(
                    {
                        "version": 1,
                        "rules": [
                            {"domain": ["a.invalid"], "invert": True},
                        ],
                    }
                )
            ),
            [{"domain": ["a.invalid"], "invert": True}],
        )
