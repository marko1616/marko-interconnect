"""Public input and emitted-core tests for user-defined selectors."""

import copy
import json
import time
import unittest
from server.configuration import normalize, bind_devices
from server.migration import migrate_document
from server.catalog import CatalogService
from server.compiler import compile_artifact
from server.selector_graph import SelectorGraph
from server.contracts import Invalid
from server.probes import check_profile
from server.tests.test_v2 import four_devices


def expanded(kind="pool", match=None, **fields):
    v = {"expand": dict(kind=kind, **fields)}
    if match is not None:
        v["match"] = {"name_regex": match}
    return v


def selector(*members, strategy="first"):
    return {
        "members": list(members),
        "default": {"strategy": strategy},
        "on_empty": "error",
    }


def fixture():
    c, s = migrate_document(four_devices())
    c["targets"]["selectors"] = {
        "hk-residential": selector(
            expanded("country", "(家宽|住宅)", code="HKG"), strategy="lowest_latency"
        ),
        "proxy": selector(
            {"ref": {"kind": "selector", "name": "hk-residential"}},
            {"ref": {"kind": "country", "code": "SGP"}},
        ),
    }
    nodes = [
        dict(
            type="socks",
            tag=tag,
            server="127.0.0.1",
            server_port=10000 + i,
            version="5",
        )
        for i, tag in enumerate(["香港-游戏", "香港-家宽", "新加坡-住宅", "日本-家宽"])
    ]
    return c, s, nodes


def compile_config(c, s, nodes):
    m = normalize(c, s)
    cat = CatalogService(
        lambda n, _: n["server_port"],
        lambda n, _: n["server_port"],
        lambda _: None,
        time.monotonic,
    ).build(m, (nodes, {}, {}, []))
    return m, cat, [compile_artifact(p, cat) for p in bind_devices(m)]


class SelectorGraphTests(unittest.TestCase):
    def test_country_expansion_reference_and_core_all_variants(self):
        c, s, n = fixture()
        m, cat, arts = compile_config(c, s, n)
        self.assertEqual(
            m.document()["targets"]["selectors"]["hk-residential"]["members"][0][
                "expand"
            ]["code"],
            "HK",
        )
        self.assertEqual(len(arts), 25)
        for a in arts:
            p = json.loads(a.profile)
            groups = {o["tag"]: o for o in p["outbounds"]}
            self.assertEqual(groups["hk-residential"]["outbounds"], ["香港-家宽"])
            self.assertEqual(
                groups["proxy"]["outbounds"], ["hk-residential", "country-SGP"]
            )
            self.assertEqual(groups["proxy"]["default"], "hk-residential")
            check_profile(p)

    def test_pool_and_recursive_expand_flatten(self):
        c, s, n = fixture()
        c["targets"]["selectors"]["all-residential"] = selector(
            expanded(match="家宽|住宅")
        )
        c["targets"]["selectors"]["proxy"] = selector(
            expanded("selector", name="all-residential")
        )
        _, _, a = compile_config(c, s, n)
        p = json.loads(a[0].profile)
        g = next(o for o in p["outbounds"] if o["tag"] == "proxy")
        self.assertEqual(g["outbounds"], ["香港-家宽", "新加坡-住宅", "日本-家宽"])
        self.assertNotIn("all-residential", g["outbounds"])

    def test_expand_selector_with_nested_refs(self):
        c, s, n = fixture()
        c["targets"]["selectors"]["nested"] = copy.deepcopy(
            c["targets"]["selectors"]["proxy"]
        )
        c["targets"]["selectors"]["proxy"] = selector(
            expanded("selector", name="nested")
        )
        _, _, a = compile_config(c, s, n)
        g = next(
            o for o in json.loads(a[0].profile)["outbounds"] if o["tag"] == "proxy"
        )
        self.assertEqual(g["outbounds"], ["香港-家宽", "新加坡-住宅"])

    def test_overlap_deduplicates_identity(self):
        c, s, n = fixture()
        c["targets"]["selectors"]["proxy"] = selector(
            expanded(), expanded("country", code="HK")
        )
        _, _, a = compile_config(c, s, n)
        g = next(
            o for o in json.loads(a[0].profile)["outbounds"] if o["tag"] == "proxy"
        )
        self.assertEqual(len(g["outbounds"]), 4)

    def test_empty_matching_group_rejects_not_fallback(self):
        c, s, n = fixture()
        n = [x for x in n if x["tag"] != "香港-家宽"]
        with self.assertRaisesRegex(Invalid, "selector_empty"):
            compile_config(c, s, n)

    def test_empty_reference_rejects(self):
        c, s, n = fixture()
        c["targets"]["selectors"]["proxy"] = selector(
            {"ref": {"kind": "country", "code": "US"}}
        )
        with self.assertRaisesRegex(Invalid, "selector_empty_reference"):
            compile_config(c, s, n)

    def test_cycles_ref_expand_mixed_and_unused(self):
        for kind in ("ref", "expand"):
            c, s, _ = fixture()
            c["targets"]["selectors"]["unused-a"] = selector(
                {kind: {"kind": "selector", "name": "unused-b"}}
            )
            c["targets"]["selectors"]["unused-b"] = selector(
                {"ref": {"kind": "selector", "name": "unused-a"}}
            )
            with self.assertRaisesRegex(Invalid, "selector_cycle"):
                normalize(c, s)

    def test_missing_reference(self):
        c, s, _ = fixture()
        c["targets"]["selectors"]["proxy"] = selector(
            expanded("selector", name="missing")
        )
        with self.assertRaisesRegex(Invalid, "unknown_selector_reference"):
            normalize(c, s)

    def test_invalid_regex(self):
        c, s, _ = fixture()
        c["targets"]["selectors"]["proxy"] = selector(expanded(match="["))
        with self.assertRaisesRegex(Invalid, "selector_name_regex"):
            normalize(c, s)

    def test_latency_on_ref_is_rejected(self):
        c, s, _ = fixture()
        c["targets"]["selectors"]["proxy"]["default"]["strategy"] = "lowest_latency"
        with self.assertRaisesRegex(Invalid, "selector_latency_requires_flat_members"):
            normalize(c, s)

    def test_source_shape_closed(self):
        for bad in (
            {"kind": "pool", "code": "HK"},
            {"kind": "selector"},
            {"kind": "country", "code": "ZZZ"},
        ):
            c, s, _ = fixture()
            c["targets"]["selectors"]["proxy"] = selector({"expand": bad})
            with self.assertRaises(Invalid):
                normalize(c, s)

    def test_match_on_ref_rejected(self):
        c, s, _ = fixture()
        c["targets"]["selectors"]["proxy"]["members"][0]["match"] = {"name_regex": "x"}
        with self.assertRaises(Invalid):
            normalize(c, s)

    def test_legacy_selector_can_be_expanded(self):
        c, s, n = fixture()
        c["targets"]["selectors"]["legacy"] = {
            "members": {"healthy_only": True, "filter": {"country": "HK"}},
            "initial_preference": [{"any": True}],
        }
        c["targets"]["selectors"]["proxy"] = selector(
            expanded("selector", name="legacy")
        )
        _, _, a = compile_config(c, s, n)
        g = next(
            o for o in json.loads(a[0].profile)["outbounds"] if o["tag"] == "proxy"
        )
        self.assertEqual(g["outbounds"], ["香港-游戏", "香港-家宽"])

    def test_country_only_no_implicit_proxy(self):
        c, s, n = fixture()
        c["targets"]["selectors"] = {}
        for p in c["routing"]["policies"].values():
            p["rules"] = []
            p["final"] = {"kind": "country", "code": "HKG"}
        c["routing"]["rules"] = {}
        c["routing"]["rule_sets"] = {}
        _, _, a = compile_config(c, s, n)
        p = json.loads(a[0].profile)
        self.assertEqual(p["route"]["final"], "country-HKG")
        self.assertNotIn("proxy", [o["tag"] for o in p["outbounds"]])
        check_profile(p)

    def test_display_name_not_transport_matching(self):
        c, s, n = fixture()
        c["catalog"]["rename_rules"] = [{"pattern": "家宽", "replacement": "REPLACED"}]
        with self.assertRaisesRegex(Invalid, "selector_empty"):
            compile_config(c, s, n)

    def test_static_nodes_in_pool_and_health_filtered(self):
        c, s, n = fixture()
        c["catalog"]["static_nodes"]["own-hy2"] = {
            "country": "HK",
            "display_name": "HK-static-home",
            "connection": dict(
                type="socks", server="127.0.0.1", server_port=10099, version="5"
            ),
        }
        m = normalize(c, s)
        static = {
            "own-hy2": dict(
                type="socks",
                tag="HK-static-home",
                server="127.0.0.1",
                server_port=10099,
                version="5",
            )
        }
        cat = CatalogService(
            lambda node, _: None if node["tag"] == "香港-游戏" else 1,
            lambda *_: 1,
            lambda _: None,
            time.monotonic,
        ).build(m, (n, {}, static, []))
        cfg = {"all": selector(expanded())}
        g = SelectorGraph(cfg, cat.document()["nodes"])
        names = [v["display_name"] for _, v in g.entries("all")]
        self.assertIn("HK-static-home", names)
        self.assertNotIn("香港-游戏", names)

    def test_latency_default_not_first(self):
        c, s, n = fixture()
        m, cat, _ = compile_config(c, s, n)
        records = cat.document()["nodes"]
        records[0]["health"]["score_ms"] = 99999
        g = SelectorGraph(
            {"all": selector(expanded(), strategy="lowest_latency")}, records
        )
        self.assertNotEqual(
            g.entries("all")[0][1]["id"], g.default_entry("all")[1]["id"]
        )

    def test_unused_empty_definition_is_not_emitted(self):
        c, s, n = fixture()
        c["targets"]["selectors"]["unused"] = selector(expanded(match="NEVER_MATCH"))
        _, _, arts = compile_config(c, s, n)
        self.assertNotIn(
            "unused", [o["tag"] for o in json.loads(arts[0].profile)["outbounds"]]
        )

    def test_same_transport_different_names_deduplicated(self):
        c, s, n = fixture()
        _, cat, _ = compile_config(c, s, n)
        records = cat.document()["nodes"]
        clone = copy.deepcopy(records[0])
        clone["id"] = "different-static-identity"
        clone["display_name"] = "HK-static-alias"
        clone["connection"]["tag"] = "HK-static-alias"
        graph = SelectorGraph({"all": selector(expanded())}, records + [clone])
        self.assertEqual(len(graph.entries("all")), len(records))

    def test_duplicate_refs_removed_but_overlapping_refs_retained(self):
        c, s, n = fixture()
        ref = {"ref": {"kind": "country", "code": "HK"}}
        c["targets"]["selectors"]["proxy"] = selector(
            ref,
            copy.deepcopy(ref),
            {"ref": {"kind": "selector", "name": "hk-residential"}},
        )
        _, _, arts = compile_config(c, s, n)
        g = next(
            o for o in json.loads(arts[0].profile)["outbounds"] if o["tag"] == "proxy"
        )
        self.assertEqual(g["outbounds"], ["country-HKG", "hk-residential"])

    def test_secret_reference_still_required(self):
        c, s, _ = fixture()
        s.clear()
        with self.assertRaisesRegex(Invalid, "missing_secret_ref"):
            normalize(c, s)

    def test_failed_expansion_preserves_complete_last_good_generation(self):
        from pathlib import Path
        import tempfile
        from server.publisher import Publisher
        from server.storage import atomic_write, encode

        c, s, n = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            atomic_write(root / "settings.json", encode(c))
            atomic_write(root / c["secrets_file"], encode(s))
            publisher = Publisher(
                root / "settings.json",
                root / "snapshot.json",
                fetcher=lambda _: b"feed",
                converter=lambda _: n,
                measure=lambda *_: 1,
                checker=check_profile,
            )
            self.assertTrue(publisher.refresh(), publisher.status())
            previous = publisher.control.generation
            disk = publisher.snapshot.read_bytes()
            n[:] = [node for node in n if node["tag"] != "香港-家宽"]
            self.assertFalse(publisher.refresh())
            self.assertEqual(publisher.status()["error"], "selector_empty")
            self.assertIs(publisher.control.generation, previous)
            self.assertEqual(publisher.snapshot.read_bytes(), disk)
            n.append(
                dict(
                    type="socks",
                    tag="香港-家宽-恢复",
                    server="127.0.0.1",
                    server_port=10100,
                    version="5",
                )
            )
            self.assertTrue(publisher.refresh(), publisher.status())
            self.assertIsNot(publisher.control.generation, previous)
            for artifact in publisher.control.generation.artifacts:
                group = next(
                    o
                    for o in json.loads(artifact.profile)["outbounds"]
                    if o["tag"] == "hk-residential"
                )
                self.assertEqual(group["outbounds"], ["香港-家宽-恢复"])

    def test_real_core_nested_default_and_fixed_group_route(self):
        import socket
        import socketserver
        import subprocess
        import tempfile
        import threading
        from pathlib import Path
        from server.constants import CORE
        from server.storage import encode
        from server.tests.test_network import Proxy

        servers = []
        for label in ("GAME", "HOME", "SG"):
            endpoint = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy)
            endpoint.daemon_threads = True
            endpoint.label = label
            endpoint.hits = []
            thread = threading.Thread(target=endpoint.serve_forever, daemon=True)
            thread.start()
            servers.append(endpoint)
            self.addCleanup(endpoint.server_close)
            self.addCleanup(endpoint.shutdown)
        c, s, _ = fixture()
        n = [
            dict(
                type="http",
                tag=tag,
                server="127.0.0.1",
                server_port=endpoint.server_address[1],
            )
            for tag, endpoint in zip(("香港-游戏", "香港-家宽", "新加坡-住宅"), servers)
        ]
        c["routing"]["rules"] = {
            "fixed-home": {
                "match": {"any": [{"ip_cidr": ["127.0.0.2/32"]}]},
                "route": {"kind": "selector", "name": "hk-residential"},
                "strength": "normal",
            }
        }
        c["routing"]["rule_sets"] = {}
        for policy in c["routing"]["policies"].values():
            policy["rules"] = ["fixed-home"]
        for expected in (b"HOME", b"SG"):
            _, _, arts = compile_config(c, s, n)
            profile = json.loads(arts[0].profile)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            profile["inbounds"] = [
                {
                    "type": "mixed",
                    "tag": "test-in",
                    "listen": "127.0.0.1",
                    "listen_port": port,
                }
            ]
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "config.json"
                path.write_bytes(encode(profile))
                proc = subprocess.Popen(
                    [CORE, "run", "-c", str(path)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                try:
                    for _ in range(100):
                        if proc.poll() is not None:
                            self.fail(proc.stderr.read().decode())
                        try:
                            with socket.create_connection(
                                ("127.0.0.1", port), timeout=0.1
                            ):
                                break
                        except OSError:
                            time.sleep(0.03)
                    else:
                        self.fail("core did not start")
                    for host, body in [("127.0.0.2", b"HOME"), ("127.0.0.3", expected)]:
                        response = subprocess.run(
                            [
                                "curl",
                                "--silent",
                                "--show-error",
                                "--fail",
                                "--proxy",
                                f"http://127.0.0.1:{port}",
                                "--noproxy",
                                "",
                                "--max-time",
                                "3",
                                f"http://{host}/test",
                            ],
                            capture_output=True,
                            timeout=5,
                        )
                        self.assertEqual(response.returncode, 0, response.stderr)
                        self.assertEqual(response.stdout, body)
                finally:
                    proc.terminate()
                    proc.wait(timeout=3)
                    proc.stderr.close()
            c["targets"]["selectors"]["proxy"]["members"].reverse()
        self.assertEqual(servers[0].hits, [])

    def test_download_only_selector_or_country_acquires_catalog(self):
        from pathlib import Path
        import tempfile
        from server.publisher import Publisher
        from server.storage import atomic_write, encode

        for via in (
            {"kind": "selector", "name": "proxy"},
            {"kind": "country", "code": "HKG"},
        ):
            with self.subTest(via=via), tempfile.TemporaryDirectory() as tmp:
                c, s, n = fixture()
                c["routing"]["rule_sets"] = {
                    "remote": {
                        "type": "builtin",
                        "name": "geoip-cn",
                        "download_via": via,
                    }
                }
                c["routing"]["rules"] = {
                    "bypass": {
                        "match": {"any": [{"rule_set": "remote"}]},
                        "route": {"kind": "direct"},
                    }
                }
                for policy in c["routing"]["policies"].values():
                    policy.update(rules=["bypass"], final={"kind": "direct"})
                root = Path(tmp)
                atomic_write(root / "settings.json", encode(c))
                atomic_write(root / c["secrets_file"], encode(s))
                publisher = Publisher(
                    root / "settings.json",
                    root / "snapshot.json",
                    fetcher=lambda _: b"feed",
                    converter=lambda _: n,
                    measure=lambda *_: 1,
                    checker=check_profile,
                )
                self.assertTrue(publisher.refresh(), publisher.status())
                artifact = publisher.control.generation.artifacts[0]
                profile = json.loads(artifact.profile)
                expected = "proxy" if via["kind"] == "selector" else "country-HKG"
                self.assertEqual(
                    profile["route"]["rule_set"][0]["http_client"]["detour"], expected
                )
                self.assertIn(expected, [o["tag"] for o in profile["outbounds"]])
