"""New pipeline acceptance: closed input, shared IR, transactions and real core."""

import copy
import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from management.migration import migrate_v2
from management.settings import render
from server.compiler import compile_artifact
from server.configuration import bind_devices, normalize
from server.contracts import Invalid
from server.explain import decision
from server.migration import migrate_document
from server.model import DraftBatch
from server.probes import check_profile
from server.publication import CoreValidator
from server.publisher import Publisher
from server.settings import decode, load_model
from server.storage import atomic_write, encode
from server.tests.fixtures import ROOT
from server.tests.fixtures.catalog import catalog
from server.tests.fixtures.config import (
    application_root,
    four_devices,
    nodes,
    root_settings,
)


class ModelTests(unittest.TestCase):
    def test_four_devices_share_policy_and_network_without_losing_identity(self):
        root = four_devices()
        before = copy.deepcopy(root)
        config, secrets = migrate_document(root)
        self.assertEqual(root, before)
        self.assertEqual(len(config["networks"]), 1)
        self.assertEqual(len({d["policy"] for d in config["devices"].values()}), 2)
        self.assertEqual(
            len(
                {
                    d["attachments"][next(iter(config["networks"]))]["private_key"][
                        "ref"
                    ]
                    for d in list(config["devices"].values())[1:]
                }
            ),
            3,
        )
        model = normalize(config, secrets)
        plans = bind_devices(model)
        self.assertEqual(len(plans), 25)
        for plan in plans:
            p = json.loads(compile_artifact(plan, catalog(model)).profile)
            check_profile(p)
            self.assertTrue(
                any(r.get("outbound") == "country-SGP" for r in p["route"]["rules"])
            )
        self.assertNotIn("SECRET", json.dumps(config))
        self.assertEqual(
            [
                v
                for v in secrets.values()
                if v in ("0" * 40, "1" * 40, "2" * 40, "3" * 40)
            ],
            ["0" * 40, "1" * 40, "2" * 40, "3" * 40],
        )

    def test_v1_and_explicit_v2_compile_identical_bytes(self):
        old = four_devices()
        cfg, secrets = migrate_document(old)
        left, right = normalize(old), normalize(cfg, secrets)
        self.assertEqual(left.version, right.version)
        c = catalog(left)
        self.assertEqual(
            [compile_artifact(p, c) for p in bind_devices(left)],
            [compile_artifact(p, c) for p in bind_devices(right)],
        )

    def test_no_nan_duplicate_keys_or_symlink_secrets(self):
        for raw in [b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}']:
            with self.assertRaises(Invalid):
                decode(raw)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            c, s = migrate_document(root_settings())
            atomic_write(p / "secret-real", encode(s))
            (p / "secrets.json").symlink_to(p / "secret-real")
            atomic_write(p / "settings", encode(c))
            with self.assertRaisesRegex(Invalid, "symlink"):
                load_model(p / "settings")

    def test_catalog_and_plan_versions_cannot_mix(self):
        m = normalize(root_settings())
        c = catalog(m)
        with self.assertRaisesRegex(Invalid, "version_mismatch"):
            compile_artifact(bind_devices(m)[0], replace(c, config_version="different"))

    def test_explain_uses_ir_and_missing_context_is_unknown(self):
        m = normalize(application_root())
        a = compile_artifact(bind_devices(m)[0], catalog(m))
        ir = json.loads(a.ir)
        self.assertEqual(
            decision(ir, {"process_name": ["curl"]})["route"], "chain:private"
        )
        self.assertEqual(
            decision(ir, {"domain": ["example.invalid"]})["outcome"], "unknown"
        )
        self.assertEqual(json.loads(a.policy)["rules"], ir["rules"])
        self.assertNotIn("server_port", a.policy.decode())

    def test_core_rejects_bad_protocol_before_publication(self):
        m = normalize(root_settings())
        a = compile_artifact(bind_devices(m)[0], catalog(m))
        p = json.loads(a.profile)
        p["outbounds"][0]["type"] = "not-a-core-protocol"
        b = DraftBatch(
            m.version, "x", time.monotonic() + 10, (replace(a, profile=encode(p)),)
        )
        with self.assertRaises(Invalid):
            CoreValidator(check_profile).validate(b)

    def test_runtime_does_not_import_v1_compiler_or_test_oracle(self):
        import ast

        for path in (ROOT / "server").rglob("*.py"):
            if "tests" in path.parts:
                continue
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.ImportFrom):
                    self.assertNotIn("reference", node.module or "")
        self.assertFalse((ROOT / "server" / "profiles.py").exists())
        self.assertFalse((ROOT / "server" / "selection.py").exists())


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.file = self.path / "settings.json"
        self.root = four_devices()
        atomic_write(self.file, encode(self.root))

    def publisher(self, **extra):
        return Publisher(
            self.file,
            self.path / "snapshot.json",
            fetcher=lambda _: b"feed",
            converter=lambda _: nodes(),
            measure=lambda *_: 1,
            checker=lambda _: None,
            **extra,
        )

    def test_migration_preview_apply_idempotence_and_exact_backup(self):
        original = self.file.read_bytes()
        preview = migrate_v2(self.file)
        self.assertEqual(list(self.path.iterdir()), [self.file])
        result = migrate_v2(self.file, apply=True, expected_digest=preview["digest"])
        self.assertEqual(Path(result["backup"]).read_bytes(), original)
        self.assertEqual(Path(result["secrets_file"]).stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(load_model(self.file).document()["devices"]), 4)
        before = sorted(self.path.iterdir())
        self.assertFalse(migrate_v2(self.file)["changed"])
        self.assertEqual(before, sorted(self.path.iterdir()))

    def test_stale_preview_never_writes(self):
        preview = migrate_v2(self.file)
        atomic_write(
            self.file,
            encode(dict(self.root, public_base_url="https://example.invalid")),
        )
        old = self.file.read_bytes()
        with self.assertRaisesRegex(Invalid, "source_changed"):
            migrate_v2(self.file, apply=True, expected_digest=preview["digest"])
        self.assertEqual(old, self.file.read_bytes())
        self.assertEqual(list(self.path.iterdir()), [self.file])

    def test_interrupted_migration_retains_original_and_recovery_files(self):
        before = self.file.read_bytes()
        p = migrate_v2(self.file)
        with patch(
            "management.migration.atomic_write", side_effect=OSError("disk full")
        ):
            with self.assertRaises(OSError):
                migrate_v2(self.file, apply=True, expected_digest=p["digest"])
        self.assertEqual(self.file.read_bytes(), before)
        self.assertEqual(len(list(self.path.glob("*.v1-backup-*"))), 1)
        self.assertEqual(len(list(self.path.glob("secrets-v2-*"))), 1)

    def test_no_artifact_publish_on_one_device_rejection(self):
        p = self.publisher()
        self.assertTrue(p.refresh())
        old = p.snapshot.read_bytes()
        g = p.control.generation
        p.validator.checker = lambda _: (_ for _ in ()).throw(Invalid("rejected"))
        self.assertFalse(p.refresh())
        self.assertEqual(p.snapshot.read_bytes(), old)
        self.assertIs(p.control.generation, g)

    def test_config_change_during_check_cannot_publish(self):
        p = self.publisher()
        self.assertTrue(p.refresh())
        old = p.snapshot.read_bytes()

        def changed(_):
            self.root["devices"][0]["destination_rules"][0]["match"]["domain"] = [
                "changed.example.invalid"
            ]
            atomic_write(self.file, encode(self.root))

        p.validator.checker = changed
        self.assertFalse(p.refresh())
        self.assertEqual(p.status()["error"], "config_changed_during_build")
        self.assertEqual(p.snapshot.read_bytes(), old)

    def test_expired_catalog_evidence_rejected(self):
        now = [0]
        p = self.publisher(clock=lambda: now[0])
        p.validator.checker = lambda _: now.__setitem__(0, 1000)
        self.assertFalse(p.refresh())
        self.assertEqual(p.status()["error"], "catalog_expired")
        self.assertFalse(p.snapshot.exists())

    def test_evidence_is_owner_bound_and_cannot_be_json_report(self):
        m = normalize(self.root)
        a = compile_artifact(bind_devices(m)[0], catalog(m))
        b = DraftBatch(m.version, "x", 100, (a,))
        one = CoreValidator(lambda _: None)
        two = CoreValidator(lambda _: None)
        with self.assertRaises(Invalid):
            two.unwrap(one.validate(b))
        with self.assertRaises(Invalid):
            one.unwrap({"validated": True})

    def test_restore_revalidates_exact_artifacts(self):
        p = self.publisher()
        self.assertTrue(p.refresh())
        q = self.publisher()
        q.validator.checker = lambda _: (_ for _ in ()).throw(Invalid("rejected"))
        q.restore()
        self.assertIsNone(q.control.generation)
        q = self.publisher()
        q.restore()
        self.assertEqual(q.data, p.data)

    def test_render_secrets_first_preserves_env_and_private_files(self):
        private = self.path / "private-config"
        private.mkdir()
        atomic_write(private / "settings.json", self.file.read_bytes())
        preview = migrate_v2(private / "settings.json")
        migrate_v2(
            private / "settings.json", apply=True, expected_digest=preview["digest"]
        )
        atomic_write(self.path / ".env", b"CUSTOM=keep\nLOCAL_UID=999\n")
        runtime = render(self.path)
        self.assertEqual(len(load_model(runtime).document()["devices"]), 4)
        self.assertIn("CUSTOM=keep", (self.path / ".env").read_text())
        self.assertEqual(runtime.stat().st_mode & 0o777, 0o600)


class V2HttpTests(unittest.TestCase):
    def test_precompiled_delivery_v2_secrets_rotation_and_pending_contract(self):
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer

        from server.http_api import handler_for

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            c, s = migrate_document(four_devices())
            atomic_write(p / "settings", encode(c))
            atomic_write(p / "secrets.json", encode(s))
            publisher = Publisher(
                p / "settings",
                p / "snapshot",
                fetcher=lambda _: b"feed",
                converter=lambda _: nodes(),
                measure=lambda *_: 1,
                checker=check_profile,
            )
            self.assertTrue(publisher.refresh(), publisher.status())
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(publisher))
            thread = threading.Thread(target=server.serve_forever)
            thread.start()

            def get(path="/api/client-bundle", token="0" * 40):
                request = urllib.request.Request(
                    f"http://127.0.0.1:{server.server_port}{path}",
                    headers={"Authorization": "Bearer " + token},
                )
                try:
                    with urllib.request.urlopen(request) as r:
                        return r.status, json.load(r)
                except urllib.error.HTTPError as e:
                    return e.code, json.load(e)

            try:
                with patch(
                    "server.publisher.compile_artifact",
                    side_effect=AssertionError("HTTP must not compile"),
                ):
                    self.assertEqual(get()[0], 200)
                    self.assertEqual(
                        get("/api/config?port=12000&user=test&password=synthetic")[1][
                            "inbounds"
                        ][0]["listen_port"],
                        12000,
                    )
                    self.assertEqual(get("/api/config?port=0")[0], 400)
                    self.assertEqual(get("/api/config-global-full")[0], 409)
                    self.assertEqual(get("/api/config-whitelist-proxyonly")[0], 200)
                key = c["devices"]["device-0"]["api_key"]["ref"]
                s[key] = "rotated_" + "r" * 40
                atomic_write(p / "secrets.json", encode(s))
                self.assertEqual(get()[0], 401)
                self.assertEqual(get(token=s[key])[0], 200)
                c["devices"]["device-0"]["ingress"] = "tun"
                atomic_write(p / "settings", encode(c))
                self.assertEqual(get(token=s[key])[0], 503)
                self.assertTrue(publisher.refresh())
                self.assertEqual(get(token=s[key])[0], 200)
                self.assertNotIn(
                    "mixed",
                    [i["type"] for i in get(token=s[key])[1]["profile"]["inbounds"]],
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_safe_last_good_on_disk_failure_and_backup_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            atomic_write(p / "settings", encode(four_devices()))
            preview = migrate_v2(p / "settings")
            result = migrate_v2(
                p / "settings", apply=True, expected_digest=preview["digest"]
            )
            migrated = load_model(p / "settings")
            atomic_write(p / "settings", Path(result["backup"]).read_bytes())
            self.assertEqual(
                [v.contract for v in bind_devices(load_model(p / "settings"))],
                [v.contract for v in bind_devices(migrated)],
            )
            publisher = Publisher(
                p / "settings",
                p / "snapshot",
                fetcher=lambda _: b"feed",
                converter=lambda _: nodes(),
                measure=lambda *_: 1,
                checker=lambda _: None,
            )
            self.assertTrue(publisher.refresh())
            old = publisher.control.generation
            with patch.object(
                publisher.store, "save", side_effect=OSError("disk full")
            ):
                self.assertFalse(publisher.refresh())
            self.assertIs(publisher.control.generation, old)
