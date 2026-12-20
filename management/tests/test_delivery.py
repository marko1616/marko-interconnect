import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from management import health, onboarding, ui, verify, windows_release
from management.settings import render
from server.contracts import Invalid
from server.settings import load_model

ROOT = Path(__file__).resolve().parents[2]


class Answers:
    def __init__(self, *values):
        self.values = iter(values)

    def prompt(self, *a, **kwargs):
        return self

    text = password = select = confirm = prompt

    def ask(self):
        return next(self.values)


class Journey(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(ROOT / "server/templates", self.root / "server/templates")
        self.feed = "https://subscriptions.invalid/private-123?format=test"
        self.base = "https://edge.invalid/api"
        self.private = self.root / "private-config"
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

    def test_real_prompt_keys_and_paste(self):
        import questionary
        from prompt_toolkit.application import create_app_session
        from prompt_toolkit.input import create_pipe_input
        from prompt_toolkit.output import DummyOutput

        class Terminal:
            def __init__(self, *keys):
                self.keys = iter(keys)

            def __getattr__(self, name):
                def prompt(*args, **kwargs):
                    def read():
                        with (
                            create_pipe_input() as pipe,
                            create_app_session(input=pipe, output=DummyOutput()),
                        ):
                            pipe.send_text(next(self.keys))
                            return getattr(questionary, name)(*args, **kwargs).ask()

                    return Mock(ask=read)

                return prompt

        onboarding.setup(self.root, Terminal("edge.invalid\r", self.feed + "\r", "y\r"))
        self.assertNotIn(self.feed, self.output.getvalue())
        model = load_model(self.root / "runtime/settings.json")
        with patch("sys.stdout.isatty", return_value=True):
            onboarding.pair(self.root, Terminal("\r", "y\r"))
        self.assertIn(onboarding.link(model, "windows"), self.output.getvalue())

    def test_new_setup_roundtrip_and_no_overwrite(self):
        onboarding.setup(self.root, Answers("edge.invalid/api", self.feed, True))
        doc = self.private / "settings.json"
        data = doc.read_bytes()
        model = load_model(self.root / "runtime/settings.json")
        self.assertNotIn(self.feed.encode(), data)
        self.assertNotIn(self.feed, self.output.getvalue())
        self.assertEqual(model.document()["schema_version"], 2)
        self.assertEqual(set(model.document()["devices"]), {"phone", "windows"})
        url = urlsplit(onboarding.link(model, "windows"))
        self.assertEqual((url.scheme, url.netloc), ("interconn", "connect"))
        fields = parse_qs(url.query)
        self.assertEqual(fields["url"], [self.base])
        self.assertGreaterEqual(len(fields["token"][0]), 32)
        self.assertNotIn(fields["token"][0].encode(), data)
        self.assertNotIn(fields["token"][0], onboarding.link(model, "phone"))
        for file in self.private.iterdir():
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            onboarding.setup(self.root, Answers())
        self.assertEqual(data, doc.read_bytes())
        render(self.root)
        self.assertEqual(
            onboarding.link(load_model(self.root / "runtime/settings.json"), "windows"),
            url.geturl(),
        )

    def test_first_publication_accepts_generated_device_and_has_ready_profiles(self):
        from server.http_api import V1_ROOT, v1_response
        from server.publisher import Publisher
        from server.tests.fixtures.selectors import fixture
        from server.storage import encode
        from server.rule_assets import decode_rules

        onboarding.setup(self.root, Answers("edge.invalid", self.feed, True))
        settings = self.root / "runtime/settings.json"
        assets = Mock()
        assets.read.return_value = decode_rules(
            encode({"version": 1, "rules": [{"ip_cidr": ["192.0.2.0/24"]}]})
        )
        pub = Publisher(
            settings,
            self.root / "snapshot",
            fetcher=lambda _: b"synthetic",
            converter=lambda _: fixture()[2],
            measure=lambda *_: 1,
            checker=lambda *_: None,
            rule_assets=assets,
        )
        self.assertTrue(pub.refresh())
        fields = parse_qs(
            urlsplit(onboarding.link(load_model(settings), "windows")).query
        )
        device = pub.control.authenticate(fields["token"][0])
        self.assertEqual(device, "windows")
        available = json.loads(v1_response(pub.control, device, V1_ROOT))["profiles"]
        self.assertIn({"key": "global-proxyonly", "status": "ready"}, available)
        for kind in ("policy", "sing-box"):
            self.assertTrue(
                json.loads(
                    v1_response(
                        pub.control, device, V1_ROOT + "/" + kind + "/global-proxyonly"
                    )
                )
            )

    def test_init_does_not_replace_an_installed_pair(self):
        cfg, keys = onboarding.new_settings(self.root, self.base, self.feed)
        target = onboarding.install(self.root, cfg, keys)
        before = {p.name: p.read_bytes() for p in self.private.iterdir()}
        different = onboarding.new_settings(self.root, self.base, self.feed)
        with self.assertRaises(FileExistsError):
            onboarding.install(self.root, *different)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.private.iterdir()})
        self.assertEqual(load_model(target).credentials(), keys)

    def test_existing_setup_only_starts_after_confirmation(self):
        onboarding.setup(self.root, Answers(self.base, self.feed, True))
        with patch(
            "management.docker.deploy", return_value=Mock(returncode=0)
        ) as deploy:
            onboarding.setup(self.root, Answers(False, False), start=True)
            deploy.assert_not_called()
            onboarding.setup(self.root, Answers(False, True, False), start=True)
            self.assertEqual(
                [c.args[0] for c in deploy.call_args_list], ["build", "up", "status"]
            )

    def test_existing_ready_publisher_can_pair_without_rebuild(self):
        onboarding.setup(self.root, Answers(self.base, self.feed, True))
        with (
            patch(
                "management.docker.deploy", return_value=Mock(returncode=0)
            ) as deploy,
            patch.object(onboarding, "pair") as pair,
        ):
            onboarding.setup(self.root, Answers(True, True), start=True)
            deploy.assert_called_once_with("status", self.root)
            pair.assert_called_once()

    def test_back_save_and_resume_no_deploy(self):
        onboarding.setup(
            self.root,
            Answers("bad?query", "wrong.invalid", ":back", self.base, ":save"),
        )
        draft = self.private / ".setup-draft"
        self.assertEqual(draft.stat().st_mode & 0o777, 0o600)
        onboarding.setup(self.root, Answers(True, "", self.feed, True))
        self.assertFalse(draft.exists())
        self.assertEqual(
            load_model(self.private / "settings.json").document()["server"][
                "public_base_url"
            ],
            self.base,
        )

    def test_cancel_never_writes_settings_or_shows_credentials(self):
        onboarding.setup(self.root, Answers(self.base, self.feed, False))
        self.assertFalse(self.private.exists())
        with patch("sys.stdout.isatty", return_value=False), self.assertRaises(Invalid):
            onboarding.pair(self.root, Answers())

    def test_private_pair_requires_consent(self):
        onboarding.setup(self.root, Answers(self.base, self.feed, True))
        with patch("sys.stdout.isatty", return_value=True):
            onboarding.pair(self.root, Answers("windows", False))
            self.assertNotIn("token=", self.output.getvalue())
            onboarding.pair(self.root, Answers("windows", True))
            self.assertIn("interconn://connect?", self.output.getvalue())
            onboarding.pair(self.root, Answers("phone", True))
            self.assertIn(self.base + "/api/config?key=", self.output.getvalue())

    def test_health_distinguishes_stale_and_absent(self):
        for ready, stale, expected in (
            (False, False, 1),
            (True, True, 2),
            (True, False, 0),
        ):
            data = dict(
                ready=ready,
                stale=stale,
                stage="publish",
                sources=[dict(source="primary", nodes=2, status="fresh")],
            )
            with patch.object(health, "read_health", return_value=data):
                self.assertEqual(health.report(), expected)
        self.assertIn("primary: fresh", self.output.getvalue())
        with patch.object(health, "read_health", side_effect=OSError):
            self.assertEqual(health.report(), 1)

    def test_menu_and_cli_share_winit(self):
        with (
            patch.object(ui, "ensure_iced_fonts", return_value="fonts"),
            patch.object(ui, "ensure_patched_winit", return_value="winit") as winit,
        ):
            ui.prepare_assets(False)
        winit.assert_called_once_with(ROOT)

    def test_archive_must_supply_source_and_match_explicit_revision(self):
        with self.assertRaises(Invalid):
            windows_release.revision_for(self.root)
        (self.root / ".source-revision").write_text("a" * 40 + "\n")
        self.assertEqual(windows_release.revision_for(self.root), "a" * 40)
        with self.assertRaises(Invalid):
            windows_release.revision_for(self.root, "b" * 40)

    def test_depth_samples_guardrail_validation(self):
        good = [{"result": "a" * 64}] * 4 + [{"result": None}] * 4
        self.assertTrue(verify.depth_samples_valid(good))
        bad_runtime_reject = [{"result": "a" * 64}] * 4 + [
            {"result": "reject"},
            {"result": None},
            {"result": "reject"},
            {"result": None},
        ]
        self.assertFalse(verify.depth_samples_valid(bad_runtime_reject))
        bad_bounded_reject = [{"result": None}] + [{"result": "a" * 64}] * 3 + [
            {"result": None}
        ] * 4
        self.assertFalse(verify.depth_samples_valid(bad_bounded_reject))
        self.assertFalse(verify.depth_samples_valid(good[:7]))
