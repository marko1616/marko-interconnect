"""Exercise the real management flow; all Docker, IP and credential inputs are synthetic."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from management import docker, ipv6, ipv6_probe, ui
from server.contracts import Invalid


def example():
    items = {}
    for region, v4, v6 in [("AA", "11.0.0.1", "2001:4860::1"),
                           ("BB", "12.0.0.1", "2606:4700::2")]:
        for address in (v4, v6):
            for protocol in ("vless", "hysteria2"):
                items[str(len(items))] = {
                    "country": region, "connection": {"server": address, "type": protocol,
                                                      "server_port": 443, "uuid": {"ref": "test"}}}
    return {"catalog": {"static_nodes": items, "health": {"timeout_seconds": 10}}}


class FakeDocker:
    def __init__(self, root):
        self.root = root
        self.commands = []
        self.dual = False
        self.running = True
        self.image = "sha256:" + "a" * 64
        self.healthy = ["OK"] * 8
        self.fail_up = False
        self.bridge = False
        self.ports = [{"host_ip": "127.0.0.1", "published": "8787", "target": 8787}]

    @staticmethod
    def name(enabled):
        return "example_default" + ("_ipv6_true" if enabled else "")

    def __call__(self, argv, root, label, payload=None, **kw):
        assert root == self.root and argv[0:3] == ["docker", "--host", "unix:///run/docker.sock"]
        self.commands.append(argv)
        a = argv[3:]
        assert "synthetic-value" not in str(a)
        if a[0] == "compose":
            assert a[1:5] == ["--project-directory", str(root), "-f", str(root / "compose.yml")]
            enabled = b"INTERCONN_IPV6=true" in (root / ".env").read_bytes()
            cmd = a[5:]
            if cmd == ["config", "--format", "json"]:
                return json.dumps({"name": "example", "services": {"config": {
                    "networks": {"default": {}}, "ports": self.ports}},
                    "networks": {"default": {"enable_ipv6": enabled, "name": self.name(enabled)}}})
            if cmd == ["ps", "-q", "config"]:
                return "a" * 64 if self.running else ""
            if cmd == ["config", "--images"]:
                return "example-config"
            if cmd == ["up", "-d", "--no-deps", "--force-recreate", "--no-build", "--pull", "never", "config"]:
                if self.fail_up:
                    raise ipv6.NetworkError("Ambiguous up")
                self.dual, self.running = enabled, True
                return ""
        if a[0] == "inspect":
            links = {self.name(self.dual): {"IPAddress": "172.18.0.3",
                                              "GlobalIPv6Address": "fd00::1" if self.dual else "",
                                              "IPv6Gateway": "fd00::2" if self.dual else ""}}
            ports = {"8787/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8787"}]}
            return "\n".join((str(root), self.image, json.dumps(ports), json.dumps(links)))
        if a[0] == "exec":
            return json.dumps({"route": 0 if self.dual else 101,
                               "tcp": ["OK"] * len(payload["addresses"])})
        if a[0] == "image":
            return self.image
        if a[0] == "version":
            return "29.1.0"
        if a[:5] == ["network", "create", "--driver", "bridge", "--ipv6"]:
            self.bridge = True
            return "b" * 64
        if a == ["network", "rm", "b" * 64]:
            self.bridge = False
            return "b" * 64
        if a[0] == "run":
            assert self.bridge and "--read-only" in a and "--pull=never" in a
            assert "--log-driver=none" in a and "--mount" not in a and "-v" not in a
            assert len(payload["nodes"]) == 8
            assert all(n["uuid"] == "synthetic-value" for n in payload["nodes"])
            return json.dumps(self.healthy)
        raise AssertionError(label)


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "with spaces"
        (self.root / "runtime").mkdir(parents=True)
        self.env = self.root / ".env"
        self.original = b"LOCAL_UID=1000\n# unchanged\nX=retained\n"
        self.env.write_bytes(self.original)
        self.env.chmod(0o600)
        (self.root / "compose.yml").write_bytes(b"# test")
        settings = self.root / "runtime/settings.json"
        settings.write_text(json.dumps(example()))
        settings.chmod(0o600)
        self.fake = FakeDocker(self.root)
        base = ["docker", "--host", "unix:///run/docker.sock"]
        project = base + ["compose", "--project-directory", str(self.root), "-f", str(self.root / "compose.yml")]
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        # Never patch the shared os module: read_private checks the real file owner.
        # Only root-run tests need a non-root caller for the publisher CLI.
        if os.getuid() == 0:
            caller = Mock(wraps=os, environ=os.environ)
            caller.getuid.return_value = 1000
            self.enterContext(patch.object(ipv6, "os", caller))
        self.enterContext(patch.object(sys.stdin, "isatty", return_value=True))
        self.enterContext(patch.object(sys.stdout, "isatty", return_value=True))
        self.enterContext(patch.object(ipv6, "docker_commands", return_value=(base, project, False)))
        self.enterContext(patch.object(ipv6, "command", self.fake))
        self.enterContext(patch.object(ipv6, "reachability",
                                      side_effect=lambda a: {"route": 0, "tcp": ["OK"] * len(a)}))
        self.guard = self.enterContext(patch.object(ipv6, "require_safe_uplink", return_value=1))
        self.load = self.enterContext(patch.object(ipv6, "load_model"))
        self.load.return_value.document.return_value = example()
        self.load.return_value.credentials.return_value = {"test": "synthetic-value"}
        self.out, self.confirm = [], Mock(return_value=True)
        self.app = ipv6.PublisherNetwork(self.root, self.out.append, self.confirm)

    def count(self, op):
        return sum(op in cmd for cmd in self.fake.commands)

    def test_read_only_route_check(self):
        self.assertEqual(self.app.run("check"), 2)
        self.assertIn("config IPv6 route: errno=101", self.out)
        self.assertEqual(self.count("network") + self.count("up"), 0)
        self.confirm.assert_not_called()
        self.load.assert_not_called()

    def test_enable_repeat_disable(self):
        self.fake.healthy[5] = "google-failed"
        self.assertEqual(self.app.run("enable"), 0)
        self.assertEqual(self.env.read_bytes(), self.original + b"INTERCONN_IPV6=true\n")
        self.assertEqual(self.app.run("enable"), 0)
        self.assertEqual(self.count("up"), 1)
        self.assertEqual(self.app.run("check"), 0)
        self.guard.side_effect = AssertionError("disable must not require IPv6")
        self.assertEqual(self.app.run("disable"), 0)
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertEqual(self.count("up"), 2)
        self.assertFalse(self.fake.dual or self.fake.bridge)
        self.assertNotIn("synthetic-value", str(self.out))

    def test_cancel_and_no_effect(self):
        self.confirm.side_effect = [False, True, False]
        self.assertEqual(self.app.run("enable"), 1)
        self.assertEqual(self.count("network"), 0)
        self.assertEqual(self.app.run("enable"), 1)
        self.assertFalse(self.fake.bridge)
        self.assertEqual(self.count("up"), 0)
        self.assertEqual(self.env.read_bytes(), self.original)

    def test_missing_v6_or_regional_ipv4_refused(self):
        for ids in ((2, 3, 6, 7), (4, 5)):
            self.fake.healthy = ["cachefly-failed" if i in ids else "OK" for i in range(8)]
            with self.assertRaises(ipv6.NetworkError):
                self.app.run("enable")
            self.assertFalse(self.fake.bridge)
        self.assertEqual(self.count("up"), 0)
        self.assertEqual(self.env.read_bytes(), self.original)

    def test_guard_or_port_mismatch_stops_before_bridge(self):
        self.guard.side_effect = ipv6.NetworkError("RA risk")
        with self.assertRaisesRegex(ipv6.NetworkError, "RA risk"):
            self.app.run("enable")
        self.fake.ports[0]["host_ip"] = "0.0.0.0"
        with self.assertRaisesRegex(ipv6.NetworkError, "port"):
            self.app.run("enable")
        self.assertEqual(self.count("network"), 0)

    def test_concurrent_change_is_not_overwritten(self):
        def approve(prompt):
            if "Recreate" in prompt:
                self.env.write_bytes(b"X=user-edit\n")
            return True
        self.confirm.side_effect = approve
        with self.assertRaisesRegex(ipv6.NetworkError, "changed"):
            self.app.run("enable")
        self.assertEqual(self.env.read_bytes(), b"X=user-edit\n")
        self.assertEqual(self.count("up"), 0)

    def test_pre_up_failure_restores_original_switch(self):
        with patch.object(self.app, "plan", side_effect=[self.app.plan(), self.app.plan(),
                                                      ipv6.NetworkError("bad plan")]):
            with self.assertRaisesRegex(ipv6.NetworkError, "bad plan"):
                self.app.run("enable")
        self.assertEqual(self.env.read_bytes(), self.original)
        self.assertEqual(self.count("up"), 0)

    def test_failed_up_is_not_replayed_and_stopped_publisher_can_be_restored(self):
        self.fake.fail_up = True
        with self.assertRaisesRegex(ipv6.NetworkError, "Ambiguous"):
            self.app.run("enable")
        self.assertEqual(self.count("up"), 1)
        self.assertIn("ipv6 disable", self.out[-1])
        self.fake.fail_up, self.fake.running = False, False
        self.assertEqual(self.app.run("disable"), 0)
        self.assertEqual(self.env.read_bytes(), self.original)

    def test_override_and_missing_runtime_stop_before_mutation(self):
        with patch.dict(os.environ, {"INTERCONN_IPV6": "false"}):
            with self.assertRaisesRegex(ipv6.NetworkError, "overrides"):
                ipv6.PublisherNetwork(self.root, self.out.append, self.confirm)
        self.load.side_effect = Invalid("missing_secret_ref")
        with self.assertRaises(Invalid):
            self.app.run("enable")
        self.assertEqual(self.count("network") + self.count("up"), 0)


class GuardTests(unittest.TestCase):
    def test_unsafe_ra_network_refused(self):
        result = '[{"dst":"default","dev":"eth0","protocol":"ra"}]'
        with patch.object(ipv6, "command", return_value=result), \
                patch.object(Path, "read_text", side_effect=["0", "1", "0", "2"]):
            with self.assertRaisesRegex(ipv6.NetworkError, "RA handling"):
                ipv6.require_safe_uplink(Path("."), Mock())
            self.assertEqual(ipv6.require_safe_uplink(Path("."), Mock()), 0)

    def test_no_sudo_or_probe_for_remote(self):
        with patch.object(docker.shutil, "which", return_value="/usr/bin/docker"), \
                patch.object(docker, "_docker_target", return_value=(["docker"], "ssh://test")), \
                patch.object(docker.subprocess, "run") as run:
            with self.assertRaisesRegex(Invalid, "ipv6_local_daemon"):
                docker.docker_commands(Path("."), local_only=True)
            run.assert_not_called()

    def test_redact_docker_stderr(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 1, b"", b"secret-canary ip6tables")):
            with self.assertRaises(ipv6.NetworkError) as caught:
                ipv6.command(["docker"], ".", "bridge")
            self.assertIn("firewall", str(caught.exception))
            self.assertNotIn("canary", str(caught.exception))

    def test_duplicate_and_custom_env_untouched(self):
        for raw in (b"INTERCONN_IPV6=true\n" * 2, b"export INTERCONN_IPV6=1\n"):
            with self.assertRaises(ipv6.NetworkError):
                ipv6.edit_switch(raw, False)

    def test_menu_and_default_no(self):
        q, c = Mock(), Mock()
        q.select.return_value.ask.side_effect = ["Enable IPv6 dual-stack", "Back"]
        q.confirm.return_value.ask.return_value = None
        with patch.object(ipv6, "PublisherNetwork") as manager:
            ui.ipv6_menu(c, q)
            manager.return_value.run.assert_called_once_with("enable")
            self.assertFalse(manager.call_args.args[2]("test"))
            q.confirm.assert_called_once_with("test", default=False)

    def test_worker_route_and_no_egress(self):
        with patch.object(ipv6_probe.socket, "socket") as sock:
            obj = sock.return_value.__enter__.return_value
            obj.connect_ex.return_value = 101
            self.assertEqual(ipv6_probe.reachability([]), {"route": 101, "tcp": []})
            obj.send.assert_not_called()
            obj.sendto.assert_not_called()

    def test_home_and_navigation_keep_every_action_accessible(self):
        import questionary
        actions = ["setup", "pair", None] + [a for seq in ui.SECTIONS.values() for a in seq]
        self.assertCountEqual(actions, [a for _, a, _ in ui.MENU])
        with patch.object(questionary, "select") as select, patch.object(ui, "ipv6_action") as run:
            select.return_value.ask.side_effect = [
                ui.NETWORK_MENU, "Check IPv6 connectivity", "Back",
                "Service status and logs", "Back", "Exit",
            ]
            self.assertEqual(ui.menu(), 0)
            self.assertEqual(run.call_args.args[0], "check")
            self.assertIn(ui.NETWORK_MENU, select.call_args_list[0].kwargs["choices"])
            self.assertLessEqual(len(select.call_args_list[0].kwargs["choices"]), 7)
