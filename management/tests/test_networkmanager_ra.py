"""NetworkManager RA ownership checks. No real NICs, secrets or Docker access."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

from management import ipv6


class NetworkManagerRATests(unittest.TestCase):
    def setUp(self):
        self.uuid = "e48e3253-c11a-4cfc-802f-221af05c0001"
        self.row = {"dev": "enp8s0", "protocol": "ra", "dst": "default",
                    "gateway": "fe80::a", "expires": False}
        self.routes = [self.row]
        self.values = {"GENERAL.STATE": "100 (connected)", "GENERAL.CON-UUID": self.uuid,
                       "ipv6.method": "auto", "ipv6.ignore-auto-routes": "no",
                       "IP6.GATEWAY": "fe80:0:0:0:0:0:0:a"}
        self.out = []
        self.asked = []
        self.accept = "0"
        self.root = Path("/example")
        self.enterContext(patch.object(ipv6.subprocess, "run", side_effect=self.invoke))
        self.enterContext(patch.object(Path, "read_text", autospec=True,
                                       side_effect=lambda path: self.accept if path.name == "accept_ra" else "0"))

    def invoke(self, args, **kwargs):
        if args[0] == "ip":
            self.assertEqual(args[1:], ["-j", "-6", "route", "show", "table", "all", "default"])
            return subprocess.CompletedProcess(args, 0, json.dumps(self.routes).encode(), b"")
        self.assertEqual(args[:8], ["env", "LC_ALL=C", "nmcli", "--colors", "no",
                                    "--escape", "no", "--get-values"])
        field = args[8]
        self.asked.append(field)
        if field.startswith("ipv6."):
            self.assertEqual(args[9:], ["connection", "show", "uuid", self.uuid])
        else:
            self.assertEqual(args[9:], ["device", "show", "enp8s0"])
        value = self.values[field]
        if isinstance(value, list):
            value = value.pop(0)
        if value is None:
            return subprocess.CompletedProcess(args, 127, b"", b"unexpected-detail")
        return subprocess.CompletedProcess(args, 0, value.encode(), b"")

    def verify(self):
        return ipv6.require_safe_uplink(self.root, self.out.append)

    def test_active_userspace_ra_on_same_interface_and_gateway(self):
        self.assertEqual(self.verify(), 0)
        self.assertIn("RA gateway matches", self.out[-1])
        self.assertNotIn(self.uuid, str(self.out))
        self.assertNotIn("fe80:", str(self.out))
        self.assertEqual(self.asked.count("GENERAL.CON-UUID"), 2)

    def test_numeric_ra_protocol_and_scope(self):
        self.row["protocol"] = 9
        self.values["IP6.GATEWAY"] = "fe80::a%enp8s0"
        self.assertEqual(self.verify(), 0)

    def test_non_owner_or_inconclusive_nmcli_output(self):
        cases = [("GENERAL.STATE", None), ("GENERAL.STATE", "30 (disconnected)"),
                 ("GENERAL.STATE", "100 (connected (externally))"),
                 ("GENERAL.CON-UUID", "--"), ("ipv6.method", "manual"),
                 ("ipv6.ignore-auto-routes", "yes"), ("IP6.GATEWAY", "fe80::b"),
                 ("IP6.GATEWAY", ""), ("IP6.GATEWAY", "fe80::a%eth0"),
                 ("GENERAL.CON-UUID", [self.uuid, "different"])]
        for key, val in cases:
            with self.subTest(key=key, val=val), patch.dict(self.values, {key: val}):
                with self.assertRaises(ipv6.NetworkError) as caught:
                    self.verify()
                self.assertNotIn("unexpected-detail", str(caught.exception))
                self.assertNotIn(self.uuid, str(caught.exception))

    def test_kernel_ra_still_blocked_and_static_not_reclassified(self):
        self.accept = "1"
        with self.assertRaisesRegex(ipv6.NetworkError, "RA handling"):
            self.verify()
        self.accept = "0"
        self.row["protocol"] = "static"
        del self.row["expires"]
        self.assertEqual(self.verify(), 0)
        self.assertFalse(self.asked)

    def test_verifying_one_route_does_not_waive_other_routes(self):
        self.routes.append({"dev": "eth1", "protocol": "dhcp", "dst": "default", "expires": 60})
        with self.assertRaisesRegex(ipv6.NetworkError, "RA handling"):
            self.verify()

    def test_recheck_before_any_bridge_creation(self):
        def confirm(_):
            self.values["IP6.GATEWAY"] = "fe80::b"
            return True

        app = Mock(root=self.root, confirm=confirm)
        app.engine.return_value = "29.0.0"
        group = [ipv6.Target("HK", 6, "vless", "test", ("2001:db8::a", 443))]
        with self.assertRaisesRegex(ipv6.NetworkError, "gateway"):
            ipv6.PublisherNetwork.preflight(app, group, Mock(), "test-image")
        app.engine.assert_called_once_with("Check Engine version", "version", "--format", "{{.Server.Version}}")

    def test_final_review_connection_lost_before_write(self):
        self.values["GENERAL.STATE"] = "30 (disconnected)"
        app = Mock(root=self.root)
        with patch.object(ipv6, "atomic_write") as write:
            with self.assertRaisesRegex(ipv6.NetworkError, "active managed"):
                ipv6.PublisherNetwork.apply(app, True, None, None, "test-image", None)
            write.assert_not_called()
            app.project.assert_not_called()
