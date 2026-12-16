"""Model immutability, input validation and catalog identity."""

import copy
import unittest

from server.configuration import bind_devices, normalize
from server.contracts import Invalid
from server.migration import migrate_document
from server.tests.fixtures.catalog import catalog
from server.tests.fixtures.config import (
    application_root,
    four_devices,
    nodes,
    root_settings,
)


class ModelTests(unittest.TestCase):
    def test_snapshot_values_are_deeply_immutable(self):
        m = normalize(root_settings())
        d = m.document()
        d["devices"].clear()
        self.assertTrue(m.document()["devices"])
        p = bind_devices(m)[0]
        p.document()["policy"]["rules"].clear()
        self.assertTrue(p.document()["policy"]["rules"])
        with self.assertRaises(Exception):
            p.contract = "forged"

    def test_invalid_cross_references_and_unknown_fields(self):
        cfg, secret = migrate_document(four_devices())
        mutations = [
            lambda c: c.update(typo=True),
            lambda c: c["devices"]["device-0"].update(policy="missing"),
            lambda c: c["devices"]["device-0"].update(api_key={"ref": "missing"}),
            lambda c: c["devices"]["device-0"].update(platform="mac"),
            lambda c: next(iter(c["routing"]["rules"].values())).update(
                route={"kind": "network", "name": "missing"}
            ),
            lambda c: c["targets"]["selectors"].update(
                direct=c["targets"]["selectors"]["proxy"]
            ),
        ]
        for mutation in mutations:
            c = copy.deepcopy(cfg)
            mutation(c)
            with self.subTest(mutation=mutation), self.assertRaises(Invalid):
                normalize(c, secret)

    def test_cycles_mandatory_order_and_attachment_violation(self):
        cfg, secrets = migrate_document(application_root())
        c = copy.deepcopy(cfg)
        c["routing"]["rule_sets"]["cycle"] = {
            "type": "inline",
            "match": {"any": [{"rule_set": "cycle"}]},
        }
        with self.assertRaisesRegex(Invalid, "cycle"):
            normalize(c, secrets)
        c = copy.deepcopy(cfg)
        p = next(iter(c["routing"]["policies"].values()))
        p["rules"] = p["rules"][1:] + p["rules"][:1]
        with self.assertRaisesRegex(Invalid, "mandatory"):
            normalize(c, secrets)
        c, secrets = migrate_document(four_devices())
        c["devices"]["device-1"]["attachments"].clear()
        with self.assertRaises(Invalid):
            normalize(c, secrets)

    def test_conflicting_identity_is_unknown_and_not_double_counted(self):
        m = normalize(root_settings())
        n = nodes()[0]
        c = catalog(m, [n, dict(n, tag="Singapore")]).document()["nodes"]
        self.assertEqual(len(c), 1)
        self.assertEqual(c[0]["country"], "ukn")
