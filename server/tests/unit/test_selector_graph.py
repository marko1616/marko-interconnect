"""Selector syntax and reference validation."""

import unittest

from server.configuration import normalize
from server.contracts import Invalid
from server.tests.fixtures.selectors import expanded, fixture, selector


class SelectorGraphTests(unittest.TestCase):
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

    def test_secret_reference_still_required(self):
        c, s, _ = fixture()
        s.clear()
        with self.assertRaisesRegex(Invalid, "missing_secret_ref"):
            normalize(c, s)
