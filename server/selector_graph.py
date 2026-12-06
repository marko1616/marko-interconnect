"""Pure selector composition: flat expansion and structural references are distinct.

Only operator-authored regexes are evaluated; matching uses display names, never
transport fields or credentials. Graph validation precedes catalog-dependent expansion.
"""

import re
from .nodes import node_identity
from .validation import require


def validate_selectors(selectors, normalize_country):
    edges = {name: [] for name in selectors}
    for name, sel in selectors.items():
        if not isinstance(sel["members"], list):
            continue
        for member in sel["members"]:
            source = member.get("expand", member.get("ref"))
            if source["kind"] == "country":
                source["code"] = normalize_country(source["code"])
            if source["kind"] == "selector":
                require(source["name"] in selectors, "unknown_selector_reference")
                edges[name].append(source["name"])
            if "match" in member:
                try:
                    re.compile(member["match"]["name_regex"])
                except re.error:
                    require(False, "selector_name_regex")
        require(
            sel["default"]["strategy"] != "lowest_latency"
            or all("expand" in m for m in sel["members"]),
            "selector_latency_requires_flat_members",
        )
    done, active = set(), set()

    def visit(name):
        require(name not in active, "selector_cycle")
        if name in done:
            return
        active.add(name)
        for child in edges[name]:
            visit(child)
        active.remove(name)
        done.add(name)

    for name in selectors:
        visit(name)


class SelectorGraph:
    """Memoized view of one immutable compile input; no runtime selection state."""

    def __init__(self, selectors, nodes):
        self.selectors = selectors
        self.nodes = nodes
        self._entries = {}
        self._leaves = {}

    def source(self, source):
        if source["kind"] == "pool":
            return self.nodes
        if source["kind"] == "country":
            return [n for n in self.nodes if n["country"] == source["code"]]
        return self.leaves(source["name"])

    def entries(self, name):
        if name in self._entries:
            return self._entries[name]
        sel = self.selectors[name]
        result, seen = [], set()
        if not isinstance(sel["members"], list):
            filt = sel["members"].get("filter", {})
            nodes = [
                n
                for n in self.nodes
                if ("country" not in filt or n["country"] == filt["country"])
                and ("origin" not in filt or n["origin"] == filt["origin"])
                and ("sources" not in filt or set(n["sources"]) & set(filt["sources"]))
            ]
            result = [("node", n) for n in nodes[: sel.get("limit", 5000)]]
        else:
            for member in sel["members"]:
                if "ref" in member:
                    source = member["ref"]
                    require(self.source(source), "selector_empty_reference")
                    key = (source["kind"], source.get("code", source.get("name")))
                    if key not in seen:
                        result.append(("ref", source))
                        seen.add(key)
                else:
                    pattern = (
                        re.compile(member["match"]["name_regex"])
                        if "match" in member
                        else None
                    )
                    for node in self.source(member["expand"]):
                        if pattern and not pattern.search(node["display_name"]):
                            continue
                        key = ("node", node_identity(node["connection"]))
                        if key not in seen:
                            result.append(("node", node))
                            seen.add(key)
                require(len(result) <= 5000, "selector_member_limit")
            require(result, "selector_empty")
        self._entries[name] = result
        return result

    def leaves(self, name):
        if name not in self._leaves:
            result, seen = [], set()
            for kind, value in self.entries(name):
                for node in [value] if kind == "node" else self.source(value):
                    ident = node_identity(node["connection"])
                    if ident not in seen:
                        result.append(node)
                        seen.add(ident)
            # Legacy selectors retain their historical ordering/membership.
            self._leaves[name] = (
                result
                if isinstance(self.selectors[name]["members"], list)
                else [n for _, n in self.entries(name)]
            )
        return self._leaves[name]

    def default_entry(self, name):
        entries = self.entries(name)
        if self.selectors[name]["default"]["strategy"] == "first":
            return entries[0]
        return min(
            entries, key=lambda entry: (entry[1]["health"]["score_ms"], entry[1]["id"])
        )
