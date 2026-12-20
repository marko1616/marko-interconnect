"""Lower a bound plan and its compiled selector graph into v1 documents."""

import copy
import json

from .compiler import selector_members
from .contracts import Invalid
from .countries import country_tag
from .selector_graph import SelectorGraph
from .validation import require

MATCH_FIELDS = {
    "domain",
    "domain_suffix",
    "domain_keyword",
    "domain_regex",
    "ip_cidr",
    "process_name",
    "process_path",
    "invert",
}


def bootstrap(dns):
    return {
        "type": "https",
        "server": dns["server"],
        "path": dns["path"],
        **({"server_port": dns["port"]} if "port" in dns else {}),
    }


def dial_base(dns):
    # Bootstrap uses the native direct dialer, independent of route.final.
    # An explicit detour can be rejected for an empty direct outbound.
    return {
        "dns": {"servers": [dict(bootstrap(dns), tag="bootstrap")]},
        "outbounds": [
            {"type": "direct", "tag": "direct", "domain_resolver": "bootstrap"}
        ],
    }


def project_wireguard(plan):
    from .compiler import wireguard_endpoints

    doc = plan.document()
    endpoints = [e for e in wireguard_endpoints(doc["networks"]) if e["system"]]
    if not endpoints:
        return {"configured": False}
    return {
        "configured": True,
        "sing_box_config": {
            "log": {"level": "warn"},
            **dial_base(doc["dns"]["bootstrap"]),
            "endpoints": endpoints,
        },
    }


def project_forward(plan, catalog, artifact, assets):
    doc = plan.document()
    require(doc["dns_enabled"], "v1_dns_disabled")
    profile = json.loads(artifact.profile)
    native = {o["tag"]: o for o in profile["outbounds"]}
    records = {n["display_name"]: n for n in catalog.document()["nodes"]}
    named = {
        n["name"]: n["display_name"]
        for n in records.values()
        if n["origin"] == "static"
    }
    nodes, groups, outbounds = {}, {}, {}
    private = {}

    def reference(tag):
        if native[tag]["type"] == "selector":
            if tag not in groups:
                group = native[tag]
                groups[tag] = {
                    "members": [reference(t) for t in group["outbounds"]],
                    "default": reference(group["default"]),
                }
            return {"group": tag}
        node = records[tag]
        ident = node["id"]
        nodes[ident] = {k: node[k] for k in ("display_name", "country")}
        outbounds[ident] = dict(native[tag], tag=ident, domain_resolver="bootstrap")
        return {"node": ident}

    def action(target):
        kind = target["kind"]
        if kind in ("direct", "reject"):
            return kind
        if kind == "network":
            name = target["name"]
            network = doc["networks"][name]
            require(
                network["attachment"]["interface"]["mode"] == "system",
                "v1_network_requires_system_interface",
            )
            private[name] = {"prefixes": network["routes"], "on_unavailable": "reject"}
            return {"private_network": name}
        if kind == "node":
            return reference(named[target["name"]])
        if kind == "country":
            return reference(
                country_tag(
                    target["code"],
                    {
                        "country_selectors": {
                            "format": doc["targets"]["countries"]["label_format"]
                        },
                    },
                )
            )
        require(kind == "selector", "v1_unsupported_target")
        return reference(target["name"])

    rules = []
    for rule in doc["policy"]["rules"]:
        atoms = []
        for atom in rule["match"]["any"]:
            if "rule_set" in atom:
                atoms.extend(assets[doc["rule_sets"][atom["rule_set"]]["name"]])
            else:
                atoms.append(atom)
        require(
            all(set(atom) <= MATCH_FIELDS for atom in atoms), "v1_unsupported_match"
        )
        rules.append(
            {
                "id": rule["id"],
                "match": {"any": atoms},
                "action": action(rule["route"]),
                "dns": rule["dns"],
            }
        )
    final = action(doc["policy"]["final"])
    dns = doc["dns"]
    policy = {
        "format_version": 1,
        "device_id": plan.device_id,
        "profile_key": plan.variant,
        "nodes": nodes,
        "groups": groups,
        "rules": rules,
        "final": final,
        "private_networks": private,
        "dns": {
            "hosts": copy.deepcopy(dns["hosts"]),
            "bootstrap": bootstrap(dns["bootstrap"]),
            "upstream": bootstrap(dns["upstream"]),
            "fake_ip": {"ipv4_pool": "198.18.0.0/15", "ipv6_pool": "fd00:198:18::/48"},
        },
    }
    preview = preselection(doc["targets"], list(records.values()), groups, nodes)
    if preview["groups"]:
        policy["preselection"] = preview
    dial = {"format_version": 1, **dial_base(dns["bootstrap"])}
    dial["outbounds"].extend(outbounds[k] for k in sorted(outbounds))
    return policy, dial


def preselection(targets, records, active_groups, active_nodes):
    """Extend only the Windows menu, never native outbounds or dial credentials."""
    if not targets.get("selectors"):
        return {"groups": {}, "nodes": {}}
    selection = SelectorGraph(targets["selectors"], records)
    fmt = {"country_selectors": {"format": targets["countries"]["label_format"]}}
    groups, nodes = {}, {}
    heights = {}

    def node(record):
        return {"node": record["id"]}

    def height(member):
        return heights[member["group"]] if "group" in member else 0

    def register(name, members, default):
        depth = 1 + max(map(height, members))
        require(depth <= 32, "preview_depth")
        heights[name] = depth
        if name not in active_groups:
            groups[name] = {"members": members, "default": default}
        return {"group": name}

    def country(code, members):
        name = country_tag(code, fmt)
        if name in heights:
            return {"group": name}
        require(members, "country_unavailable")
        tags = list(map(node, members))
        return register(name, tags, tags[0])

    def target(source):
        if source["kind"] == "country":
            return country(source["code"], selection.source(source))
        name = source["name"]
        if name in heights:
            return {"group": name}
        members, default = selector_members(selection, name, node, target, country)
        return register(name, members, default)

    for name in targets["selectors"]:
        if name in active_groups:
            continue
        try:
            target({"kind": "selector", "name": name})
        except Invalid as exc:
            # Required selectors already compiled strictly. An unavailable
            # optional group must not invalidate this device's live policy.
            if str(exc) not in {
                "selector_empty", "selector_empty_reference", "country_unavailable",
                "singapore_unavailable", "proxy_unavailable", "selector_default_unavailable",
                "selector_member_limit", "preview_depth",
            }:
                raise

    ids = {m["node"] for g in groups.values() for m in g["members"] if "node" in m}
    for record in records:
        ident = record["id"]
        if ident in ids and ident not in active_nodes:
            nodes[ident] = {"display_name": record["display_name"]}
    return {"groups": groups, "nodes": nodes}
