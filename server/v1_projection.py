"""Lower a bound plan and its compiled selector graph into v1 documents."""

import copy
import json

from .countries import country_tag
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
    dial = {"format_version": 1, **dial_base(dns["bootstrap"])}
    dial["outbounds"].extend(outbounds[k] for k in sorted(outbounds))
    return policy, dial
