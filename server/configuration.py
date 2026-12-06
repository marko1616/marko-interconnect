"""Closed v2 input boundary, reference resolution and device plans (no network I/O)."""

import base64
import copy
import ipaddress
import json
import re
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker
from .constants import (
    GEOIP_CN_URL,
    GEOSITE_CN_URL,
    GEOSITE_FOREIGN_URL,
    MANUAL_SCHEMES,
    SECRETS,
)
from .countries import BY_CODE
from .model import ConfigModel, DevicePlan, digest
from .selector_graph import validate_selectors
from .migration import migrate_document
from .policy.validation import validate_chains
from .redaction import register_secrets
from .storage import encode
from .subscriptions import validate_rename_rules, subscription_sources
from .validation import require, validate_dns_hosts, validate_public_base_url

SCHEMA = json.loads((Path(__file__).parent / "schema/config-v2.json").read_bytes())
Draft202012Validator.check_schema(SCHEMA)
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
REMOTE_SETS = {
    "geoip-cn": GEOIP_CN_URL,
    "geosite-cn": GEOSITE_CN_URL,
    "geosite-foreign": GEOSITE_FOREIGN_URL,
    "geoip-foreign": None,
}


def resolve(value, secrets):
    if isinstance(value, dict):
        if set(value) == {"ref"} and isinstance(value["ref"], str):
            require(value["ref"] in secrets, "missing_secret_ref")
            return secrets[value["ref"]]
        return {k: resolve(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, secrets) for v in value]
    return value


def country(code):
    require(code == "ukn" or code.upper() in BY_CODE, "country_code")
    return "ukn" if code == "ukn" else BY_CODE[code.upper()]["alpha_2"]


def native_connection(value):
    n = copy.deepcopy(value)
    if "auth" in n and isinstance(n["auth"], dict):
        n.update(n.pop("auth"))
    return n


def expand_match(match, config, stack=(), allowed_networks=None):
    result = []
    for atom in match["any"]:
        if "rule_set" in atom:
            name = atom["rule_set"]
            require(name in config["routing"]["rule_sets"], "unknown_rule_set")
            require(name not in stack, "rule_set_cycle")
            resource = config["routing"]["rule_sets"][name]
            if resource["type"] == "inline":
                result.extend(
                    expand_match(
                        resource["match"], config, stack + (name,), allowed_networks
                    )
                )
            elif resource["name"] == "direct-v1":
                data = json.loads(
                    (Path(__file__).parent / "data/direct.json").read_bytes()
                )
                result.extend({k: v} for k, v in data.items() if v)
            else:
                result.append({"rule_set": name})
        elif "network_routes" in atom:
            require(atom["network_routes"] in config["networks"], "unknown_network")
            require(
                allowed_networks is None or atom["network_routes"] in allowed_networks,
                "network_match_not_attached",
            )
            result.append(
                {"ip_cidr": config["networks"][atom["network_routes"]]["routes"]}
            )
        else:
            result.append(copy.deepcopy(atom))
        require(len(result) <= 4096, "rule_set_expansion_limit")
    return result


def secret_references(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in (
                "password",
                "username",
                "uuid",
                "private_key",
                "pre_shared_key",
                "auth_str",
            ) or (key == "auth" and isinstance(item, str)):
                require(
                    isinstance(item, dict) and set(item) == {"ref"},
                    "credential_requires_secret_ref",
                )
            else:
                secret_references(item)
    elif isinstance(value, list):
        for item in value:
            secret_references(item)


def normalize(root, secrets=None, source_version="memory"):
    if root.get("schema_version") != 2:
        require("schema_version" not in root, "schema_version")
        root, secrets = migrate_document(root)
    root = copy.deepcopy(root)
    secrets = copy.deepcopy(secrets or {})
    require(not next(VALIDATOR.iter_errors(root), None), "schema_v2_invalid")
    require(
        isinstance(secrets, dict)
        and all(
            isinstance(k, str) and isinstance(v, str) and v for k, v in secrets.items()
        ),
        "secrets_object",
    )
    for node in root["catalog"]["static_nodes"].values():
        secret_references(node["connection"])
    for chain in root["targets"]["chains"].values():
        secret_references(chain["hops"])
    resolved = resolve(root, secrets)
    SECRETS.update(secrets.values())
    register_secrets(resolved)
    register_secrets({"proxy_chains": secrets})
    if "public_base_url" in root["server"]:
        validate_public_base_url(root["server"]["public_base_url"])
    for name, node in root["catalog"]["static_nodes"].items():
        node["country"] = country(node["country"])
    from .countries import reserved_tags

    require(
        not (
            set(root["targets"]["selectors"])
            & (reserved_tags() | {"direct", "bootstrap"})
        ),
        "reserved_selector_name",
    )
    require(
        not any(
            n.startswith(("dispatcher-", "net-")) for n in root["targets"]["selectors"]
        ),
        "reserved_selector_name",
    )
    validate_selectors(root["targets"]["selectors"], country)
    for sel in root["targets"]["selectors"].values():
        if isinstance(sel["members"], list):
            continue
        for filt in [sel["members"].get("filter", {})] + sel["initial_preference"]:
            if "country" in filt:
                filt["country"] = country(filt["country"])
            require(
                all(
                    n in root["catalog"]["subscriptions"]
                    for n in filt.get("sources", [])
                ),
                "unknown_source_filter",
            )
            if "node" in filt:
                require(
                    filt["node"] in root["catalog"]["static_nodes"],
                    "unknown_preferred_node",
                )
    for r in root["routing"]["rules"].values():
        if r["route"]["kind"] == "country":
            r["route"]["code"] = country(r["route"]["code"])
    for policy in root["routing"]["policies"].values():
        if policy["final"]["kind"] == "country":
            policy["final"]["code"] = country(policy["final"]["code"])
    for resource in root["routing"]["rule_sets"].values():
        target = resource.get("download_via", {})
        if target.get("kind") == "country":
            target["code"] = country(target["code"])
    for s in root["catalog"]["subscriptions"].values():
        validate_rename_rules(s["rename_rules"])
    validate_rename_rules(root["catalog"].get("rename_rules", []))
    for p in root["catalog"].get("ambiguity_patterns", []):
        try:
            re.compile(p)
        except re.error:
            require(False, "classification_pattern")
    source_settings(resolved)  # HTTPS, source policy and user-agent checks.
    chains = {
        n: {"hops": [native_connection(v) for v in s["hops"]]}
        for n, s in resolved["targets"]["chains"].items()
    }
    validate_chains(chains)
    for n, s in resolved["catalog"]["static_nodes"].items():
        validate_chains({"static": {"hops": [native_connection(s["connection"])]}})
    for key in ("bootstrap", "upstream"):
        try:
            ipaddress.ip_address(root["dns"][key]["server"])
        except ValueError:
            require(False, "dns_ip_required")
    validate_dns_hosts(root["dns"]["hosts"])
    for s in root["routing"]["rule_sets"].values():
        if s["type"] == "inline":
            expand_match(s["match"], root)
        elif s.get("download_via", {}).get("kind") == "selector":
            require(
                s["download_via"]["name"] in root["targets"]["selectors"],
                "unknown_download_selector",
            )
    for rule in root["routing"]["rules"].values():
        target = rule["route"]
        kind = target["kind"]
        tables = {
            "selector": root["targets"]["selectors"],
            "node": root["catalog"]["static_nodes"],
            "network": root["networks"],
            "chain": root["targets"]["chains"],
        }
        if kind in tables:
            require(target["name"] in tables[kind], "unknown_target")
        for atom in expand_match(rule["match"], root):
            for key, vals in atom.items():
                if key == "ip_cidr":
                    try:
                        [ipaddress.ip_network(v, strict=False) for v in vals]
                    except ValueError:
                        require(False, "invalid_cidr")
                elif key == "domain_regex":
                    try:
                        [re.compile(v) for v in vals]
                    except re.error:
                        require(False, "domain_regex")
    for policy in root["routing"]["policies"].values():
        normal = False
        for name in policy["rules"]:
            require(name in root["routing"]["rules"], "unknown_rule")
            mandatory = (
                root["routing"]["rules"][name].get("strength", "normal") == "mandatory"
            )
            require(not (mandatory and normal), "mandatory_rule_after_normal")
            normal |= not mandatory
        final = policy["final"]
        if final["kind"] == "selector":
            require(
                final["name"] in root["targets"]["selectors"], "unknown_final_selector"
            )
    keyset = set()
    addresses = set()
    keys = set()
    for name, network in resolved["networks"].items():
        try:
            nets = [ipaddress.ip_network(v, strict=True) for v in network["routes"]]
            require(
                len(base64.b64decode(network["peer"]["public_key"], validate=True))
                == 32,
                "wireguard_key",
            )
        except (ValueError, TypeError):
            require(False, "network_value")
        require(nets, "network_routes")
    for ident, device in root["devices"].items():
        require(device["policy"] in root["routing"]["policies"], "unknown_policy")
        key = resolve(device["api_key"], secrets)
        require(bool(re.fullmatch(r"[A-Za-z0-9_-]{32,128}", key)), "api_key_format")
        require(key not in keyset, "duplicate_api_key")
        keyset.add(key)
        validate_dns_hosts(device.get("dns_hosts", {}))
        interface_names = set()
        for net, a in device["attachments"].items():
            require(net in root["networks"], "unknown_attachment_network")
            try:
                host = ipaddress.ip_interface(a["address"])
                nets = [
                    ipaddress.ip_network(v) for v in root["networks"][net]["routes"]
                ]
                require(
                    host.network.prefixlen == host.max_prefixlen,
                    "attachment_host_prefix",
                )
                require(
                    any(host.ip.version == n.version and host.ip in n for n in nets),
                    "attachment_outside_network",
                )
                private = resolve(a["private_key"], secrets)
                require(
                    len(base64.b64decode(private, validate=True)) == 32, "wireguard_key"
                )
            except (ValueError, TypeError):
                require(False, "attachment_value")
            require(
                (net, str(host.ip)) not in addresses, "duplicate_attachment_address"
            )
            addresses.add((net, str(host.ip)))
            require((net, private) not in keys, "duplicate_attachment_private_key")
            keys.add((net, private))
            if a["interface"]["mode"] == "system":
                require(
                    device["platform"] in ("linux", "windows"),
                    "system_interface_platform",
                )
                name = a["interface"]["name"]
                require(
                    name not in interface_names and name.lower() not in ("lo", "tun0"),
                    "interface_name_conflict",
                )
                interface_names.add(name)
                require(
                    len(
                        [
                            n
                            for n in nets
                            if host.ip.version == n.version and host.ip in n
                        ]
                    )
                    == 1,
                    "system_interface_ambiguous_subnet",
                )
        for key, v in device.get("variants", {}).items():
            require(
                v["policy"] in root["routing"]["policies"], "unknown_variant_policy"
            )
            require(
                set(v["attachments"]) <= set(device["attachments"]),
                "variant_attachment",
            )
    model = ConfigModel(
        digest({"document": root, "secrets": secrets}),
        encode(root),
        encode(secrets),
        source_version,
    )
    bind_devices(
        model
    )  # Cross-device capabilities are checked before control accepts it.
    return model


def source_settings(config):
    cat = config["catalog"]
    sources = []
    for name, s in cat["subscriptions"].items():
        item = {
            "name": name,
            "url": s["url"],
            "user_agent": s["fetch"]["user_agent"],
            "fetch_method": s["fetch"]["method"],
            "rename_rules": s["rename_rules"],
            "update_policy": s["update"]["policy"],
        }
        if item["update_policy"] == "poll":
            item["interval_seconds"] = s["update"]["interval_seconds"]
        sources.append(item)
    result = {
        "subscriptions": sources,
        "refresh_seconds": cat["health"]["interval_seconds"],
        "manual_nodes": cat.get("manual_nodes", []),
        "own_hy2": None,
        "rename_rules": cat.get("rename_rules", []),
    }
    subscription_sources(result)
    require(len(result["manual_nodes"]) <= 200, "manual_nodes_list")
    for entry in result["manual_nodes"]:
        require(
            isinstance(entry, str)
            and 0 < len(entry) <= 4096
            and not any(c in entry for c in "\r\n\t"),
            "manual_node_entry",
        )
        require(
            entry.split("://", 1)[0].lower() + "://" in MANUAL_SCHEMES,
            "manual_node_scheme",
        )
    return result


def bind_devices(model):
    root = resolve(model.document(), model.credentials())
    plans = []
    for ident, d in root["devices"].items():
        variants = {
            "canonical": {
                "policy": d["policy"],
                "ingress": d["ingress"],
                "attachments": list(d["attachments"]),
            },
            **d.get("variants", {}),
        }
        for variant, v in variants.items():
            p = root["routing"]["policies"][v["policy"]]
            rules = []
            for name in p["rules"]:
                r = copy.deepcopy(root["routing"]["rules"][name])
                r["id"] = r.pop("label", name)
                for atom in r["match"]["any"]:
                    if "network_routes" in atom:
                        require(
                            atom["network_routes"] in v["attachments"],
                            "network_match_not_attached",
                        )
                r["match"] = {
                    "any": expand_match(
                        r["match"], root, allowed_networks=set(v["attachments"])
                    )
                }
                for atom in r["match"]["any"]:
                    if "process_name" in atom or "process_path" in atom:
                        require(
                            d["platform"] in ("windows", "linux"),
                            "application_platform",
                        )
                    if "package_name" in atom:
                        require(d["platform"] == "android", "application_platform")
                if r["route"]["kind"] == "network":
                    require(
                        r["route"]["name"] in v["attachments"],
                        "network_target_not_attached",
                    )
                for atom in r["match"]["any"]:
                    for key, values in atom.items():
                        if key not in ("process_name", "process_path", "package_name"):
                            continue
                        for value in values:
                            require(
                                value == value.strip()
                                and not any(ord(c) < 32 for c in value),
                                "application_matcher_value",
                            )
                            if key == "process_name":
                                require(
                                    not any(c in value for c in "/\\*?"),
                                    "application_process_name",
                                )
                            if key == "package_name":
                                require(
                                    bool(
                                        re.fullmatch(
                                            r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+",
                                            value,
                                        )
                                    ),
                                    "application_package_name",
                                )
                            if key == "process_path":
                                require(
                                    value.startswith("/")
                                    if d["platform"] == "linux"
                                    else bool(re.match(r"^[A-Za-z]:\\", value)),
                                    "application_process_path",
                                )
                r.setdefault("dns", "follow-route")
                r.setdefault("strength", "normal")
                rules.append(r)
            payload = {
                "platform": d["platform"],
                "ingress": v["ingress"],
                "dns_enabled": d.get("dns_enabled", True),
                "dns": copy.deepcopy(root["dns"]),
                "policy": {"rules": rules, "final": p["final"]},
                "targets": root["targets"],
                "rule_sets": {
                    a["rule_set"]: root["routing"]["rule_sets"][a["rule_set"]]
                    for r in rules
                    for a in r["match"]["any"]
                    if "rule_set" in a
                },
                "networks": {
                    n: dict(root["networks"][n], attachment=d["attachments"][n])
                    for n in v["attachments"]
                },
            }
            payload["dns"]["hosts"].update(d.get("dns_hosts", {}))
            # Credentials never enter policy documents; per-device bindings are in the private plan.
            plans.append(
                DevicePlan(
                    ident, variant, model.version, digest(payload), encode(payload)
                )
            )
    return tuple(plans)
