"""Version-1 input validation only. Runtime compilation uses the normalized v2 model."""

from .countries import options
from .constants import CATALOG_OPTIONS, MANUAL_SCHEMES
from .contracts import Invalid
from .policy.validation import validate_chains, validate_policy
from .redaction import register_secrets, walk
from .subscriptions import subscription_sources, validate_rename_rules
from .validation import (
    domain,
    require,
    validate_dns_hosts,
    validate_public_base_url,
    validate_rules,
)
from .wireguard import validate_wireguard
import copy
import ipaddress
import re


def validate(s):
    require(isinstance(s, dict), "settings_object")
    fields = {
        "api_key",
        "subscription_url",
        "subscription_user_agent",
        "top_k",
        "refresh_seconds",
        "probe_timeout_seconds",
        "probe_workers",
        "max_candidates",
        "hk_pattern",
        "sg_pattern",
        "direct",
        "singapore",
        "wireguard",
        "own_hy2",
        "manual_nodes",
    }
    actual = (
        set(s)
        - {
            "dns_hosts",
            "features",
            "ingress",
            "mode",
            "platform",
            "application_rules",
            "proxy_chains",
            "country_selectors",
            "destination_rules",
        }
        - CATALOG_OPTIONS
    )
    if "subscriptions" in s:
        actual |= {"subscription_url", "subscription_user_agent"}
    require(actual in (fields, fields - {"wireguard"}), "settings_fields")
    if "dns_hosts" in s:
        s["dns_hosts"] = validate_dns_hosts(s["dns_hosts"])
    require(
        not any(isinstance(v, str) and v.startswith("<") for v in walk(s)),
        "unfilled_template",
    )
    require(
        isinstance(s["api_key"], str)
        and re.fullmatch(r"[A-Za-z0-9_-]{32,128}", s["api_key"]),
        "api_key_format",
    )
    options(s)
    validate_policy(s, features(s))
    sources = subscription_sources(s)
    require(sources or "features" in s, "subscriptions_list")
    validate_rename_rules(s.get("rename_rules", []))
    for key, lo, hi in [
        ("top_k", 1, 50),
        ("refresh_seconds", 30, 86400),
        ("probe_timeout_seconds", 2, 30),
        ("probe_workers", 1, 8),
        ("max_candidates", 2, 5000),
    ]:
        require(type(s[key]) is int and lo <= s[key] <= hi, "invalid_" + key)
    interval = s.get("probe_interval_seconds", s["refresh_seconds"])
    require(
        type(interval) is int and 30 <= interval <= 86400,
        "invalid_probe_interval_seconds",
    )
    for key in ("hk_pattern", "sg_pattern"):
        require(isinstance(s[key], str) and 0 < len(s[key]) < 256, "region_pattern")
        try:
            re.compile(s[key])
        except re.error:
            raise Invalid("region_pattern") from None
    require(
        isinstance(s["manual_nodes"], list) and len(s["manual_nodes"]) <= 200,
        "manual_nodes_list",
    )
    for entry in s["manual_nodes"]:
        require(isinstance(entry, str) and 0 < len(entry) <= 4096, "manual_node_entry")
        require(not any(c in entry for c in "\r\n\t"), "manual_node_entry")
        require(
            "://" in entry
            and entry.split("://", 1)[0].lower() + "://" in MANUAL_SCHEMES,
            "manual_node_scheme",
        )
    for key in ("direct", "singapore"):
        validate_rules(s[key])
    w = s.get("wireguard")
    if w is not None:
        validate_wireguard(w, s.get("platform"))
    h = s["own_hy2"]
    if h is None:
        register_secrets(s)
        return s
    require(set(h) == {"server", "server_port", "password", "tls"}, "hy2_fields")
    require(isinstance(h["server"], str) and h["server"], "hy2_server")
    try:
        ipaddress.ip_address(h["server"])
    except ValueError:
        domain(h["server"])
    require(
        type(h["server_port"]) is int and 1 <= h["server_port"] <= 65535, "hy2_port"
    )
    require(isinstance(h["password"], str) and h["password"], "hy2_password")
    require(
        set(h["tls"]) == {"enabled", "server_name"} and h["tls"]["enabled"] is True,
        "hy2_tls",
    )
    domain(h["tls"]["server_name"])
    register_secrets(s)
    return s


EMPTY_RULES = {"ip_cidr": [], "domain": [], "domain_suffix": [], "domain_regex": []}


FEATURE_KINDS = {"proxy", "singapore", "dns", "direct", "wireguard"}


def service_definitions(root):
    """Named reusable capabilities, not device classes; one provider per kind."""
    definitions = root.get("services")
    require(
        isinstance(definitions, dict) and len(definitions) <= 128, "services_object"
    )
    for name, item in definitions.items():
        require(
            isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name),
            "service_name",
        )
        require(
            isinstance(item, dict) and item.get("type") in FEATURE_KINDS, "service_type"
        )
        kind = item["type"]
        fields = (
            {"type", "rules"}
            if kind in ("direct", "singapore")
            else ({"type", "hosts"} if kind == "dns" else {"type"})
        )
        require(set(item) == fields, "service_fields")
        if kind in ("direct", "singapore"):
            validate_rules(item["rules"])
        if kind == "dns":
            validate_dns_hosts(item["hosts"])
    return definitions


def device_settings(root):
    """Compile named capabilities into per-client effective settings.

    Legacy documents without a service catalog keep their historical defaults.
    The compiler never merges legacy routing with an explicit composition.
    """
    require(
        isinstance(root, dict)
        and {"devices", "shared"}
        <= set(root)
        <= {"devices", "shared", "public_base_url", "services"},
        "settings_fields",
    )
    if "public_base_url" in root:
        validate_public_base_url(root["public_base_url"])
    require(
        isinstance(root["devices"], list) and 1 <= len(root["devices"]) <= 64,
        "devices_list",
    )
    require(isinstance(root["shared"], dict), "shared_settings")
    composed = "services" in root
    definitions = service_definitions(root) if composed else None
    expected = {
        "subscription_url",
        "subscription_user_agent",
        "top_k",
        "refresh_seconds",
        "probe_timeout_seconds",
        "probe_workers",
        "max_candidates",
        "hk_pattern",
        "sg_pattern",
        "direct",
        "singapore",
        "own_hy2",
        "manual_nodes",
    }
    if composed:
        expected -= {"direct", "singapore"}
        require(
            not {"direct", "singapore", "dns_hosts"} & set(root["shared"]),
            "composition_legacy_conflict",
        )
    validate_chains(root["shared"].get("proxy_chains", {}))
    actual = (
        set(root["shared"])
        - {"dns_hosts", "proxy_chains", "country_selectors"}
        - CATALOG_OPTIONS
    )
    if "subscriptions" in root["shared"]:
        actual |= {"subscription_url", "subscription_user_agent"}
    require(actual == expected, "shared_settings")
    result = {}
    keys, addresses, private_keys = set(), set(), set()
    for device in root["devices"]:
        required = {"id", "api_key", "services"} if composed else {"id", "api_key"}
        optional = {"wireguard", "mode", "ingress"} if composed else {"wireguard"}
        optional |= {"platform", "application_rules", "destination_rules"}
        require(
            isinstance(device, dict) and required <= set(device) <= required | optional,
            "device_fields",
        )
        ident = device["id"]
        require(
            isinstance(ident, str)
            and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ident)
            and ident not in result,
            "device_id",
        )
        effective = copy.deepcopy(root["shared"])
        effective.update(
            api_key=device["api_key"], wireguard=copy.deepcopy(device.get("wireguard"))
        )
        if composed:
            names = device["services"]
            require(
                isinstance(names, list)
                and all(isinstance(n, str) and n in definitions for n in names)
                and len(set(names)) == len(names),
                "client_services",
            )
            selected = {definitions[n]["type"]: definitions[n] for n in names}
            require(len(selected) == len(names), "duplicate_service_type")
            require(
                ("wireguard" in selected) == (device.get("wireguard") is not None),
                "wireguard_service_config",
            )
            effective.update(
                features=sorted(selected),
                mode=device.get("mode", "global"),
                ingress=device.get("ingress", "mixed"),
            )
            require(
                effective["mode"] in ("global", "blacklist", "whitelist"),
                "invalid_mode",
            )
            require(effective["ingress"] in ("mixed", "tun", "both"), "client_ingress")
            require(
                effective["mode"] == "global" or "proxy" in selected,
                "mode_requires_proxy",
            )
            effective.update(
                direct=copy.deepcopy(
                    selected.get("direct", {}).get("rules", EMPTY_RULES)
                ),
                singapore=copy.deepcopy(
                    selected.get("singapore", {}).get("rules", EMPTY_RULES)
                ),
                dns_hosts=copy.deepcopy(selected.get("dns", {}).get("hosts", {})),
            )
        effective.update(
            {
                k: copy.deepcopy(device[k])
                for k in ("platform", "application_rules", "destination_rules")
                if k in device
            }
        )
        validate(effective)
        require(effective["api_key"] not in keys, "duplicate_api_key")
        keys.add(effective["api_key"])
        if effective["wireguard"] is not None:
            require(
                effective["wireguard"]["address"] not in addresses,
                "duplicate_wireguard_address",
            )
            require(
                effective["wireguard"]["private_key"] not in private_keys,
                "duplicate_wireguard_private_key",
            )
            addresses.add(effective["wireguard"]["address"])
            private_keys.add(effective["wireguard"]["private_key"])
            device["wireguard"]["address"] = effective["wireguard"]["address"]
        result[ident] = effective
    return result


def features(s):
    return set(
        s.get(
            "features",
            FEATURE_KINDS - ({"wireguard"} if not s.get("wireguard") else set()),
        )
    )
