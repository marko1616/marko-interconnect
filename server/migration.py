"""Pure one-way v1 -> v2 migration. No legacy strategy engine survives this boundary."""

import copy
import ipaddress
from .constants import CONFIG_PATHS, OVERLAY
from .countries import BY_CODE
from .legacy import device_settings, features
from .model import digest
from .subscriptions import subscription_sources


def migrate_document(root):
    effective = device_settings(copy.deepcopy(root))
    shared = root["shared"]
    secrets = {}

    def secret(value):
        # Preserve equality without putting hashes of secrets in public reference names.
        for name, old in secrets.items():
            if value == old:
                return {"ref": name}
        name = f"secret-{len(secrets) + 1:04d}"
        secrets[name] = value
        return {"ref": name}

    def connection(node):
        out = copy.deepcopy(node)

        def extract(value):
            if isinstance(value, dict):
                return {
                    k: secret(v)
                    if k
                    in (
                        "password",
                        "username",
                        "uuid",
                        "private_key",
                        "pre_shared_key",
                        "auth",
                        "auth_str",
                    )
                    and isinstance(v, str)
                    else extract(v)
                    for k, v in value.items()
                }
            if isinstance(value, list):
                return [extract(v) for v in value]
            return value

        return extract(out)

    out = {
        "schema_version": 2,
        "server": {},
        "secrets_file": "secrets.json",
        "catalog": {
            "subscriptions": {},
            "static_nodes": {},
            "health": {
                "interval_seconds": shared.get(
                    "probe_interval_seconds", shared["refresh_seconds"]
                ),
                "timeout_seconds": shared["probe_timeout_seconds"],
                "workers": shared["probe_workers"],
                "max_candidates": shared["max_candidates"],
            },
            "manual_nodes": [secret(v) for v in shared["manual_nodes"]],
            "rename_rules": copy.deepcopy(shared.get("rename_rules", [])),
            "ambiguity_patterns": [shared["hk_pattern"], shared["sg_pattern"]],
        },
        "targets": {
            "selectors": {},
            "countries": {
                "enabled": True,
                "label_format": shared.get("country_selectors", {"format": "alpha3"})[
                    "format"
                ],
            },
            "chains": {},
        },
        "dns": {
            "bootstrap": {"server": "223.5.5.5", "path": "/dns-query"},
            "upstream": {"server": "1.1.1.1", "path": "/dns-query"},
            "follow_route": True,
            "hosts": {},
        },
        "routing": {"rule_sets": {}, "rules": {}, "policies": {}},
        "networks": {},
        "devices": {},
    }
    if "public_base_url" in root:
        out["server"]["public_base_url"] = root["public_base_url"]
    for s in subscription_sources(shared):
        entry = {
            "url": secret(s["subscription_url"]),
            "fetch": {
                "method": s["subscription_fetch_method"],
                "user_agent": s["subscription_user_agent"],
            },
            "update": {"policy": s["update_policy"]},
            "rename_rules": copy.deepcopy(s["rename_rules"]),
        }
        if s["update_policy"] == "poll":
            entry["update"]["interval_seconds"] = s["interval_seconds"]
        out["catalog"]["subscriptions"][s["name"]] = entry
    if shared.get("own_hy2"):
        out["catalog"]["static_nodes"]["own-hy2"] = {
            "country": "HK",
            "display_name": "hk-own-hy2",
            "connection": connection(dict(shared["own_hy2"], type="hysteria2")),
        }
    for name, chain in shared.get("proxy_chains", {}).items():
        out["targets"]["chains"][name] = {
            "hops": [connection(h) for h in chain["hops"]]
        }
    rules, policies, sets = (
        out["routing"][k] for k in ("rules", "policies", "rule_sets")
    )

    def intern(table, prefix, value):
        for name, old in table.items():
            if old == value:
                return name
        name = prefix + "-" + digest(value)[:12]
        table[name] = value
        return name

    def target(t):
        if t in ("direct", "reject"):
            return {"kind": t}
        if t.startswith("country:"):
            code = t[8:]
            return {
                "kind": "country",
                "code": "ukn" if code == "ukn" else BY_CODE[code.upper()]["alpha_2"],
            }
        if t.startswith("chain:"):
            return {"kind": "chain", "name": t[6:]}
        return {"kind": "selector", "name": t}

    def match(fields):
        return {
            "any": [
                {
                    k: [str(ipaddress.ip_network(x, strict=False)) for x in v]
                    if k == "ip_cidr"
                    else copy.deepcopy(v)
                }
                for k, v in fields.items()
                if v
            ]
        }

    def add_rule(prefix, fields, route, dns=None, strength="normal", public_id=None):
        if not fields["any"]:
            return None
        r = {"match": fields, "route": route, "strength": strength}
        if dns:
            r["dns"] = dns
        if public_id:
            r["label"] = public_id
        name = intern(rules, prefix, r)
        return name

    def geo(name):
        sets[name] = {
            "type": "builtin",
            "name": name,
            "download_via": {"kind": "selector", "name": "proxy"},
        }
        return {"rule_set": name}

    for ident, s in effective.items():
        enabled = features(s)
        proxy = "proxy" in enabled
        dns = "dns" in enabled
        if proxy:
            prefs = [{"country": "HK", "origin": "subscription"}]
            if "own-hy2" in out["catalog"]["static_nodes"]:
                prefs.append({"node": "own-hy2"})
            prefs.append({"any": True})
            out["targets"]["selectors"]["proxy"] = {
                "members": {"healthy_only": True},
                "initial_preference": prefs,
                "include_country_groups": True,
            }
        if "singapore" in enabled:
            out["targets"]["selectors"]["sg"] = {
                "members": {
                    "healthy_only": True,
                    "filter": {"country": "SG", "origin": "subscription"},
                },
                "initial_preference": [{"any": True}],
                "limit": s["top_k"],
            }
        # Device-specific hosts may differ: carry explicit per-device DNS binding.
        hosts = s.get("dns_hosts", {}) if dns else {}
        d = {
            "api_key": secret(s["api_key"]),
            "platform": s.get("platform", "unspecified"),
            "ingress": s.get("ingress", "both" if s.get("wireguard") else "mixed"),
            "attachments": {},
            "dns_enabled": dns,
            "dns_hosts": copy.deepcopy(hosts),
            "variants": {},
        }
        network = None
        if s.get("wireguard") and "wireguard" in enabled:
            w = s["wireguard"]
            net = {
                "type": "wireguard",
                "routes": [OVERLAY],
                "peer": {
                    "public_key": secret(w["peer_public_key"]),
                    "endpoint": w["endpoint"],
                    "port": w["port"],
                    "strategy": "ipv6_only",
                },
                "mtu": w["mtu"],
            }
            network = intern(out["networks"], "overlay", net)
            interface = (
                {"mode": "system", "name": w.get("name", "wg0")}
                if w.get("system")
                else {"mode": "userspace"}
            )
            d["attachments"][network] = {
                "address": w["address"],
                "private_key": secret(w["private_key"]),
                "interface": interface,
            }
        leading = []
        for r in sorted(
            s.get("application_rules", []), key=lambda r: not r["force_proxy_chain"]
        ):
            f = {
                k: r[k]
                for k in ("process_name", "process_path", "package_name")
                if k in r
            }
            name = add_rule(
                "app",
                match(f),
                target(r["route"]),
                strength="mandatory" if r["force_proxy_chain"] else "normal",
                public_id=r["id"],
            )
            # Preserve public application rule IDs as metadata, never as routing semantics.
            leading.append(name)
        for r in s.get("destination_rules", []):
            leading.append(
                add_rule("destination", match(r["match"]), target(r["route"]))
            )

        def policy(mode, full):
            order = list(leading)
            if network and full is not False:
                order.append(
                    add_rule(
                        "network",
                        {"any": [{"network_routes": network}]},
                        {"kind": "network", "name": network},
                    )
                )
            if "direct" in enabled:
                # Explicit shared resource replaces the old render-time implicit merge.
                sets["direct-v1"] = {"type": "builtin", "name": "direct-v1"}
                fields = match(s["direct"])
                fields["any"].insert(0, {"rule_set": "direct-v1"})
                order.append(
                    add_rule(
                        "direct",
                        fields,
                        {"kind": "direct"},
                        "bootstrap" if dns else None,
                    )
                )
            if mode in ("blacklist", "whitelist"):
                order.append(
                    add_rule(
                        "domestic",
                        {"any": [geo("geoip-cn"), geo("geosite-cn")]},
                        {"kind": "direct"},
                        "bootstrap",
                    )
                )
            if "singapore" in enabled:
                order.append(
                    add_rule(
                        "sg", match(s["singapore"]), {"kind": "selector", "name": "sg"}
                    )
                )
            if mode == "whitelist":
                order.append(
                    add_rule(
                        "foreign",
                        {"any": [geo("geoip-foreign"), geo("geosite-foreign")]},
                        {"kind": "selector", "name": "proxy"},
                    )
                )
            p = {
                "rules": list(dict.fromkeys(n for n in order if n)),
                "final": {"kind": "selector", "name": "proxy"}
                if proxy and mode != "whitelist"
                else {"kind": "direct"},
            }
            return intern(policies, "policy", p)

        d["policy"] = policy(s.get("mode", "global"), None)
        for mode, full in sorted(set(CONFIG_PATHS.values())):
            if full and not network or mode != "global" and not proxy:
                continue
            key = mode + ("-full" if full else "-proxyonly")
            d["variants"][key] = {
                "policy": policy(mode, full),
                "ingress": "both"
                if full and d["ingress"] in ("tun", "both")
                else "mixed",
                "attachments": list(d["attachments"]) if full else [],
            }
        out["devices"][ident] = d
    return out, secrets
