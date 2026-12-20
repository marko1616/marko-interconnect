"""Pure lowering: a bound DevicePlan + CatalogSnapshot -> immutable artifact.

No files, sockets, clocks, config parsing, authentication or publication here.
"""

import copy
import ipaddress
from .countries import country_tag
from .configuration import REMOTE_SETS, native_connection
from .model import Artifact
from .selector_graph import SelectorGraph
from .storage import encode
from .validation import require

FOREIGN_PLACEHOLDER = "https://example.invalid/api/rules/geoip-foreign.srs"
APP_KEYS = ("process_name", "process_path", "package_name")


def route_name(target):
    kind = target["kind"]
    return (
        kind + ":" + target["code"]
        if kind == "country"
        else kind + ":" + target["name"]
        if kind in ("chain", "network", "node")
        else target.get("name", kind)
    )


def matches_filter(node, filt):
    return (
        ("country" not in filt or node["country"] == filt["country"])
        and ("origin" not in filt or node["origin"] == filt["origin"])
        and ("sources" not in filt or bool(set(filt["sources"]) & set(node["sources"])))
        and ("node" not in filt or node["name"] == filt["node"])
    )


def selector_members(selection, name, add_node, target, group):
    """Use identical ordering and defaults for dial and metadata-only groups."""
    sel = selection.selectors[name]
    if isinstance(sel["members"], list):
        entries = selection.entries(name)
        tags = [
            add_node(value) if kind == "node" else target(value)
            for kind, value in entries
        ]
        # A selector with refs cannot compare runtime selections by latency.
        chosen = selection.default_entry(name)
        default = (
            add_node(chosen[1]) if chosen[0] == "node" else target(chosen[1])
        )
    else:
        members = selection.leaves(name)
        require(
            members,
            "singapore_unavailable" if name == "sg" else "proxy_unavailable",
        )
        tags = [add_node(n) for n in members]
        default = None
        for preference in sel["initial_preference"]:
            chosen = next(
                (n for n in members if matches_filter(n, preference)), None
            )
            if chosen:
                default = add_node(chosen)
                break
        require(default is not None, "selector_default_unavailable")
        if sel.get("include_country_groups"):
            for code in sorted({n["country"] for n in members}):
                country_members = [n for n in selection.nodes if n["country"] == code]
                if all(n in members for n in country_members):
                    tags.append(group(code, country_members))
    return tags, default


def wireguard_endpoints(networks):
    endpoints = []
    for name, network in networks.items():
        a = network["attachment"]
        system = a["interface"]["mode"] == "system"
        address = ipaddress.ip_interface(a["address"])
        if system:
            subnet = next(
                ipaddress.ip_network(n)
                for n in network["routes"]
                if address.ip in ipaddress.ip_network(n)
            )
            address = ipaddress.ip_interface(f"{address.ip}/{subnet.prefixlen}")
        e = {
            "type": "wireguard",
            "tag": "net-" + name,
            "system": system,
            "address": [str(address)],
            "private_key": a["private_key"],
            "mtu": network["mtu"],
            "domain_resolver": {
                "server": "bootstrap",
                "strategy": network["peer"].get("strategy", "prefer_ipv6"),
            },
            "peers": [
                {
                    "address": network["peer"]["endpoint"],
                    "port": network["peer"]["port"],
                    "public_key": network["peer"]["public_key"],
                    "allowed_ips": network["routes"],
                    "persistent_keepalive_interval": 25,
                }
            ],
        }
        if system:
            e["name"] = a["interface"]["name"]
        endpoints.append(e)
    return endpoints


def compile_artifact(plan, catalog):
    require(plan.config_version == catalog.config_version, "catalog_version_mismatch")
    d = plan.document()
    nodes = catalog.document()["nodes"]
    targets = d["targets"]
    policy = d["policy"]
    fmt = {"country_selectors": {"format": targets["countries"]["label_format"]}}
    outbounds = [{"type": "direct", "tag": "direct", "domain_resolver": "bootstrap"}]
    servers = []
    sets = {}
    used = {}
    groups = {}
    selection = SelectorGraph(targets["selectors"], nodes)

    def doh(tag, spec, detour=None):
        result = {
            "type": "https",
            "tag": tag,
            "server": spec["server"],
            "path": spec["path"],
        }
        if "port" in spec:
            result["server_port"] = spec["port"]
        if detour:
            result["detour"] = detour
        return result

    servers.append(doh("bootstrap", d["dns"]["bootstrap"], "direct"))

    def add_node(n):
        tag = n["display_name"]
        if tag not in used:
            outbounds.append(copy.deepcopy(n["connection"]))
            used[tag] = True
        return tag

    def group(code, members):
        tag = country_tag(code, fmt)
        if tag not in groups:
            require(members, "country_unavailable")
            tags = [add_node(n) for n in members]
            outbounds.append(
                {"type": "selector", "tag": tag, "outbounds": tags, "default": tags[0]}
            )
            groups[tag] = True
        return tag

    def target(t):
        kind = t["kind"]
        if kind in ("direct", "reject"):
            return kind
        if kind == "country":
            return group(t["code"], [n for n in nodes if n["country"] == t["code"]])
        name = t["name"]
        if kind == "node":
            matches = [n for n in nodes if n["name"] == name]
            require(matches, "static_node_unavailable")
            return add_node(matches[0])
        if kind == "selector":
            if name in used:
                return name
            tags, default = selector_members(selection, name, add_node, target, group)
            outbounds.append(
                {"type": "selector", "tag": name, "outbounds": tags, "default": default}
            )
            used[name] = True
            return name
        if kind == "chain":
            hops = targets["chains"][name]["hops"]
            last = f"dispatcher-chain-{name}-{len(hops) - 1}"
            if last not in used:
                for i, h in enumerate(hops):
                    n = native_connection(h)
                    n["tag"] = f"dispatcher-chain-{name}-{i}"
                    n["domain_resolver"] = "bootstrap"
                    if i:
                        prev = f"dispatcher-chain-{name}-{i - 1}"
                        resolver = f"dispatcher-hop-dns-{name}-{i}"
                        n.update(detour=prev, domain_resolver=resolver)
                        servers.append(doh(resolver, d["dns"]["upstream"], prev))
                    outbounds.append(n)
                    used[n["tag"]] = True
            return last
        if kind == "network":
            return "net-" + name
        require(False, "unknown_target")

    endpoints = wireguard_endpoints(d["networks"])
    final = target(policy["final"])
    dns_final = "bootstrap"
    resolver_tags = set()

    def resolver(t, preference):
        tag = target(t)
        if preference == "bootstrap" or tag == "direct":
            return "bootstrap"
        if tag == "reject":
            return None
        name = "dispatcher-dns-" + route_name(t).replace(":", "-")
        if name not in resolver_tags:
            servers.append(doh(name, d["dns"]["upstream"], tag))
            resolver_tags.add(name)
        return name

    if d["dns_enabled"]:
        dns_final = resolver(policy["final"], "follow-route")
    hosts = d["dns"]["hosts"] if d["dns_enabled"] else {}
    dns_rules = []
    prefix = [{"action": "sniff", "sniffer": ["http", "tls", "quic", "dns"]}]
    fallback = {"action": "resolve"}
    if hosts:
        # A second resolve with an explicit server bypasses the DNS rules,
        # disclosing a pinned name and replacing its address. Guard only the
        # lookups, not the ordered route/reject actions. Share one inline set
        # across both passes; ':' cannot occur in a user rule-set ID.
        pinned = "internal:hosts"
        sets[pinned] = {
            "type": "inline",
            "tag": pinned,
            "rules": [{"domain": list(hosts)}],
        }
        not_pinned = {"rule_set": [pinned], "invert": True}
        fallback.update(not_pinned)
        servers.insert(0, {"type": "hosts", "tag": "dns-hosts", "predefined": hosts})
        dns_rules.append(
            {"domain": list(hosts), "action": "route", "server": "dns-hosts"}
        )
        prefix.append(
            {"domain": list(hosts), "action": "resolve", "server": "dns-hosts"}
        )
    if d["dns_enabled"]:
        prefix.append({"protocol": "dns", "action": "hijack-dns"})
    lowered = []
    public = []
    applications = []
    destinations = []
    chain_names = set()
    for rule in policy["rules"]:
        t = rule["route"]
        tag = target(t)
        res = resolver(t, rule["dns"])
        atoms = copy.deepcopy(rule["match"]["any"])
        public.append(copy.deepcopy(rule))
        app_atoms = [a for a in atoms if set(a) & set(APP_KEYS)]
        for atom in app_atoms:
            applications.append(
                dict(
                    atom,
                    id=rule["id"],
                    route=route_name(t),
                    force_proxy_chain=rule["strength"] == "mandatory",
                )
            )
        if t["kind"] == "chain":
            chain_names.add(t["name"])
        for atom in atoms:
            if "rule_set" in atom:
                name = atom["rule_set"]
                atom["rule_set"] = [name]
                resource = d["rule_sets"][name]
                sets[name] = {
                    "type": "remote",
                    "tag": name,
                    "format": "binary",
                    "url": REMOTE_SETS[resource["name"]] or FOREIGN_PLACEHOLDER,
                    "http_client": {
                        "detour": target(
                            resource.get("download_via", {"kind": "direct"})
                        )
                    },
                    "update_interval": "7d",
                }
            if tag == "reject":
                lowered.append(dict(atom, action="reject"))
                if "ip_cidr" not in atom:
                    dns_rules.append(dict(atom, action="reject"))
                continue
            # Resolving an IP-only rule cannot help identify its domain. Resolve
            # domain/process rules via the same target before terminating them.
            if "ip_cidr" not in atom and not (
                "rule_set" in atom
                and d["rule_sets"][atom["rule_set"][0]]["name"].startswith("geoip-")
            ):
                lookup = (
                    {"type": "logical", "mode": "and", "rules": [atom, not_pinned]}
                    if hosts else atom
                )
                lowered.append(dict(lookup, action="resolve", server=res))
                dns_rules.append(dict(atom, action="route", server=res))
            lowered.append(dict(atom, action="route", outbound=tag))
        if not app_atoms:
            destinations.append(
                {
                    "match": {"any": copy.deepcopy(rule["match"]["any"])},
                    "route": route_name(t),
                }
            )
    tun = {
        "type": "tun",
        "tag": "tun-in",
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "auto_route": True,
        "strict_route": True,
        "stack": "mixed",
    }
    excludes = [
        route
        for n in d["networks"].values()
        if n["attachment"]["interface"]["mode"] == "system"
        for route in n["routes"]
    ]
    if excludes:
        tun["route_exclude_address"] = list(dict.fromkeys(excludes))
    inbounds = [tun] if d["ingress"] in ("tun", "both") else []
    if d["ingress"] in ("mixed", "both"):
        inbounds.append(
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 10808,
            }
        )
    profile = {
        "log": {"level": "warn"},
        "dns": {"servers": servers, "rules": dns_rules, "final": dns_final},
        "inbounds": inbounds,
        "endpoints": endpoints,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "bootstrap",
            "rule_set": list(sets.values()),
            "final": final,
            "find_process": bool(applications)
            and d["platform"] in ("linux", "windows"),
            "rules": prefix
            + copy.deepcopy(lowered)
            + [fallback]
            + lowered,
        },
    }
    document = {
        "version": 1,
        "platform": None if d["platform"] == "unspecified" else d["platform"],
        "enforcement_scope": "sing-box-routing",
        "host_kill_switch": False,
        "match_semantics": "ordered first match; match.any and each value list are OR",
        "application_rules": applications,
        "destination_rules": destinations,
        "country_selectors": fmt["country_selectors"],
        "proxy_chains": {
            n: {"hop_count": len(targets["chains"][n]["hops"])}
            for n in sorted(chain_names)
        },
        "rules": public,
        "final": copy.deepcopy(policy["final"]),
    }
    ir = {"rules": public, "final": copy.deepcopy(policy["final"])}
    return Artifact(
        plan.device_id,
        plan.variant,
        plan.contract,
        encode(profile),
        encode(document),
        encode(ir),
    )
