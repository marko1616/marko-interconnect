"""Conservative evaluation of the same ordered, resolved PolicyIR as the core.

Missing context/opaque remote rule sets remain unknown, never a false no-match.
"""

import ipaddress
from .compiler import route_name
from .validation import require

KEYS = {"process_name", "process_path", "package_name", "domain", "ip"}


def atom_result(atom, context):
    key, values = next(iter(atom.items()))
    if key == "rule_set":
        return None
    field = "domain" if key.startswith("domain") else "ip" if key == "ip_cidr" else key
    if field not in context:
        return None
    value = context[field]
    if key == "domain":
        return value.lower().rstrip(".") in [v.lower().rstrip(".") for v in values]
    if key == "domain_suffix":
        return any(
            value.lower().rstrip(".") == v.lower().lstrip(".").rstrip(".")
            or value.lower()
            .rstrip(".")
            .endswith("." + v.lower().lstrip(".").rstrip("."))
            for v in values
        )
    if key == "domain_regex":
        return None  # Python regex is not the core's RE2 engine.
    if key == "ip_cidr":
        return any(
            ipaddress.ip_address(value) in ipaddress.ip_network(v, strict=False)
            for v in values
        )
    return value in values


def decision(ir, query):
    require(set(query) <= {"key", *KEYS}, "invalid_query_parameter")
    supplied = {k: v for k, v in query.items() if k in KEYS}
    require(
        supplied
        and all(len(v) == 1 and 0 < len(v[0]) <= 1024 for v in supplied.values()),
        "application_query",
    )
    context = {k: v[0] for k, v in supplied.items()}
    if "ip" in context:
        try:
            ipaddress.ip_address(context["ip"])
        except ValueError:
            require(False, "invalid_query_ip")
    base = {"enforcement_scope": "sing-box-routing", "host_kill_switch": False}
    for rule in ir["rules"]:
        states = [atom_result(a, context) for a in rule["match"]["any"]]
        if True in states:
            return dict(
                base,
                matched=True,
                rule_id=rule["id"],
                route=route_name(rule["route"]),
                force_proxy_chain=rule["strength"] == "mandatory",
                outcome="matched",
            )
        if None in states:
            return dict(
                base,
                matched=None,
                route="unknown",
                force_proxy_chain=False,
                outcome="unknown",
                reason="missing_context_or_remote_rule_set",
                rule_id=rule["id"],
            )
    return dict(
        base,
        matched=False,
        route=route_name(ir["final"]),
        force_proxy_chain=False,
        outcome="default",
    )
