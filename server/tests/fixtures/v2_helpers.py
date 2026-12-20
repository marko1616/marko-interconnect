"""Synthetic boundary fixtures for the actual v2 compiler, not a second compiler."""

import copy
import json

from server.compiler import compile_artifact
from server.configuration import bind_devices, normalize
from server.tests.fixtures.catalog import catalog as synthetic_catalog


def model_for(settings):
    s = copy.deepcopy(settings)
    shared = {
        k: v
        for k, v in s.items()
        if k
        not in (
            "api_key",
            "wireguard",
            "features",
            "mode",
            "ingress",
            "platform",
            "application_rules",
            "destination_rules",
            "direct",
            "singapore",
            "dns_hosts",
        )
    }
    kinds = s.get(
        "features",
        ["proxy", "dns", "direct", "singapore"]
        + (["wireguard"] if s.get("wireguard") else []),
    )
    services = {k: {"type": k} for k in kinds}
    for k in ("direct", "singapore"):
        if k in services:
            services[k]["rules"] = s[k]
    if "dns" in services:
        services["dns"]["hosts"] = s.get("dns_hosts", {})
    device = {
        "id": "fixture",
        "api_key": s["api_key"],
        "services": list(services),
        "mode": s.get("mode", "global"),
        "ingress": s.get("ingress", "both" if s.get("wireguard") else "mixed"),
    }
    for k in ("platform", "application_rules", "destination_rules"):
        if k in s:
            device[k] = s[k]
    if "wireguard" in kinds:
        device["wireguard"] = s["wireguard"]
    return normalize({"devices": [device], "shared": shared, "services": services})


def plan_for(model, variant="canonical"):
    return next(p for p in bind_devices(model) if p.variant == variant)


def artifact(settings, values, variant="canonical"):
    model = model_for(settings)
    catalog = synthetic_catalog(model, values)
    return compile_artifact(plan_for(model, variant), catalog)


def compile_effective(settings, values, inbound=None, *, variant="canonical"):
    profile = json.loads(artifact(settings, values, variant).profile)
    if inbound:
        profile["inbounds"] = [
            inbound if i["type"] == "mixed" else i for i in profile["inbounds"]
        ]
    return profile
