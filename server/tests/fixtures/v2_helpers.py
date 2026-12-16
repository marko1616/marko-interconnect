"""Synthetic boundary fixtures for the actual v2 compiler, not a second compiler."""

import copy
import json
import time

from server.catalog import CatalogService
from server.compiler import compile_artifact
from server.configuration import bind_devices, normalize


def compile_effective(settings, chosen, inbound=None):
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
    model = normalize({"devices": [device], "shared": shared, "services": services})
    nodes = chosen.get("all", chosen.get("hk", []) + chosen.get("sg", []))
    catalog = CatalogService(
        lambda *_: 1, lambda *_: 1, lambda _: None, time.monotonic
    ).build(model, (nodes, {}, {}, []))
    profile = json.loads(compile_artifact(bind_devices(model)[0], catalog).profile)
    if inbound:
        profile["inbounds"] = [
            inbound if i["type"] == "mixed" else i for i in profile["inbounds"]
        ]
    return profile
