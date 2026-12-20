"""Synthetic boundary fixtures for the actual v2 compiler, not a second compiler."""

import copy
import json
import time

from server.catalog import CatalogService
from server.compiler import compile_artifact
from server.configuration import bind_devices, normalize, resolve
from server.model import CatalogSnapshot
from server.sources import static_nodes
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


def measured_catalog(nodes, settings, measure, checker, *, metadata=None, measure_download=None):
    """Inject measurements only. The production catalog owns names, scores and health."""
    model = model_for(settings)
    public = resolve(model.document(), model.credentials())
    catalog = CatalogService(
        measure, measure_download or measure, checker, time.monotonic
    ).build(model, (nodes, metadata or {}, static_nodes(public), []))
    return catalog, catalog.document()["summary"]


def artifact(settings, values, variant="canonical"):
    model = model_for(settings)
    if isinstance(values, CatalogSnapshot):
        catalog = values
    else:
        catalog = synthetic_catalog(model, values)
    return compile_artifact(plan_for(model, variant), catalog)


def compile_effective(settings, values, inbound=None, *, variant="canonical"):
    profile = json.loads(artifact(settings, values, variant).profile)
    if inbound:
        profile["inbounds"] = [
            inbound if i["type"] == "mixed" else i for i in profile["inbounds"]
        ]
    return profile


def published_profiles(publisher):
    """Read the real immutable generation; no generation is not an empty one."""
    generation = publisher.control.generation
    if generation is None:
        return None
    return {a.device_id: a.profile for a in generation.artifacts if a.variant == "canonical"}
