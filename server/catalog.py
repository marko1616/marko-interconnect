"""One identity/classification/health pipeline for every source and static node."""

from concurrent.futures import ThreadPoolExecutor
import copy
import math
import re
import threading
from .countries import classify, reserved_tags
from .model import CatalogSnapshot, digest
from .probes import bootstrap_dns
from .storage import encode
from .subscriptions import rename_node
from .nodes import node_identity
from .validation import require


class CatalogService:
    def __init__(self, measure, measure_download, checker, clock):
        self.measure, self.measure_download, self.checker, self.clock = (
            measure,
            measure_download,
            checker,
            clock,
        )
        self._cache = {}
        self._lock = threading.Lock()

    def measured(self, target, node, policy, force):
        key = (target, node_identity(node), policy["probe_timeout_seconds"])
        with self._lock:
            cached = self._cache.get(key)
        if (
            cached
            and not force
            and self.clock() - cached[0] < policy["probe_interval_seconds"]
        ):
            return cached[1]
        try:
            value = (self.measure if target == "google" else self.measure_download)(
                node, policy
            )
            if value is not None and (
                type(value) not in (int, float) or not math.isfinite(value) or value < 0
            ):
                value = None
        except Exception:
            value = None
        with self._lock:
            self._cache[key] = (self.clock(), value)
        return value

    def build(self, model, acquired, force=False):
        config = model.document()
        nodes, metadata, static, reports = acquired
        health = config["catalog"]["health"]
        policy = {
            "probe_timeout_seconds": health["timeout_seconds"],
            "probe_interval_seconds": health["interval_seconds"],
        }
        policy["refresh_seconds"] = health["interval_seconds"]
        patterns = [
            re.compile(p) for p in config["catalog"].get("ambiguity_patterns", [])
        ]
        counters = {}
        used = (
            {"direct", "bootstrap", "ukn"}
            | reserved_tags()
            | set(config["targets"]["selectors"])
        )
        records = {}
        for n in nodes:
            meta = metadata.get(n["tag"], {})
            original = meta.get("original", n["tag"])
            ident = node_identity(n)
            code = (
                classify(original)
                if sum(bool(p.search(original)) for p in patterns) <= 1
                else "ukn"
            )
            name, _ = rename_node(
                original,
                meta.get("rename_rules", config["catalog"].get("rename_rules", [])),
                counters.setdefault(meta.get("source"), {}),
            )
            if ident in records:
                r = records[ident]
                if r["country"] != code:
                    r["country"] = "ukn"
                if meta.get("source") and meta["source"] not in r["sources"]:
                    r["sources"].append(meta["source"])
                continue
            records[ident] = {
                "id": ident,
                "country": code,
                "origin": "subscription",
                "sources": [meta["source"]] if meta.get("source") else [],
                "name": None,
                "display_name": name,
                "connection": copy.deepcopy(n),
            }
        for name, n in static.items():
            ident = node_identity(n)
            # Explicit static binding shares transport identity, but must not disappear as a named target.
            record_id = digest({"connection": ident, "static": name})
            records[record_id] = {
                "id": record_id,
                "country": config["catalog"]["static_nodes"][name]["country"],
                "origin": "static",
                "sources": [],
                "name": name,
                "display_name": n["tag"],
                "connection": copy.deepcopy(n),
            }
        require(len(records) <= health["max_candidates"], "candidate_limit")
        for r in records.values():
            name = r["display_name"]
            base = name
            i = 1
            while (
                name in used
                or name.startswith("dispatcher-")
                or name.startswith("net-")
            ):
                i += 1
                name = f"{base} [{i}]"
                if i > 5000:
                    require(False, "reserved_node_name")
                # Prefix escapes must change prefix as well as suffix.
                if base.startswith(("dispatcher-", "net-")):
                    base = "node " + base
                    name = base
            require(
                0 < len(name) <= 512
                and not any(ord(c) < 32 or ord(c) == 127 for c in name),
                "renamed_node_tag",
            )
            used.add(name)
            r["display_name"] = name
            r["connection"]["tag"] = name
        self.checker(
            {
                "dns": {"servers": [bootstrap_dns()]},
                "outbounds": [r["connection"] for r in records.values()],
                "route": {"default_domain_resolver": "bootstrap"},
            }
        )

        def measure(r):
            g = self.measured("google", r["connection"], policy, force)
            c = (
                self.measured("cachefly", r["connection"], policy, force)
                if g is not None
                else None
            )
            return r, None if c is None else 0.6 * g + 0.4 * c

        with ThreadPoolExecutor(max_workers=health["workers"]) as pool:
            results = list(pool.map(measure, records.values()))
        healthy = []
        for r, score in results:
            r["health"] = (
                {"state": "failed"}
                if score is None
                else {"state": "healthy", "score_ms": score}
            )
            if score is not None:
                healthy.append(r)
        healthy.sort(key=lambda r: (r["health"]["score_ms"], r["id"]))
        active = {node_identity(r["connection"]) for r in records.values()}
        with self._lock:
            self._cache = {k: v for k, v in self._cache.items() if k[1] in active}
        counts = {}
        for group in ("hk", "sg", "other", "own_hy2", "all"):

            def belongs(r):
                if group == "all":
                    return True
                if group == "own_hy2":
                    return r["origin"] == "static"
                if r["origin"] == "static":
                    return False
                return (
                    (r["country"] not in ("HK", "SG"))
                    if group == "other"
                    else r["country"] == group.upper()
                )

            counts[group] = {
                "tested": sum(belongs(r) for r in records.values()),
                "healthy": sum(belongs(r) for r in healthy),
                "retained": sum(belongs(r) for r in healthy),
            }
        summary = {
            "counts": counts,
            "hk_fallback": not any(
                r["origin"] == "subscription" and r["country"] == "HK" for r in healthy
            )
            and any(r["origin"] == "static" and r["country"] == "HK" for r in healthy),
            "own_hy2_healthy": any(r["origin"] == "static" for r in healthy),
            "sources": reports,
            "probe_interval_seconds": health["interval_seconds"],
        }
        policy["refresh_seconds"] = health["interval_seconds"]
        data = {"nodes": healthy, "summary": summary}
        return CatalogSnapshot(
            digest(data),
            model.version,
            self.clock() + health["interval_seconds"],
            encode(data),
        )
