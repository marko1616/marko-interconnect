"""Source acquisition/cache owner. Never owns device policies or publication."""

from pathlib import Path
import copy
import hashlib
import json
import os
import re
import time
from .constants import LIMIT, LOG
from .configuration import source_settings, resolve, native_connection
from .probes import bootstrap_dns
from .settings import read_private
from .storage import atomic_write, encode
from .subscriptions import collect_subscriptions, subscription_sources
from .validation import require


class SourceAdapters:
    def __init__(self, snapshot, fetcher, converter, checker, clock):
        self.fetcher, self.converter, self.checker, self.clock = (
            fetcher,
            converter,
            checker,
            clock,
        )
        self.source_cache_path = Path(snapshot).with_name(
            Path(snapshot).name + ".sources.json"
        )
        self._source_cache = None
        self._source_attempts = {}
        self._startup_closed = False
        self._source_errors = set()
        self.source_status = []

    def refresh(self, model, force=False):
        config = resolve(model.document(), model.credentials())
        settings = source_settings(config)
        settings["allow_empty"] = bool(config["catalog"]["static_nodes"])
        self.source_status = []
        try:
            self.load_source_cache()
            active = {self.source_key(s) for s in subscription_sources(settings)}
            self._source_cache = {
                k: v for k, v in self._source_cache.items() if k in active
            }
            nodes, metadata, reports = collect_subscriptions(
                settings,
                self.fetcher,
                self.converter,
                loader=lambda s: self.source_nodes(s, force),
            )
            require(
                not reports
                or any(
                    r["status"] in ("ok", "cached")
                    or r.get("update_policy") == "startup"
                    for r in reports
                ),
                "all_subscriptions_failed",
            )
            static = {
                name: dict(
                    native_connection(n["connection"]), tag=n.get("display_name", name)
                )
                for name, n in config["catalog"]["static_nodes"].items()
            }
            return nodes, metadata, static, reports
        finally:
            self._startup_closed = True

    def load_source_cache(self):
        if self._source_cache is not None:
            return
        self._source_cache = {}
        try:
            path = self.source_cache_path
            st = path.stat()
            require(
                st.st_uid == os.getuid()
                and st.st_mode & 0o077 == 0
                and st.st_size <= 64 * LIMIT,
                "source_cache_permissions",
            )
            data = json.loads(read_private(path, 64 * LIMIT))
            require(
                data.get("version") == 1 and isinstance(data.get("sources"), dict),
                "source_cache_version",
            )
            for key, entry in data["sources"].items():
                require(
                    re.fullmatch(r"[a-f0-9]{64}", key)
                    and set(entry) == {"nodes", "fetched_at"},
                    "source_cache_entry",
                )
                require(
                    isinstance(entry["nodes"], list)
                    and entry["nodes"]
                    and type(entry["fetched_at"]) is int,
                    "source_cache_entry",
                )
                self.check_source_nodes(entry["nodes"])
            self._source_cache = data["sources"]
        except FileNotFoundError:
            pass
        except Exception:
            LOG.warning("source cache rejected; a successful fetch is required")

    def check_source_nodes(self, nodes):
        require(
            isinstance(nodes, list) and nodes and len(nodes) <= 5000,
            "subscription_empty_or_large",
        )
        require(
            all(
                isinstance(n, dict)
                and isinstance(n.get("tag"), str)
                and n.get("tag")
                and isinstance(n.get("type"), str)
                and n.get("type")
                not in ("selector", "urltest", "direct", "block", "dns")
                for n in nodes
            ),
            "subscription_nodes",
        )
        self.checker(
            {
                "dns": {"servers": [bootstrap_dns()]},
                "outbounds": nodes,
                "route": {"default_domain_resolver": "bootstrap"},
            }
        )

    @staticmethod
    def source_key(source):
        # Names and credentials bind a cache entry. Presentation and scheduling
        # changes must not force a closed startup feed to be fetched again.
        fields = (
            "name",
            "subscription_url",
            "subscription_user_agent",
            "subscription_fetch_method",
        )
        return hashlib.sha256(encode({k: source[k] for k in fields})).hexdigest()

    def source_nodes(self, source, force=False):
        self.load_source_cache()
        key = self.source_key(source)
        policy = source["update_policy"]
        attempt = self._source_attempts.get(key)
        due = (
            policy == "startup" and not self._startup_closed and attempt is None
        ) or (
            policy == "poll"
            and (
                attempt is None
                or force
                or self.clock() - attempt >= source["interval_seconds"]
            )
        )
        cached = self._source_cache.get(key)
        status = "cached" if cached else "pending_restart"
        if due:
            self._source_attempts[key] = (
                self.clock()
            )  # Failed attempts are rate-limited too.
            try:
                converted = self.converter(self.fetcher(source))
                self.check_source_nodes(converted)
                entry = {"nodes": converted, "fetched_at": int(time.time())}
                updated = dict(self._source_cache, **{key: entry})
                atomic_write(
                    self.source_cache_path, encode({"version": 1, "sources": updated})
                )
                self._source_cache, cached = updated, entry
                self._source_errors.discard(key)
                status = "ok"
            except Exception as exc:
                self._source_errors.add(key)
                LOG.warning(
                    "source refresh failed source=%s class=%s cached=%s",
                    source["name"],
                    type(exc).__name__,
                    cached is not None,
                )
        if key in self._source_errors:
            status = "stale" if cached else "failed"
        report = {
            "source": source["name"],
            "status": status,
            "update_policy": policy,
            "nodes": len(cached["nodes"]) if cached else 0,
            "fetched_at": cached["fetched_at"] if cached else None,
        }
        self.source_status.append(report)
        require(cached is not None, "source_unavailable")
        return copy.deepcopy(cached["nodes"]), report
