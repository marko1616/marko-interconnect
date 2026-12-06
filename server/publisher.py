"""Orchestrates owners; contains no routing, country classification or HTTP logic."""

from pathlib import Path
import copy
import json
import threading
import time
from .catalog import CatalogService
from .compiler import compile_artifact
from .configuration import bind_devices
from .constants import LOG
from .contracts import Invalid
from .model import DraftBatch
from .probes import check_profile, probe, probe_cachefly
from .publication import ControlState, CoreValidator, SnapshotStore
from .sources import SourceAdapters
from .transport import fetch, convert
from .validation import require


class Publisher:
    def __init__(
        self,
        settings,
        snapshot,
        fetcher=fetch,
        converter=convert,
        measure=probe,
        checker=check_profile,
        clock=time.monotonic,
        measure_download=None,
    ):
        self.settings, self.snapshot = Path(settings), Path(snapshot)
        self.clock = clock
        self.control = ControlState(settings)
        self.lock = self.control.lock
        self.store = SnapshotStore(snapshot)
        self.validator = CoreValidator(checker)
        self.sources = SourceAdapters(snapshot, fetcher, converter, checker, clock)
        self.catalog = CatalogService(
            measure,
            measure_download or (probe_cachefly if measure is probe else measure),
            checker,
            clock,
        )
        self.refresh_lock = threading.Lock()
        self.error = None
        self.stage = "startup"

    @property
    def data(self):
        g = self.control.generation
        return (
            {a.device_id: a.profile for a in g.artifacts if a.variant == "canonical"}
            if g
            else None
        )

    @property
    def source_status(self):
        return self.sources.source_status

    def restore(self):
        try:
            with self.refresh_lock:
                with self.lock:
                    model = self.control.sync()
                g = self.store.read()
                require(g.config_version == model.version, "snapshot_settings_changed")
                batch = DraftBatch(
                    g.config_version, g.catalog_version, self.clock() + 30, g.artifacts
                )
                self.validator.validate(batch)
                require(
                    {(a.device_id, a.variant): a.contract for a in g.artifacts}
                    == {
                        (p.device_id, p.variant): p.contract
                        for p in bind_devices(model)
                    },
                    "snapshot_contract_mismatch",
                )
                with self.lock:
                    require(
                        self.control.sync().version == model.version,
                        "config_changed_during_restore",
                    )
                    self.control.generation = g
                    self.stage = "restored"
                    self.sources.source_status = json.loads(g.summary).get(
                        "sources", []
                    )
                    self.error = (
                        "subscription_refresh_degraded"
                        if any(
                            r["status"] in ("failed", "stale", "pending_restart")
                            for r in self.source_status
                        )
                        else None
                    )
        except Exception:
            pass  # A disk report cannot manufacture validation evidence.

    def refresh(self, force_fetch=True, force_probe=True):
        with self.refresh_lock:
            stage = "settings"
            try:
                with self.lock:
                    model = self.control.sync()
                    plans = tuple(self.control.plans.values())
                stage = "subscriptions"
                needs_catalog = any(
                    t["kind"] in ("country", "selector", "node")
                    for doc in (p.document() for p in plans)
                    for t in [doc["policy"]["final"]]
                    + [r["route"] for r in doc["policy"]["rules"]]
                    + [
                        s.get("download_via", {"kind": "direct"})
                        for s in doc["rule_sets"].values()
                    ]
                )
                if not needs_catalog:
                    self.sources.source_status = []
                acquired = (
                    self.sources.refresh(model, force_fetch)
                    if needs_catalog
                    else ([], {}, {}, [])
                )
                stage = "select"
                catalog = self.catalog.build(model, acquired, force_probe)
                stage = "check"
                batch = DraftBatch(
                    model.version,
                    catalog.version,
                    catalog.expires_at,
                    tuple(compile_artifact(p, catalog) for p in plans),
                )
                proof = self.validator.validate(batch)
                stage = "publish"
                g = self.control.publish(
                    proof,
                    self.validator,
                    self.store,
                    catalog.document()["summary"],
                    self.clock,
                )
                with self.lock:
                    self.error = (
                        "subscription_refresh_degraded"
                        if any(
                            r["status"] in ("failed", "stale", "pending_restart")
                            for r in self.source_status
                        )
                        else None
                    )
                    self.stage = "ready"
                c = json.loads(g.summary)["counts"]
                LOG.info(
                    "published hk_retained=%s hk_tested=%s sg_retained=%s sg_tested=%s",
                    c["hk"]["retained"],
                    c["hk"]["tested"],
                    c["sg"]["retained"],
                    c["sg"]["tested"],
                )
                return True
            except Exception as exc:
                code = str(exc) if isinstance(exc, Invalid) else "operation_failed"
                LOG.error(
                    "refresh failed stage=%s error=%s class=%s",
                    stage,
                    code,
                    type(exc).__name__,
                )
                with self.lock:
                    self.error = code
                    self.stage = stage
                return False
            finally:
                self.sources._startup_closed = True

    def status(self):
        with self.lock:
            g = self.control.generation
            return {
                "ready": g is not None,
                "stale": self.error is not None,
                "last_success": g.updated if g else None,
                "stage": self.stage,
                "error": self.error,
                "selection": json.loads(g.summary) if g else None,
                "sources": copy.deepcopy(self.source_status),
            }

    def loop(self, stop):
        while not stop.is_set():
            self.refresh(False, False)
            try:
                with self.lock:
                    root = self.control.sync().document()
                interval = min(
                    [root["catalog"]["health"]["interval_seconds"]]
                    + [
                        s["update"]["interval_seconds"]
                        for s in root["catalog"]["subscriptions"].values()
                        if s["update"]["policy"] == "poll"
                    ]
                )
            except Exception:
                interval = 30
            stop.wait(interval)
