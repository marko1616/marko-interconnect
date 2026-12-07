"""Orchestrates owners; contains no routing, country classification or HTTP logic."""

from dataclasses import replace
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
from .storage import encode
from .v1_projection import project_forward, project_wireguard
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
        rule_assets=None,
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
        self.rule_assets = rule_assets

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

    def _refresh_wireguard(self, model, plans):
        # Validate before subscriptions/probes. Publish only for the current binding.
        for plan in plans:
            if plan.variant != "canonical":
                continue
            with self.lock:
                old = self.control.wireguard.get(plan.device_id)
                contract = self.control.wg_contracts.get(plan.device_id)
                if self.control.model.version != model.version:
                    return
                if old and old[0] == contract:
                    continue
            try:
                doc = project_wireguard(plan)
                if doc["configured"]:
                    self.validator.checker(doc["sing_box_config"])
                with self.lock:
                    if self.control.sync().version == model.version:
                        self.control.wireguard[plan.device_id] = (contract, encode(doc))
            except Exception:
                LOG.warning("v1 wireguard candidate unavailable")

    def _compile(self, plans, catalog):
        assets, failed_assets = {}, set()
        for plan in plans:
            artifact = compile_artifact(plan, catalog)
            if (
                self.rule_assets is None
                or plan.variant == "canonical"
                or plan.document()["platform"] != "windows"
            ):
                yield artifact
                continue
            try:
                for resource in plan.document()["rule_sets"].values():
                    name = resource["name"]
                    if name not in assets and name not in failed_assets:
                        try:
                            assets[name] = self.rule_assets.read(name)
                        except Exception:
                            failed_assets.add(name)
                require(
                    not any(
                        r["name"] in failed_assets
                        for r in plan.document()["rule_sets"].values()
                    ),
                    "v1_srs_unavailable",
                )
                policy, dial = project_forward(plan, catalog, artifact, assets)
                dial = encode(dial)
                self.validator.validate_dial(dial)
                yield replace(artifact, v1_policy=encode(policy), v1_dial=dial)
            except Exception as exc:
                # v0 remains independently publishable when a v1 input is unavailable.
                LOG.warning(
                    "v1 forward candidate unavailable: %s",
                    str(exc) if isinstance(exc, Invalid) else type(exc).__name__,
                )
                with self.lock:
                    g = self.control.generation
                    old = g.lookup(plan.device_id, plan.variant) if g else None
                # Never keep earlier forward credentials after a model change.
                if (
                    old
                    and g.config_version == plan.config_version
                    and old.contract == plan.contract
                ):
                    artifact = replace(
                        artifact, v1_policy=old.v1_policy, v1_dial=old.v1_dial
                    )
                yield artifact

    def refresh(self, force_fetch=True, force_probe=True):
        with self.refresh_lock:
            stage = "settings"
            try:
                with self.lock:
                    model = self.control.sync()
                    plans = tuple(self.control.plans.values())
                if self.rule_assets is not None:
                    self._refresh_wireguard(model, plans)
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
                    tuple(self._compile(plans, catalog)),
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
