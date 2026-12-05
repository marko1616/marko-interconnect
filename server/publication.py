"""Validation evidence, private persistence and the current-auth commit gate."""

from dataclasses import dataclass, field, asdict
from pathlib import Path
import hmac
import json
import threading
import time
from .constants import LIMIT, SNAPSHOT_VERSION
from .configuration import bind_devices, resolve
from .model import Artifact, DraftBatch, PublishedGeneration, digest
from .settings import load_model, read_private, decode
from .storage import atomic_write, encode
from .validation import require


@dataclass(frozen=True)
class _Validated:
    batch: DraftBatch
    issuer: object = field(repr=False)


class CoreValidator:
    """Only this owner issues evidence after checking every exact immutable byte blob.

    Python privacy is a module boundary, not protection against malicious in-process
    code. Serialized reports never regain evidence; restore runs checks again.
    """

    def __init__(self, checker):
        self.checker = checker
        self._issuer = object()

    def validate(self, batch):
        seen = set()
        for artifact in batch.artifacts:
            key = (artifact.device_id, artifact.variant)
            require(key not in seen, "duplicate_artifact")
            seen.add(key)
            self.checker(json.loads(artifact.profile))
        require(seen, "empty_batch")
        return _Validated(batch, self._issuer)

    def unwrap(self, proof):
        require(
            isinstance(proof, _Validated) and proof.issuer is self._issuer,
            "validation_evidence_required",
        )
        return proof.batch


class SnapshotStore:
    def __init__(self, path):
        self.path = Path(path)

    def save(self, generation):
        data = asdict(generation)
        data["summary"] = json.loads(generation.summary)
        for a in data["artifacts"]:
            for k in ("profile", "policy", "ir"):
                a[k] = json.loads(a[k])
        raw = encode(
            {"version": SNAPSHOT_VERSION, "generation": data, "checksum": digest(data)}
        )
        require(len(raw) <= 64 * LIMIT, "snapshot_size")
        atomic_write(self.path, raw)

    def read(self):
        obj = decode(read_private(self.path, 64 * LIMIT))
        require(obj.get("version") == SNAPSHOT_VERSION, "snapshot_version_changed")
        g = obj["generation"]
        require(obj.get("checksum") == digest(g), "snapshot_checksum")
        artifacts = []
        for a in g["artifacts"]:
            artifacts.append(
                Artifact(
                    a["device_id"],
                    a["variant"],
                    a["contract"],
                    *(encode(a[k]) for k in ("profile", "policy", "ir")),
                )
            )
        return PublishedGeneration(
            g["config_version"],
            g["catalog_version"],
            tuple(artifacts),
            g["updated"],
            encode(g["summary"]),
        )


class ControlState:
    """Current configuration and generation share a response/publication lock.

    Accepted control changes linearize under this lock. External file writes are
    detected on the next sync, not magically serialized with this process.
    """

    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.model = None
        self.plans = {}
        self.generation = None

    def sync(self):
        # Caller holds lock. A malformed replacement is an outage, not revocation.
        model = load_model(self.path)
        if self.model is None or self.model.version != model.version:
            self.plans = {(p.device_id, p.variant): p for p in bind_devices(model)}
        self.model = model
        return model

    def authenticate(self, token):
        config = resolve(self.model.document(), self.model.credentials())
        return next(
            (
                name
                for name, d in config["devices"].items()
                if hmac.compare_digest(d["api_key"], token)
            ),
            None,
        )

    def artifact(self, ident, variant):
        plan = self.plans.get((ident, variant))
        require(plan is not None, "variant_not_configured")
        require(self.generation is not None, "not_ready")
        a = self.generation.lookup(ident, variant)
        require(
            a is not None and a.contract == plan.contract,
            "client_configuration_pending",
        )
        return a

    def publish(self, proof, validator, store, summary, clock):
        batch = validator.unwrap(proof)
        with self.lock:
            model = self.sync()
            require(
                model.version == batch.config_version, "config_changed_during_build"
            )
            require(clock() <= batch.expires_at, "catalog_expired")
            expected = {
                (p.device_id, p.variant): p.contract for p in self.plans.values()
            }
            require(
                {(a.device_id, a.variant): a.contract for a in batch.artifacts}
                == expected,
                "batch_contract_mismatch",
            )
            generation = PublishedGeneration(
                batch.config_version,
                batch.catalog_version,
                batch.artifacts,
                int(time.time()),
                encode(summary),
            )
            store.save(
                generation
            )  # Durable before visible; failures leave in-memory LKG untouched.
            self.generation = generation
            return generation
