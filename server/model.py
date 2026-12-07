"""Version-bound immutable values; JSON bytes prevent nested mutable-state leakage."""

from dataclasses import dataclass, field
import hashlib
import json
from .storage import encode


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


@dataclass(frozen=True)
class ConfigModel:
    version: str
    payload: bytes = field(repr=False)
    secrets: bytes = field(repr=False)
    source_version: str

    def document(self):
        return json.loads(self.payload)

    def credentials(self):
        return json.loads(self.secrets)


@dataclass(frozen=True)
class DevicePlan:
    device_id: str
    variant: str
    config_version: str
    contract: str
    payload: bytes = field(repr=False)

    def document(self):
        return json.loads(self.payload)


@dataclass(frozen=True)
class CatalogSnapshot:
    version: str
    config_version: str
    expires_at: float
    payload: bytes = field(repr=False)

    def document(self):
        return json.loads(self.payload)


@dataclass(frozen=True)
class Artifact:
    device_id: str
    variant: str
    contract: str
    profile: bytes = field(repr=False)
    policy: bytes = field(repr=False)
    ir: bytes = field(repr=False)
    v1_policy: bytes | None = field(default=None, repr=False)
    v1_dial: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class DraftBatch:
    config_version: str
    catalog_version: str
    expires_at: float
    artifacts: tuple[Artifact, ...]


@dataclass(frozen=True)
class PublishedGeneration:
    config_version: str
    catalog_version: str
    artifacts: tuple[Artifact, ...]
    updated: int
    summary: bytes

    def lookup(self, ident, variant):
        return next(
            (a for a in self.artifacts if (a.device_id, a.variant) == (ident, variant)),
            None,
        )
