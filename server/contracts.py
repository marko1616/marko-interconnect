"""Server ports and errors: declarations only; implementations live elsewhere.

Python protocols aid static tooling; runtime boundary validation remains required.
"""
from typing import Any, Protocol


class Invalid(ValueError):
    pass


class Fetcher(Protocol):
    def __call__(self, settings: dict[str, Any]) -> bytes: ...


class Converter(Protocol):
    def __call__(self, data: bytes) -> list[dict[str, Any]]: ...


class ProfileChecker(Protocol):
    def __call__(self, profile: dict[str, Any]) -> None: ...


class Probe(Protocol):
    def __call__(self, node: dict[str, Any], settings: dict[str, Any]) -> float | None: ...
