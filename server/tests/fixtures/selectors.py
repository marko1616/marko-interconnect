"""Selector graph inputs and compilation through the server pipeline."""

import time

from server.catalog import CatalogService
from server.compiler import compile_artifact
from server.configuration import bind_devices, normalize
from server.migration import migrate_document
from server.tests.fixtures.config import four_devices


def expanded(kind="pool", match=None, **fields):
    v = {"expand": dict(kind=kind, **fields)}
    if match is not None:
        v["match"] = {"name_regex": match}
    return v


def selector(*members, strategy="first"):
    return {
        "members": list(members),
        "default": {"strategy": strategy},
        "on_empty": "error",
    }


def fixture():
    c, s = migrate_document(four_devices())
    c["targets"]["selectors"] = {
        "hk-residential": selector(
            expanded("country", "(家宽|住宅)", code="HKG"), strategy="lowest_latency"
        ),
        "proxy": selector(
            {"ref": {"kind": "selector", "name": "hk-residential"}},
            {"ref": {"kind": "country", "code": "SGP"}},
        ),
    }
    nodes = [
        dict(
            type="socks",
            tag=tag,
            server="127.0.0.1",
            server_port=10000 + i,
            version="5",
        )
        for i, tag in enumerate(["香港-游戏", "香港-家宽", "新加坡-住宅", "日本-家宽"])
    ]
    return c, s, nodes


def compile_config(c, s, nodes):
    m = normalize(c, s)
    cat = CatalogService(
        lambda n, _: n["server_port"],
        lambda n, _: n["server_port"],
        lambda _: None,
        time.monotonic,
    ).build(m, (nodes, {}, {}, []))
    return m, cat, [compile_artifact(p, cat) for p in bind_devices(m)]
