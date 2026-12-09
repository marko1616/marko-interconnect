"""Compile server/data/geoip-foreign.srs from a pinned sing-geoip database.

Exports `cn` via the pinned `sing-box` binary, subtracts Chinese and
private/special-use IPv4/IPv6 ranges from the global unicast space, and compiles
the resulting rule-set with `sing-box rule-set compile`. This runs in <1s and
keeps binary `.srs` artifacts out of Git.
"""
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

EXCLUDED_V4 = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

EXCLUDED_V6 = (
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "100::/64",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)


def _subtract_ranges(universe, excluded):
    """Return minimal CIDR list for `universe \\ union(excluded)`."""
    merged = sorted(ipaddress.collapse_addresses(excluded), key=lambda n: int(n.network_address))
    start = int(universe.network_address)
    end = int(universe.broadcast_address)
    addr_cls = type(universe.network_address)
    out = []
    cur = start
    for net in merged:
        lo = int(net.network_address)
        hi = int(net.broadcast_address)
        if hi < cur:
            continue
        if lo > end:
            break
        if lo > cur:
            out.extend(ipaddress.summarize_address_range(addr_cls(cur), addr_cls(lo - 1)))
        cur = hi + 1
        if cur > end:
            break
    if cur <= end:
        out.extend(ipaddress.summarize_address_range(addr_cls(cur), addr_cls(end)))
    return [str(n) for n in out]


def compile_geoip_foreign(geoip_db: Path, output_srs: Path, sing_box: str | None = None) -> Path:
    core = sing_box or os.environ.get("SING_BOX", "/usr/local/bin/sing-box")
    geoip_db = Path(geoip_db).resolve()
    output_srs = Path(output_srs).resolve()
    output_srs.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=output_srs.parent) as tmp:
        tmp_dir = Path(tmp)
        cn_json = tmp_dir / "geoip-cn.json"
        subprocess.run(
            [core, "geoip", "-f", str(geoip_db), "export", "cn", "-o", str(cn_json)],
            capture_output=True,
            check=True,
        )
        data = json.loads(cn_json.read_text(encoding="utf-8"))
        excl_v4 = [ipaddress.IPv4Network(c) for c in EXCLUDED_V4]
        excl_v6 = [ipaddress.IPv6Network(c) for c in EXCLUDED_V6]
        for rule in data.get("rules", ()):
            for cidr in rule.get("ip_cidr", ()):
                net = ipaddress.ip_network(cidr, strict=False)
                if net.version == 4:
                    excl_v4.append(net)
                else:
                    excl_v6.append(net)

        foreign_cidrs = _subtract_ranges(
            ipaddress.IPv4Network("0.0.0.0/0"), excl_v4
        ) + _subtract_ranges(
            ipaddress.IPv6Network("2000::/3"), excl_v6
        )
        source_json = tmp_dir / "geoip-foreign.json"
        source_json.write_text(
            json.dumps({"version": 2, "rules": [{"ip_cidr": foreign_cidrs}]}),
            encoding="utf-8",
        )
        candidate = tmp_dir / "geoip-foreign.srs"
        subprocess.run(
            [core, "rule-set", "compile", str(source_json), "-o", str(candidate)],
            capture_output=True,
            check=True,
        )
        candidate.replace(output_srs)
    return output_srs


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) not in (2, 3):
        print("usage: python3 -m server.geoip_build <geoip.db> <output.srs> [sing-box]", file=sys.stderr)
        return 2
    compile_geoip_foreign(Path(args[0]), Path(args[1]), args[2] if len(args) == 3 else None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
