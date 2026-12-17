"""Validate the exact portable archive handed from CI to CD."""

import hashlib
import json
import re
import sys
from zipfile import ZipFile
from pathlib import Path

PAYLOAD = {
    "interconn-iced-ui.exe",
    "libcronet.dll",
    "marko-capture.exe",
    "marko-interconnect-dispatcher-client.exe",
    "sing-box.exe",
    "wintun.dll",
}
EXPECTED = {"bin/" + n for n in PAYLOAD} | {
    "bin/MANIFEST.json",
    "interconn-client.exe",
    "START-HERE.md",
    "SOURCE.txt",
    "licenses/Inter-OFL.txt",
    "licenses/JetBrainsMono-OFL.txt",
    "licenses/sing-box.txt",
    "licenses/wintun.txt",
    "SHA256SUMS",
}


def check(archive, revision):
    with ZipFile(archive) as z:
        if sorted(z.namelist()) != sorted(EXPECTED):
            raise ValueError("missing, duplicate or unexpected ZIP entry")
        if (
            not re.fullmatch("[a-f0-9]{40}", revision)
            or z.read("SOURCE.txt") != (revision + "\n").encode()
        ):
            raise ValueError("source revision mismatch")
        if (
            z.read("START-HERE.md")
            != (
                Path(__file__).resolve().parents[1] / "docs/windows-desktop.md"
            ).read_bytes()
        ):
            raise ValueError("portable guide does not match this revision")
        hashes = {
            p: hashlib.sha256(z.read(p)).hexdigest() for p in EXPECTED - {"SHA256SUMS"}
        }
        if sorted(z.read("SHA256SUMS").decode().splitlines()) != sorted(
            f"{h}  {p}" for p, h in hashes.items()
        ):
            raise ValueError("ZIP payload hash mismatch")
        if json.loads(z.read("bin/MANIFEST.json")) != {
            p: hashes["bin/" + p] for p in PAYLOAD
        }:
            raise ValueError("runtime manifest mismatch")
        print(f"Verified {len(EXPECTED)} entries from {revision}")


if __name__ == "__main__":
    check(*sys.argv[1:])
