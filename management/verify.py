"""One Linux release check. No live subscription, Docker daemon or Windows driver."""

import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from server.contracts import Invalid
from .assets import (
    ensure_geoip_foreign,
    ensure_iced_fonts,
    ensure_patched_winit,
    verified_asset,
)

PY = sys.executable
CORE = "sing-box-1.14.12-linux-amd64"
BINARIES = {
    "SING_BOX": (
        f"https://github.com/SagerNet/sing-box/releases/download/v1.14.12/{CORE}.tar.gz",
        "46c37c49897680f296d2af2b142ddc02fce6f9db139ffbf51b61389f6c22be2a",
        CORE + "/sing-box",
    ),
    "SING_BOX_SUB": (
        "https://github.com/rainbend/sing-box-subscribe-cli/releases/download/v1.0.4/sing-box-sub_v1.0.4_linux_amd64.tar.gz",
        "4a1ffa6702bbed6e6d94265defbf610120a5e30ca397a78be1e7e0d4b819e04e",
        "sing-box-sub",
    ),
}


def tools(root, tmp, env):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise Invalid("Full checks target Linux x86_64. Use the Interconn workflow.")
    for key in list(env):
        if key.startswith(("V1_", "IRM_")):
            del env[key]
    for key, (url, digest, member) in BINARIES.items():
        if env.get(key):
            env[key] = str(Path(env[key]).resolve(strict=True))
            continue
        source = verified_asset(root / "client/target/runtime-downloads", url, digest)
        out = tmp / key
        with tarfile.open(source) as archive:
            if not archive.getmember(member).isfile():
                raise Invalid("Invalid tool archive")
            with archive.extractfile(member) as stream, out.open("xb") as dest:
                shutil.copyfileobj(stream, dest)
        out.chmod(0o700)
        env[key] = str(out)
    env["V1_SING_BOX"] = env["SING_BOX"]
    ensure_geoip_foreign(root, env["SING_BOX"], force=True)
    ensure_iced_fonts(root)
    ensure_patched_winit(root)


def interface():
    # Query local assignments only; no test traffic leaves this host.
    import fcntl
    import ipaddress
    import struct

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            try:
                addr = fcntl.ioctl(
                    sock.fileno(), 0x8915, struct.pack("256s", name.encode())
                )
            except OSError:
                continue
            ip = ipaddress.ip_address(addr[20:24])
            if not ip.is_loopback and not ip.is_unspecified:
                return name, str(ip)
    raise Invalid(
        "Binding test needs a local non-loopback IPv4 address. Connect a network and retry."
    )


def tls(directory):
    def call(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True)

    call(
        "req",
        "-new",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=Interconn Test CA",
        "-addext",
        "basicConstraints=critical,CA:true",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    )
    call(
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
    )
    (directory / "ext").write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n"
        "basicConstraints=critical,CA:false\nextendedKeyUsage=serverAuth\n"
    )
    call(
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "2",
        "-extfile",
        "ext",
        "-out",
        "server.pem",
    )
    # Backdate a second leaf for the real TLS failure path. No global
    # clock change, verification bypass, public host or permanent fixture key.
    (directory / "ca.cnf").write_text(
        "[ca]\ndefault_ca=local\n[local]\ndatabase=index.txt\n"
        "new_certs_dir=.\nserial=serial\ncertificate=ca.pem\n"
        "private_key=ca.key\ndefault_md=sha256\npolicy=subject\n"
        "[subject]\ncommonName=supplied\n"
    )
    (directory / "index.txt").touch()
    (directory / "serial").write_text("1001\n")
    call(
        "ca", "-batch", "-config", "ca.cnf", "-extfile", "ext",
        "-startdate", "200101000000Z", "-enddate", "200102000000Z",
        "-in", "server.csr", "-out", "expired.pem", "-notext",
    )
    for name in ("server", "expired", "ca"):
        call("x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")
    call(
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        "server.key",
        "-outform",
        "DER",
        "-out",
        "server-key.der",
    )


def depth_samples_valid(rows):
    """Windows 32-group guardrail: 31/32 chains resolve in both orders; 33/44 reject at load."""
    if len(rows) != 8:
        return False
    bounded = [row.get("result") for row in rows[:4]]
    over = [row.get("result") for row in rows[4:]]
    return all(isinstance(v, str) and v and v != "reject" for v in bounded) and over == [
        None,
        None,
        None,
        None,
    ]


def suites(root, tmp):
    env = dict(os.environ)
    client = root / "client"

    def run(*cmd, cwd=root, expect=None, extra=None):
        print("\n+", *cmd, flush=True)
        result = subprocess.run(
            cmd,
            cwd=cwd,
            env=env | (extra or {}),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        text = result.stdout
        print(text, flush=True)
        if result.returncode or (expect and not re.search(expect, text)):
            raise Invalid(f"Failed or missing cases: {' '.join(map(str, cmd))}")
        return text

    run(PY, "scripts/check_docs.py")
    tools(root, tmp, env)
    env["V1_TEST_LOCAL_INTERFACE"], env["V1_TEST_LOCAL_IP"] = interface()
    for suite in ("server/tests/unit", "server/tests/integration", "management/tests"):
        run(
            PY,
            "-m",
            "unittest",
            "discover",
            "-s",
            suite,
            "-t",
            ".",
            expect=r"Ran [1-9]\d* tests?",
        )
    run(PY, "cli.py", "check-lean", "--audit", expect="Axiom audit:")
    run(
        "go",
        "test",
        "-count=1",
        "-tags",
        "with_gvisor",
        "./...",
        cwd=client / "capture",
        expect=r"(?m)^ok\s",
    )
    rust = r"test result: ok\. [1-9]\d* passed"
    run("cargo", "test", "--locked", cwd=client / "windows-selector-pipe", expect=rust)
    base = run(
        "cargo",
        "test",
        "--locked",
        cwd=client,
        expect="public_contract_allows_valid_flow_and_rejects_illegal_operations ... ok",
    )
    skipped = set(re.findall(r"^test (.+?) \.\.\. ignored", base, re.M))
    observer = "v1::policy::formal::observe"
    if observer not in skipped:
        raise Invalid("Formal observer not discovered")
    fixtures = tmp / "fixtures"
    fixtures.mkdir()
    env.update(
        V1_TEST_TLS=str(tmp),
        V1_PUBLISHER_FIXTURES=str(fixtures),
        V1_VM_FIXTURE=str(tmp / "vm"),
    )
    tls(tmp)
    run(
        PY,
        "-m",
        "unittest",
        "server.tests.integration.test_v1.V1Tests.test_exchange_and_restore",
        extra={"V1_EXPORT_FIXTURES": str(fixtures)},
        expect="Ran 1 test",
    )
    args = ["--state", env["V1_VM_FIXTURE"], "--core", env["SING_BOX"]]
    run(PY, "client/tests/vm_fixture.py", "prepare", *args)
    run(PY, "client/tests/vm_fixture_smoke.py", *args, expect="PASS:")
    # Dedicated local fixtures share endpoints. Normal suites above remain parallel.
    extra = run(
        "cargo",
        "test",
        "--locked",
        "--lib",
        "--tests",
        "--",
        "--ignored",
        "--skip",
        observer,
        "--test-threads=1",
        cwd=client,
        expect=rust,
    )
    if skipped - {observer} != set(re.findall(r"^test (.+?) \.\.\. ", extra, re.M)):
        raise Invalid("Ignored test inventory differs from the fixture run")
    formal = (PY, "tests/formal/run.py", "--seed", "1616")
    run(
        *formal,
        "--count",
        "128",
        "--save",
        tmp / "proofs",
        expect=r"conforming=128, rejected controls=[1-9]",
    )
    run(
        PY,
        "tests/formal/run.py",
        "--replay",
        tmp / "proofs/samples.jsonl",
        expect="revalidated: 128",
    )
    run(PY, "tests/formal/observation/run.py", expect=r"PASS F2 \(live\)")
    probes = tmp / "depth"
    run(
        *formal,
        "--depth",
        "--count",
        "4",
        "--save",
        probes,
        expect=r"chains=8, failures=0",
    )
    rows = [
        json.loads(line) for line in (probes / "samples.jsonl").read_text().splitlines()
    ]
    if not depth_samples_valid(rows):
        raise Invalid(
            "Windows 32-group guardrail probe mismatch: expected 31/32 resolved and 33/44 rejected at load."
        )
    run(
        "cargo",
        "test",
        "--locked",
        "--bin",
        "interconn-iced-ui",
        cwd=client / "interconn-iced-ui",
        expect=rust,
    )


def verify(root):
    try:
        with tempfile.TemporaryDirectory(prefix="interconn-verify-") as folder:
            suites(root, Path(folder))
    except (Invalid, OSError, subprocess.CalledProcessError) as exc:
        print("Verification incomplete:", exc, file=sys.stderr)
        return 1
    print("Linux checks complete. Windows runtime not tested.")
    return 0
