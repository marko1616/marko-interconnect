"""Standard library only, isolated to this Linux checkout."""

import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import urllib.request
import venv

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "requirements-cli.lock"
VENV = ROOT / ".venv/interconn"
if base := os.environ.get("INTERCONN_PYTHON_ENVS"):
    # Multiple clean checkouts may share an instance, never across pins or ABIs.
    interpreter = os.fsencode(Path(sys.executable).resolve())
    key = hashlib.sha256(interpreter + b"\0" + LOCK.read_bytes()).hexdigest()
    VENV = Path(base).resolve() / key
PY = VENV / "bin/python"
PIP = "pip-25.3-py3-none-any.whl"
URL = (
    "https://files.pythonhosted.org/packages/44/3c/d717024885424591d5376220b5e836c2d5293ce2011523c9de23ff7bf068/"
    + PIP
)
DIGEST = "9655943313a94722b7774661c21049070f6bbb0a1516bf02f7c8d5d9201514cd"


def bootstrap():
    stamp = VENV / ".ready"
    digest = hashlib.sha256(LOCK.read_bytes()).hexdigest()
    if not PY.exists():
        venv.create(VENV, with_pip=False)
    check = "import sys; assert sys.prefix != sys.base_prefix; import rich,questionary,typer,jsonschema"
    if (
        stamp.exists()
        and stamp.read_text() == digest
        and subprocess.run([PY, "-I", "-c", check], capture_output=True).returncode == 0
    ):
        return
    subprocess.run(
        [PY, "-I", "-c", "import sys; assert sys.prefix != sys.base_prefix"], check=True
    )
    wheel = VENV / PIP
    if not wheel.exists() or hashlib.sha256(wheel.read_bytes()).hexdigest() != DIGEST:
        with urllib.request.urlopen(URL, timeout=90) as resp:
            data = resp.read(1778623)
        if len(data) != 1778622 or hashlib.sha256(data).hexdigest() != DIGEST:
            raise SystemExit(
                "pip checksum mismatch. Check the connection and run bash start.sh again."
            )
        wheel.write_bytes(data)
    # Bootstrap pip in memory, never write to the host interpreter.
    cmd = "import sys,runpy; sys.path.insert(0,sys.argv.pop(1)); runpy.run_module('pip',run_name='__main__')"
    subprocess.run(
        [
            PY,
            "-I",
            "-c",
            cmd,
            wheel,
            "--isolated",
            "--disable-pip-version-check",
            "install",
            "--only-binary=:all:",
            "--require-hashes",
            "-r",
            LOCK,
        ],
        check=True,
    )
    subprocess.run([PY, "-I", "-c", check], check=True)
    stamp.write_text(digest)


if __name__ == "__main__":
    os.umask(0o077)
    os.environ.pop("PYTHONHOME", None)
    os.environ.pop("PYTHONPATH", None)
    os.environ["PYTHONNOUSERSITE"] = "1"
    os.environ["PATH"] = str(PY.parent) + os.pathsep + os.environ["PATH"]
    try:
        VENV.mkdir(parents=True, exist_ok=True)
        with (VENV / ".setup.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            bootstrap()
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(
            f"CLI setup failed ({type(exc).__name__}); check Python 3.11+, network and file permissions, then retry bash start.sh."
        ) from None
    os.execv(PY, [str(PY), str(ROOT / "cli.py"), *sys.argv[1:]])
