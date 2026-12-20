"""Build IRM-1 and one checker suite in an isolated directory, then audit both."""

import os
from pathlib import Path
import subprocess

from management.lean_check import MODULES

ROOT = Path(__file__).resolve().parents[2]


def compile_lean(tmp, suite="tests/formal", checks=("Contracts", "Inputs", "Verify")):
    env = dict(os.environ, LEAN_PATH=str(tmp))
    lean = os.environ.get("LEAN", "lean")
    imports = []
    for folder, names in [
        ("docs/modules", MODULES),
        (suite, checks),
    ]:
        for name in names:
            subprocess.run(
                [
                    lean,
                    "-DwarningAsError=true",
                    "-R",
                    folder,
                    "-o",
                    tmp / f"{name}.olean",
                    f"{folder}/{name}.lean",
                ],
                cwd=ROOT,
                check=True,
                env=env,
            )
            if folder == suite:
                imports.append(f"import {name}\n")
    audit = tmp / "Audit.lean"
    audit.write_text(
        "".join(imports) + (ROOT / "scripts/CheckIRM.lean").read_text(encoding="utf8"),
        encoding="utf8",
    )
    subprocess.run(
        [lean, "-DwarningAsError=true", audit], cwd=ROOT, check=True, env=env
    )
    return env
