"""Check IRM-1 from source, without installing tools or using old project oleans."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from server.contracts import Invalid

MODULES = ("Configuration", "Routing", "Rules", "Execution", "Selectors", "Observation", "Boundaries")


def check_lean(root, lean="lean", audit=False, run=subprocess.run):
    root = Path(root).resolve()
    src = root / "docs/modules"
    checker = root / "scripts/CheckIRM.lean"
    sources = [src / f"{m}.lean" for m in MODULES]
    if audit:
        sources.append(checker)
    for path in sources:
        if not path.is_file():
            raise Invalid(f"Missing Lean source: {path.relative_to(root)}")

    executable = shutil.which(lean)
    if not executable:
        raise Invalid(f"Cannot find {lean!r}. Install Lean 4.19.0 or pass --lean /path/to/lean.")
    # Keep the basename of elan's lean proxy; resolving its symlink changes argv[0].
    executable = os.path.abspath(executable)
    with tempfile.TemporaryDirectory(prefix="irm1-lean-") as tmp:
        env = dict(os.environ, LEAN_PATH=tmp)
        version = run([executable, "--version"], cwd=src, env=env, check=True,
                      stdout=subprocess.PIPE, text=True).stdout.strip()
        if not version.startswith("Lean (version 4."):
            raise Invalid(f"Expected Lean 4 (tested with 4.19.0), got: {version}")
        print(version, flush=True)
        command = [executable, "-DwarningAsError=true"]
        for module in MODULES:
            print(f"Checking {module}.lean", flush=True)
            run([*command, "-o", str(Path(tmp) / f"{module}.olean"), f"{module}.lean"],
                cwd=src, env=env, check=True)
        if audit:
            print("Checking IRM-1 axiom dependencies", flush=True)
            run([*command, str(checker)], cwd=src, env=env, check=True)
    return f"Lean check passed: {len(MODULES)} modules" + (" and axiom audit." if audit else ".")
