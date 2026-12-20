"""The proof check must use only this run's outputs and propagate failures."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from management.lean_check import MODULES, check_lean
from management.paths import ROOT
from server.contracts import Invalid


class LeanCheckTests(unittest.TestCase):
    def setUp(self):
        self.run = Mock(return_value=Mock(stdout="Lean (version 4.19.0, test)"))

    def test_order_isolation_and_optional_audit(self):
        with patch.dict(os.environ, LEAN_PATH="stale"):
            check_lean(ROOT, sys.executable, audit=True, run=self.run)
            self.assertEqual(os.environ["LEAN_PATH"], "stale")
        version, *builds, audit = self.run.call_args_list
        self.assertEqual(version.args[0][-1], "--version")
        self.assertEqual([c.args[0][-1] for c in builds],
                         ["Configuration.lean", "Routing.lean", "Rules.lean", "Execution.lean", "Selectors.lean", "Observation.lean", "Boundaries.lean"])
        self.assertEqual(Path(audit.args[0][-1]), ROOT / "scripts/CheckIRM.lean")
        tmp = Path(audit.kwargs["env"]["LEAN_PATH"])
        self.assertNotEqual(str(tmp), "stale")
        self.assertFalse(tmp.exists())
        for name, call in zip(MODULES, builds, strict=True):
            self.assertEqual(call.kwargs["cwd"], ROOT / "docs/modules")
            self.assertEqual(call.kwargs["env"]["LEAN_PATH"], str(tmp))
            self.assertTrue(call.kwargs["check"])
            self.assertEqual(call.args[0][1:4],
                             ["-DwarningAsError=true", "-o", str(tmp / f"{name}.olean")])

    def test_audit_imports_every_contract_directly(self):
        # CheckIRM inspects direct imports only, not their transitive dependencies.
        lines = (ROOT / "scripts/CheckIRM.lean").read_text(encoding="utf8").splitlines()
        self.assertEqual({line.removeprefix("import ") for line in lines
                          if line.startswith("import ")}, {"Lean", *MODULES})
        self.assertEqual({p.stem for p in (ROOT / "docs/modules").glob("*.lean")}, set(MODULES))

    def test_failure_stops_before_dependants_and_cleans_up(self):
        self.run.side_effect = [self.run.return_value, subprocess.CalledProcessError(1, "lean")]
        with self.assertRaises(subprocess.CalledProcessError):
            check_lean(ROOT, sys.executable, audit=True, run=self.run)
        self.assertEqual(self.run.call_count, 2)
        self.assertFalse(Path(self.run.call_args.kwargs["env"]["LEAN_PATH"]).exists())

    def test_old_compiler_and_missing_source(self):
        self.run.return_value.stdout = "Lean (version 3.51.1)"
        with self.assertRaisesRegex(Invalid, "Expected Lean 4"):
            check_lean(ROOT, sys.executable, run=self.run)
        with tempfile.TemporaryDirectory() as root, self.assertRaisesRegex(Invalid, "Configuration"):
            check_lean(root, sys.executable, run=self.run)

    def test_missing_executable(self):
        with patch("management.lean_check.shutil.which", return_value=None):
            with self.assertRaisesRegex(Invalid, "--lean"):
                check_lean(ROOT, "absent", run=self.run)
        self.run.assert_not_called()
