import Lean
import Configuration
import Routing
import Rules
import Execution
import Selectors
import Observation
import Boundaries

/- Audit the public declarations of the directly imported IRM-1 modules, not Std
   or Lean itself. Include generated public theorems. A private lemma used in a
   public proof is still covered transitively by collectAxioms. -/
open Lean

run_cmd do
  let env ← getEnv
  let modules := env.header.imports.map (·.module) |>.filter (· != `Lean) |>.filter (· != `Init)
  let mut checked := 0
  for (name, info) in env.constants do
    let some idx := env.getModuleIdxFor? name | continue
    unless modules.contains env.header.moduleNames[idx.toNat]! do continue
    if name.isInternal || isPrivateName name then continue
    match info with
    | .axiomInfo _ => throwError "Unexpected axiom: {name}"
    | .thmInfo _ =>
      for dep in ← collectAxioms name do
        unless #[`propext, `Quot.sound].contains dep do
          throwError "{name} depends on unexpected axiom {dep}"
      checked := checked + 1
    | _ => pure ()
  if checked == 0 then throwError "No IRM-1 theorems were checked"
  logInfo m!"Axiom audit: {checked} public theorem declarations (including generated ones)."
