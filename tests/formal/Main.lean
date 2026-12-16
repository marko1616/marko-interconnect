import Verify

open Lean Interconn.Check

def main (args : List String) : IO Unit := do
  let [file] := args | throw (IO.userError "expected JSONL path")
  let lines ← IO.FS.lines file
  if lines.isEmpty then throw (IO.userError "empty input")
  for line in lines do
    let .ok json := Json.parse line | throw (IO.userError "invalid JSON")
    let decoded := if (json.getObjVal? "chain").isOk then depth <$> fromJson? json
                   else verify <$> fromJson? json
    match decoded with
    | .error e => throw (IO.userError s!"input: {e}")
    | .ok sample =>
      match sample with
      | .ok () => IO.println "ok"
      | .error e => IO.println e
