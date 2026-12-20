import Observation
open Lean Interconn.Obs
namespace ObservationCheck
/-- The payload comes from the probe, never from the proof. The other direction
    of the reflection lemma makes a rejected candidate an actual refutation. -/
def certify (P : Input → Out → Prop) (check : Input → Out → Bool)
    (sound : ∀ {x y}, check x y = true → P x y)
    (complete : ∀ {x y}, P x y → check x y = true) (x : Input) (y : Out) :
    {z : Out // P x z ∧ z = y} ⊕ PLift (¬ P x y) :=
  if h : check x y = true then .inl ⟨y, sound h, rfl⟩
  else .inr ⟨fun p => h (complete p)⟩

def accepted {A B : Type} : A ⊕ B → Bool
  | .inl _ => true
  | .inr _ => false

def decisions (x : Input) (y : Out) : List (String × Bool) :=
  [("OBS",accepted (certify Origin.Valid Origin.check Origin.sound Origin.complete x y))]

structure Row where
  id : String
  kind : String
  x : Input
  y : Out
  accept : Bool
  deriving FromJson, ToJson

def verify (line : String) : Except String (String × Nat) := do
  let raw ← Json.parse line
  let r : Row ← fromJson? raw
  -- Option fields must be explicitly present. Missing samples are not negative evidence.
  unless toJson r == raw do throw s!"{r.id}: incomplete or unrecognised wire data"
  let verdicts := decisions r.x r.y
  for (label, ok) in verdicts do
    unless ok == r.accept do throw s!"{r.id}: {label} returned {ok}, expected {r.accept}"
  if r.kind == "rust" then
    unless r.accept do throw s!"{r.id}: real candidates require acceptance"
    return (r.id, 0)
  else return (r.id, if r.accept then 1 else 2)

structure Pair where
  id : String
  ip : String
  a : String
  b : String
  first : View
  second : View
  deriving FromJson, ToJson

open Causal Causal.Two Causal.Two.Point
def checked (x : Input) (v : View) :=
  accepted (certify Origin.Valid Origin.check Origin.sound Origin.complete x (some v))

def twins (line : String) : Except String String := do
  let obj ← Json.parse line
  let p : Pair ← fromJson? obj
  unless toJson p == obj && p.a != p.b do throw "ambiguous twin stimulus"
  let ta := atRead readA sendA 1 p.a
  let tb := atRead readB sendB 2 p.b
  let xa := base 1 p.ip
  let xb := base 2 p.ip
  for s in [serial,interleaved] do
    let a := replay pair xa ta s
    let b := replay pair xb tb s
    unless checked a p.first && checked b p.second do throw s!"{p.id}: lost worker binding"
    if checked a p.second || checked b p.first then throw s!"{p.id}: swapped workers accepted"
  -- Each single-factor control has a matching positive control.
  let blank := {p.first with domain := none}
  for t in [atRead readA sendB 1 p.a,atRead readA sendA 2 p.a] do
    let cut := replay pair xa t interleaved
    unless checked cut blank && !(checked cut p.first) do throw s!"{p.id}: wrong tag or absent edge"
  return p.id

def testTwins (path : String) : IO Unit := do
  let mut ids : Std.HashSet String := {}
  for line in (← IO.FS.lines path) do
    match twins line with
    | .error e => throw (IO.userError e)
    | .ok id =>
      if ids.contains id then throw (IO.userError "duplicate pair")
      ids := ids.insert id
  unless ids.size == 16 do throw (IO.userError "paired batch incomplete")
  IO.println "2+2: 16 pairs, 32 Rust contexts; both schedules, swaps, missing-edge and wrong-owner controls passed"
end ObservationCheck

def main (args : List String) : IO Unit := do
  if let ["twins",p] := args then return ← ObservationCheck.testTwins p
  let [path] := args | throw (IO.userError "expected one JSONL path")
  let mut ids : Std.HashSet String := {}
  let mut raw := 0
  let mut alt := 0
  let mut neg := 0
  for line in (← IO.FS.lines path) do
    match ObservationCheck.verify line with
    | .error e => throw (IO.userError e)
    | .ok (id, code) =>
      if ids.contains id then throw (IO.userError "duplicate observation")
      ids := ids.insert id
      if code == 0 then raw := raw + 1
      else if code == 1 then alt := alt + 1
      else neg := neg + 1
  if raw == 0 || alt == 0 || neg == 0 then throw (IO.userError "missing batch")
  IO.println s!"OBS: Rust={raw}, accepted extra={alt}, rejected controls={neg}"
