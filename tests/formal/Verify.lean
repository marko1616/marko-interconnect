import Inputs
namespace Interconn.Check
open Configuration Routing Rules Execution Selectors Lean

structure Record where
  kind : String
  source : Option Nat
  slot : Nat := 0
  resolve : Bool := false
  via : String := ""
  name : String := ""
  qtype : Nat := 0
  endpoint : String := ""
  ip : String := ""
  port : Nat := 0
  deriving FromJson

structure Sample where
  oldSource : Source
  newSource : Source
  before : Doc
  after : Doc
  race : Race
  diagram : Diagram
  manual : Table
  selected : Table
  answers : Table
  process : Option String
  path : Option String
  domain : Option String
  ip : Option String
  port : Nat
  hits : List Bool
  trace : List Record
  route : String
  deriving FromJson

def transport (via : String) : Path :=
  if via == "direct" then .direct else .node via

def policy (d : Doc) (g : Graph) : Policy where
  language := d.language
  target s := if s == "reject" then .reject else if s == "direct" then .direct else .group s
  leaves _ i := leaves g (decode tagged i) 32
  channels _ mode p :=
    if mode == some "bootstrap" || p == .direct then
      [⟨"https://192.0.2.1:443/dns-query", .direct⟩]
    else [⟨"https://192.0.2.2:443/dns-query", p⟩]

-- In this transport fixture each successful A exchange returns the same TEST-NET IP.
-- Authorize the dial only after that response, never by inspecting the dial target.
def reply := "203.0.113.9"

def checkRound (s : Sample) (p : Policy) (f : Frame s.after.config)
    (first : Record) (issues : List Record) : Except String Unit := do
  let c := s.after.config
  let i : Slot c ← if h : first.slot < c.rows.length + 1 then pure ⟨first.slot,h⟩
                    else throw "RT: unknown slot"
  let _ ← certify "RT: not a minimum" (Minimum (live (ordinary p.language c f.observation)) i)
  let _ ← certify "RR: invalid decision" (Correct p.language (standard c) f.observation (some i))
  let mut steps := [Step.commit i]
  let mut address := f.observation.ip
  let questions := f.observation.domain.toList.map fun name => Query.mk name "1"
  for x in issues do
    let subject := Subject.mk questions (address.toList.map (·,s.port))
    let src : Origin c ← match x.source with
      | none => pure .fallthrough
      | some j => if hj : j < c.rows.length + 1 then pure (.action ⟨j,hj⟩)
                  else throw "EX: unknown origin"
    unless first.resolve == x.source.isNone do throw "EX: wrong branch"
    match x.kind with
    | "dns" =>
      let effect := Effect.dns ⟨x.name,toString x.qtype⟩ ⟨x.endpoint,transport x.via⟩
      steps := .issue subject src effect :: steps
      address := some reply
    | "dial" =>
      steps := .issue subject src (.dial x.ip x.port (transport x.via)) :: steps
    | _ => throw "trace: unsupported event"
  let _ ← certify "EX: unlicensed issue" (Execution.Contracts p (standard c) ⟨f,steps.reverse⟩)
  if first.resolve then
    unless issues.any (·.kind == "dns") do throw "trace: missing classification"
  else
    let allowed := paths p f i
    if s.route == "reject" then
      unless allowed.isEmpty do throw "EX: unexpected Reject"
    else
      let _ ← certify "EX: wrong planned route" (transport s.route ∈ allowed)
      unless issues.any (·.kind == "dial") do throw "trace: missing dial"

def verify (s : Sample) : Except String Unit := do
  raceCheck ⟨s.oldSource.file,s.before.config,0⟩ ⟨s.newSource.file,s.after.config,0⟩ s.race
  let g ← graph s.diagram
  selectors g s.manual s.selected s.answers
  let p := policy s.after g
  let o : Observation := ⟨s.process,s.path,s.domain,s.ip⟩
  let obsHits := s.after.rows.map fun row => (p.language row.body.test).any (test · o)
  let _ ← certify "RR: predicate mismatch" (s.hits = obsHits)
  let intent := encode tagged (replay g (raw s.manual))
  let first :: rest := s.trace | throw "trace: empty"
  unless first.kind == "commit" do throw "EX: issue before commit"
  let issues := rest.takeWhile (·.kind != "commit")
  checkRound s p ⟨o,intent⟩ first issues
  match rest.drop issues.length with
  | [] => if first.resolve then throw "trace: missing reclassification"
  | second :: tail =>
    unless first.resolve && !second.resolve && o.ip.isNone && second.kind == "commit" do
      throw "trace: unexpected second round"
    checkRound s p ⟨{o with ip := some reply},intent⟩ second tail
structure DepthProbe where
  chain : Diagram
  root : String
  result : Option String
  deriving FromJson

-- The runtime obligation is separate from the proposed loader invariant.
def depth (d : DepthProbe) : Except String Unit := do
  let g ← graph d.chain
  let k : Key g ← if h : d.root ∈ g.keys then pure ⟨d.root,h⟩ else throw "unknown root"
  match d.result with
  | none => unless height g k ≥ 32 do throw "F1: rejected bounded chain"
  | some result =>
    let paths := leaves g (fun _ => none) 32 d.root
    if result == "reject" then
      unless paths.isEmpty do throw "F1: unjustified runtime Reject"
    else
      let _ ← certify "F1: illegal runtime node" (Path.node result ∈ paths)
    let bound ← certify "F1: loaded over-budget chain" (height g k < 32)
    let _ : ∀ e : Eff g, walk e 32 k ≠ none := (height_iff 32 k).mpr bound.down
    pure ()
end Interconn.Check
