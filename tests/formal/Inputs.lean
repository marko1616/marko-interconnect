import Contracts

namespace Interconn.Check
open Configuration Routing Rules Execution Selectors Lean

-- Canonical synthetic alphabet: lowercase DNS, exact /32, ASCII process and path.
structure Atom where
  domains : List String
  suffixes : List String
  ips : List String
  names : List String
  paths : List String
  invert : Bool
  deriving FromJson, ToJson

def fieldOf (xs : List String) (p : String → Bool) : Option (String → Bool) :=
  if xs.isEmpty then none else some p

def atom (a : Atom) : Predicate where
  domain := fieldOf (a.domains ++ a.suffixes) fun s =>
    a.domains.contains s || a.suffixes.any (fun d => s == d || s.endsWith ("." ++ d))
  ip := fieldOf a.ips fun s => a.ips.contains (s ++ "/32")
  process := fieldOf a.names fun s => a.names.any (fun t => s.toLower == t.toLower)
  path := fieldOf a.paths fun s => a.paths.any (fun t => s.toLower == t.toLower)
  invert := a.invert

structure Row where
  key : String
  atoms : List Atom
  action : String
  dns : String
  mandatory : Bool
  deriving FromJson

def Row.body (r : Row) : Body :=
  ⟨(toJson r.atoms).compress, r.action, r.dns, r.mandatory⟩

structure Doc where
  rows : List Row
  fallback : String
  deriving FromJson

def Doc.config (d : Doc) : Config := ⟨d.rows.map fun r => (r.key,r.body), d.fallback⟩

def Doc.language (d : Doc) : Language := fun label =>
  ((d.rows.find? (fun r => r.body.test == label)).map (·.atoms.map atom)).getD []

structure Source extends Doc where
  refs : List String
  deriving FromJson

def Source.file (s : Source) : File where
  defs k := (s.rows.find? (·.key == k)).map Row.body
  policies k := if k == "policy" then some ⟨s.refs, s.fallback⟩ else none
  binding d v := if d == "test" && v == "canonical" then some "policy" else none

structure Readout where
  lo : Nat
  hi : Nat
  snapshot : Doc
  deriving FromJson

def spanOf (lo hi : Nat) : Except String Window :=
  if h : lo ≤ hi then .ok ⟨lo,hi,h⟩ else .error "CFG-A2: reversed window"

structure Race where
  lo : Nat
  hi : Nat
  left : Readout
  right : Readout
  post : Readout
  deriving FromJson

-- Both deliveries precede initial activation. Slots: initial, update, two
-- racing acquires, and a final acquire after both workers have joined.
def raceCheck (x y : Delivery) (r : Race) : Except String Unit := do
  let hx ← certify "CFG-A1: initial" (published x.source "test" "canonical" x.snapshot)
  let hy ← certify "CFG-A1: update" (published y.source "test" "canonical" y.snapshot)
  let w ← spanOf r.lo r.hi
  let a ← spanOf r.left.lo r.left.hi
  let b ← spanOf r.right.lo r.right.hi
  let z ← spanOf r.post.lo r.post.hi
  let h : History 5 := ⟨"test","canonical",[x,y],fun i =>
    if i.val = 0 then ⟨⟨0,1,by decide⟩,.activate x⟩
    else if i.val = 1 then ⟨w,.activate y⟩
    else if i.val = 2 then ⟨a,.acquire r.left.snapshot.config⟩
    else if i.val = 3 then ⟨b,.acquire r.right.snapshot.config⟩
    else ⟨z,.acquire r.post.snapshot.config⟩⟩
  let anchor : Anchored published h := by
    constructor
    · simpa [h] using And.intro hx.down hy.down
    · intro i d
      simp only [h]
      repeat'
        first | split | (simp; done) | (simp; rintro rfl; simp)
  let candidates := [[0,1,2,3,4],[0,1,3,2,4],[0,2,1,3,4],
                     [0,2,3,1,4],[0,3,1,2,4],[0,3,2,1,4]]
  let _ ← linearize h anchor (candidates.map fun xs i => xs.getD i.val 0)
  pure ()

structure Group where
  key : String
  members : List String
  point : String
  rank : Nat
  deriving FromJson

structure Diagram where
  nodes : List String
  groups : List Group
  deriving FromJson

def lookup (d : Diagram) (k : String) : Group :=
  (d.groups.find? (·.key == k)).getD ⟨"",[],"",0⟩

-- "@" denotes an edge; node IDs are lowercase hex.
def member (s : String) : Member :=
  if s.startsWith "@" then .group (s.drop 1) else .node s

def graph (d : Diagram) : Except String Graph := do
  let keys := d.groups.map Group.key
  let ms := fun k => (lookup d k).members.map member
  let rank := fun k => (lookup d k).rank
  let pt := fun k => member (lookup d k).point
  let _ ← certify "F1: duplicate keys" keys.Nodup
  let points ← certify "F1: default" (∀ k ∈ keys, pt k ∈ ms k)
  let ok : String → Member → Prop := fun k m => match m with
    | .node n => n ∈ d.nodes
    | .group j => j ∈ keys ∧ rank j < rank k
  let dec : ∀ k m, Decidable (ok k m) := by
    intro k m; cases m <;> unfold ok <;> infer_instance
  let closed ← certify "F1: unknown member or non-descending edge"
    (∀ k ∈ keys, ∀ m ∈ ms k, ok k m)
  return {
    keys := keys, nodes := d.nodes, members := ms, rank := rank
    point := fun k => ⟨pt k.val, points.down _ k.property⟩
    known := fun k hk n hn => closed.down k hk (.node n) hn
    down := fun k hk j hj => closed.down k hk (.group j) hj }

abbrev Table := List (String × String)
def raw (xs : Table) : Raw := fun k => (xs.lookup k).map member

def selectors (g : Graph) (manual actual result : Table) : Except String Unit := do
  let e := eps (replay g (raw manual))
  for table in [actual,result] do
    let _ ← certify "F1: duplicate output keys" (table.map Prod.fst).Nodup
    let _ ← certify "F1: extra key" (∀ k ∈ table.map Prod.fst, k ∈ g.keys)
  let _ ← certify "F1: replay" (∀ k ∈ g.keys, raw actual k = trim g (raw manual) k)
  let f := fun k => (result.lookup k).getD ""
  let present ← certify "F1: incomplete table or unknown node"
    (∀ k ∈ g.keys, (result.lookup k).isSome = true ∧ f k ∈ g.nodes)
  let a ← answers e (fun k => ⟨f k.val,(present.down _ k.property).2⟩)
  let _ ← certify "F1: over budget" (∀ k ∈ g.keys.attach, height g k < 32)
  -- Only the local equation is checked; correctness follows from uniqueness.
  let _ : a.val = eval e := sound e a
  pure ()
end Interconn.Check
