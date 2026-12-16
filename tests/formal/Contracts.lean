import Selectors
import Lean.Data.Json

/- Executable introductions for existing IRM propositions. Only finite witnesses are
   searched. A failed search is not itself a proof of non-linearizability. -/
namespace Interconn.Check
open Configuration Routing Rules Execution Selectors

def certify (label : String) (p : Prop) [Decidable p] : Except String (PLift p) :=
  if h : p then .ok ⟨h⟩ else .error label

deriving instance DecidableEq for Body, Config

instance (c : Config) : Decidable (Valid c) := by unfold Valid; infer_instance

-- CFG-A1. Solve the two existential variables only by following the original binding.
instance (f : File) (d v : String) (c : Config) : Decidable (Bound f d v c) := by
  unfold Bound
  cases f.binding d v with
  | none => exact isFalse (by simp)
  | some k =>
    refine @decidable_of_iff _ (∃ p, f.policies k = some p ∧
      c.rows.map Prod.fst = p.refs ∧ c.fallback = p.fallback ∧
      ∀ row ∈ c.rows, f.defs row.1 = some row.2) (by simp) ?_
    cases f.policies k with
    | none => exact isFalse (by simp)
    | some p =>
      refine decidable_of_iff (c.rows.map Prod.fst = p.refs ∧ c.fallback = p.fallback ∧
        ∀ row ∈ c.rows, f.defs row.1 = some row.2) (by simp)

def published : Publishes := fun f d v c => Bound f d v c ∧ Valid c

instance (f : File) (d v : String) (c : Config) : Decidable (published f d v c) := by
  unfold published; infer_instance

variable {n : Nat} (h : History n) (rank : Fin n → Nat)

instance : Decidable (Ordered h rank) := by unfold Ordered; infer_instance
instance (w r : Fin n) : Decidable (Latest h rank w r) := by unfold Latest; infer_instance

local instance (p : Fin n → Prop) [DecidablePred p] : Decidable (∃ i, p i) :=
  decidable_of_iff (∃ i ∈ List.finRange n, p i) (by simp [List.finRange, List.mem_ofFn])

instance : Decidable (ReadsFrom h rank) := by
  refine @decidable_of_iff _ (∀ r, ∀ c ∈ (h.event r).read.toList,
    ∃ w, Latest h rank w r ∧ (h.event w).written = some c) ?_ (by infer_instance)
  simp [ReadsFrom]

def linearize (anchor : Anchored published h) (candidates : List (Fin n → Nat)) :
    Except String (PLift (Linearizable published h)) := do
  let proof ← certify "CFG-A2: no common order in witness search"
    (∃ r ∈ candidates, Ordered h r ∧ ReadsFrom h r)
  return ⟨anchor, by
    obtain ⟨r, _, hr⟩ := proof.down
    exact ⟨r, hr⟩⟩

-- RR-A and RT: do not prescribe the comparison algorithm used by the consumer.
variable {c : Config}
instance (s : List (Slot c)) (i : Slot c) : Decidable (Minimum s i) := by
  unfold Minimum; infer_instance

instance (lang : Language) (obs : Observation) (i : Slot c) :
    Decidable (Correct lang (standard c) obs (some i)) :=
  decidable_of_iff (Minimum (live (ordinary lang c obs)) i)
    (by simp [Correct, standard])

-- EX-A. Discharge the witness in Justified from the prefix, never from a later step.
instance (p : Policy) (f : Frame c) (i : Slot c) (e : Effect) :
    Decidable (Grants p f i e) := by cases e <;> unfold Grants <;> infer_instance

instance (p : Policy) (f : Frame c) (out : Option (Slot c)) (s : Subject)
    (src : Origin c) (e : Effect) : Decidable (Justified p f out s src e) := by
  cases out with
  | none => exact isFalse no_decision
  | some i =>
    refine @decidable_of_iff _ (Owns (some i) src e ∧ SameSubject f.observation s e ∧
      Grants p f i e) (by simp [Justified]) ?_
    cases src <;> cases e <;> simp [Owns, SameSubject] <;> infer_instance

def admitsDec (p : Policy) (f : Frame c) (out : Option (Slot c)) (xs : List (Step c)) :
    Decidable (Admits p (standard c) f out xs) :=
  match xs with
  | [] => isTrue (by simp [Admits])
  | .pureDone _ :: tail => by rw [Admits]; exact admitsDec p f out tail
  | .commit i :: tail => by
    rw [Admits]
    letI := admitsDec p f (some i) tail
    infer_instance
  | .issue s src e :: tail => by
    rw [Admits]
    letI := admitsDec p f out tail
    infer_instance

instance (p : Policy) (r : Round c) : Decidable (Execution.Contracts p (standard c) r) :=
  admitsDec p r.frame none r.trace

-- SEL-T2: a certificate is the observed table itself plus its local equations.
def Answers {g : Graph} (e : Eff g) :=
  { f : Key g → Node g // ∀ k, f k = rhs e f k }

theorem sound {g : Graph} (e : Eff g) (a : Answers e) : a.val = eval e :=
  Selectors.unique e a.val a.property

def answers {g : Graph} (e : Eff g) (f : Key g → Node g) : Except String (Answers e) := do
  let proof ← certify "F1: local equation" (∀ k ∈ g.keys.attach, f k = rhs e f k)
  return ⟨f, fun k => proof.down k (List.mem_attach _ k)⟩

end Interconn.Check
