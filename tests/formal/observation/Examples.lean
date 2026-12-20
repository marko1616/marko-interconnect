import Observation
namespace Interconn.Obs.Origin
namespace Examples

private def ip : Input :=
  ⟨7, true, false, "192.0.2.4", false, none, some "old.test",
   ["a.test", "b.test"], some ⟨7, true, "s.test"⟩, some ⟨7, true, "app", none⟩,
   [("s.test","192.0.2.5")], false, none⟩
private def hit : View :=
  ⟨some "app", none, some "s.test", some "192.0.2.4", some "192.0.2.4"⟩
private def ech := {ip with sniff := none, proc := none}
private def bare := {hit with domain := none, process := none}
private def lost := {ip with inPool := true, mapped := none}
private def newMap := {lost with mapped := some "new.test", tun := false, hosts := [("other.test","192.0.2.6"), ("new.test","192.0.2.8"), ("new.test","192.0.2.9")]}
private def mappedView : View := ⟨none, none, some "new.test", some "192.0.2.8", none⟩
private def domain := {newMap with named := true, target := "d.test", reply := some ⟨7, true, "192.0.2.10"⟩}
private def early : View := ⟨none, none, some "d.test", none, some "192.0.2.10"⟩
private def later := {early with ip := early.dial}
private def second := {domain with second := true}
private def full := {ip with proc := some ⟨7, true, "app", some "/app"⟩}

private def positives : List Bool := [
  check ip (some hit),
  check ip (some {hit with dial := none}),
  check ech (some bare),
  check {ech with history := ech.history.reverse} (some bare),
  check {ip with sniff := some ⟨8, true, "s.test"⟩} (some {hit with domain := none}),
  check {ip with proc := some ⟨7, false, "app", none⟩} (some {hit with process := none}),
  check full (some {hit with path := some "/app"}),
  check lost none,
  check newMap (some mappedView),
  check domain (some early),
  check domain (some {early with dial := none}),
  check domain (some {early with dial := some "192.0.2.11"}),
  check second (some later),
  check {second with reply := some ⟨7, false, "192.0.2.10"⟩} (some early)]
private def negatives : List Bool := [
  check ip none,
  check ip (some {hit with dial := some "192.0.2.5"}),
  check ip (some {hit with ip := some "192.0.2.5", dial := some "192.0.2.5"}),
  check ip (some {hit with domain := none}),
  check ip (some {hit with path := some "/app"}),
  check full (some hit),
  check ech (some {bare with domain := some "b.test"}),
  check {ip with sniff := some ⟨8, true, "s.test"⟩} (some hit),
  check {ip with sniff := some ⟨7, false, "s.test"⟩} (some hit),
  check {ip with proc := some ⟨8, true, "app", none⟩} (some hit),
  check {ip with proc := some ⟨7, false, "app", none⟩} (some hit),
  check lost (some hit),
  check newMap none,
  check newMap (some {mappedView with domain := some "old.test"}),
  check newMap (some {mappedView with ip := some "192.0.2.9"}),
  check newMap (some {mappedView with process := some "app"}),
  check domain (some later),
  check second (some early),
  check {second with reply := some ⟨8, true, "192.0.2.10"⟩} (some later),
  check {second with reply := some ⟨7, false, "192.0.2.10"⟩} (some later)]

#eval (positives.length, positives.count true, negatives.length, negatives.count false)
#guard positives.all id
#guard negatives.all (!·)
example : Valid ip (some hit) := sound (by decide)
example : ¬ Valid domain (some later) := fun h => absurd (complete h) (by decide)
end Examples
end Interconn.Obs.Origin

namespace Interconn.Obs.Examples
open Causal Causal.Two Causal.Two.Point

def v (s : String) : View := ⟨none,none,some s,some "I",some "I"⟩
example : Origin.Valid (left "I" "a") (some (v "a")) ∧
    Origin.Valid (right "I" "b") (some (v "b")) :=
  ⟨Origin.sound (by decide),Origin.sound (by decide)⟩

theorem rejectSwapped (ip a b : String) (diff : a ≠ b) {v w : View}
    (ok : Origin.Valid (left ip a) (some v)) (ok' : Origin.Valid (right ip b) (some w)) :
    ¬ Origin.Valid (left ip a) (some w) ∧ ¬ Origin.Valid (right ip b) (some v) := by
  obtain ⟨fa,fb,_⟩ := independent ip a b ok ok'
  constructor
  · intro wrong
    exact diff (Option.some.inj ((independent ip a b wrong ok').1.symm.trans fb))
  · intro wrong
    exact diff (Option.some.inj (fa.symm.trans (independent ip a b ok wrong).2.1))

example : interleaved sendB < interleaved readA ∧
    pair.hb sendB readA = false ∧
    Origin.check (replay pair (base 1 "I") (atRead readA sendB 1 "b") interleaved)
      (some (v "b")) = false := by decide

def cdn := {base 1 "I" with history := ["a","b"]}
example : ∀ read : Input → String, ¬ ∀ w, Worlds.CDN w →
    read (Worlds.rich w) = w.intent :=
  (Worlds.cdn_ambiguous cdn "a" "b" (by decide) rfl rfl rfl rfl (by decide) (by decide)).2

def remap := {base 1 "F" with inPool := true, mapped := some "now"}
example : ∀ read : Input → String, ¬ ∀ w, Worlds.Stale w →
    read (Worlds.rich w) = w.intent :=
  (Worlds.stale_ambiguous remap "a" "b" (by decide) rfl (by decide) (by decide) (.inl rfl)).2

example : (Worlds.cut Joint.hint = Worlds.cut Joint.explicitTarget) ∧
    ¬ Origin.Grant Joint.hint .resolve "s.test" :=
  ⟨rfl, Joint.differentUses.2.2.2.1⟩

example : Origin.Valid (base 1 "I") (some ⟨none,none,none,some "I",none⟩) :=
  Origin.sound (by decide)
end Interconn.Obs.Examples
