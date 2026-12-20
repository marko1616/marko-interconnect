import Observation

/-! Contract Boundaries & Underspecified Behavior.
    固定輸入後才比較證據。此處量化的是既有契約允許的結果或軌跡，
    不是已部署的程式，亦不宣告能將局部見證擴張成全端實現。 -/
namespace Interconn.Boundaries
open Interconn.Configuration Interconn.Routing Interconn.Rules Interconn.Execution

/-- CB-D1 固定配置、輸入與假設已封入 accepts。不同觀察問題可有不同邊界。 -/
def OpenAt {α : Type} (accepts question : α → Prop) : Prop :=
  (∃ y, accepts y ∧ question y) ∧ (∃ z, accepts z ∧ ¬ question z)

/-- CB-D2 只有可實現的前提才稱作決定。 -/
def FixedAt {α : Type} (accepts question : α → Prop) : Prop :=
  (∃ y, accepts y) ∧ ∀ y z, accepts y → accepts z → (question y ↔ question z)

variable {α : Type} {A B Q : α → Prop}

/-- CB-T1 兩個判準互斥；空域兩者皆非。 -/
theorem excludes (h : OpenAt A Q) : ¬ FixedAt A Q := by
  obtain ⟨⟨y,hy,q⟩,z,hz,nq⟩ := h
  exact fun f => nq ((f.2 y z hy hz).mp q)

theorem empty (h : ¬ ∃ y, A y) : ¬ OpenAt A Q ∧ ¬ FixedAt A Q :=
  ⟨fun o => h (let ⟨y,hy,_⟩ := o.1; ⟨y,hy⟩), fun f => h f.1⟩

/-- CB-T2 較強契約的反例可下推；反向必須重驗兩個見證。 -/
theorem weaken (sub : ∀ x, B x → A x) (h : OpenAt B Q) : OpenAt A Q := by
  obtain ⟨⟨y,hy,q⟩,z,hz,nq⟩ := h
  exact ⟨⟨y,sub y hy,q⟩,z,sub z hz,nq⟩

/-- CB-T2 收緊契約不會使已決定的問題分叉，但須另外提供非空見證。 -/
theorem restrict (sub : ∀ x, B x → A x) (liveB : ∃ x, B x)
    (h : FixedAt A Q) : FixedAt B Q :=
  ⟨liveB,fun y z hy hz => h.2 y z (sub y hy) (sub z hz)⟩

/-- CB-T3 RR-A 並不保證一定成功，但不能有兩個不同的成功勝者。 -/
theorem availability {c : Config} (lang : Language) (m : Model c)
    (o : Observation) (laws : Laws m) :
    OpenAt (Correct lang m o) (· ≠ none) ∧
    ∀ q : Slot c → Prop, FixedAt (fun i => Correct lang m o (some i)) q := by
  obtain ⟨i,hi⟩ := possible lang o laws
  refine ⟨⟨⟨some i,hi,by simp⟩,none,explicit_failure lang m o,by simp⟩,?_⟩
  intro q
  refine ⟨⟨i,hi⟩,fun j k hj hk => ?_⟩
  rw [same_success laws laws hj hk]

section DNS
open Interconn.Configuration.Example Interconn.Rules.Check Interconn.Execution.Check

/-- CB-D3 固定同一個勝者與 DNS 問題。每個單位都是真正的發起，
    不算本地計算，也不把快取命中當作上游查詢。 -/
def beforeDial (n : Nat) : List (Step toy) :=
  List.replicate n (.issue subj (.action a) readDNS) ++
    [.issue subj (.action a) (.dial "203.0.113.8" 443 (.node "S1"))]

def allowedCount (n : Nat) : Prop :=
  Execution.Contracts policy (standard toy) ⟨warm,.commit a :: beforeDial n⟩

/-- CB-T4 在授權條件不變時，EX-A 不限制同一問題的發起次數。 -/
theorem anyCount (n : Nat) : allowedCount n := by
  have one : Admits policy (standard toy) warm none
      [.commit a,.issue subj (.action a) readDNS] := joint
  simp only [Admits] at one
  unfold allowedCount Execution.Contracts
  simp only [Admits]
  refine ⟨one.1,one.2.1,?_⟩
  induction n with
  | zero => exact ⟨⟨rfl,List.mem_cons_self,a,rfl,List.mem_cons_self⟩,trivial⟩
  | succ n ih =>
    rw [beforeDial,List.replicate_succ,List.cons_append,Admits]
    exact ⟨one.2.2.1,ih⟩

/-- CB-T5 暴露與重試預算都未由本輪授權決定。未授權的直連替換則違規。 -/
theorem dnsBoundary (limit : Nat) :
    OpenAt allowedCount (fun n => 0 < n) ∧
    OpenAt allowedCount (fun n => limit < n) ∧
    ¬ Execution.Contracts policy (standard toy) ⟨warm,[.commit a,.issue subj (.action a) directDNS]⟩ :=
  ⟨⟨⟨1,anyCount 1,by decide⟩,0,anyCount 0,Nat.lt_irrefl _⟩,
   ⟨⟨limit+1,anyCount _,Nat.lt_succ_self _⟩,limit,anyCount _,Nat.lt_irrefl _⟩,
   wrong_channel⟩
end DNS

/-- CB-T6 同一觀測輸入的失表停止不是自由度。 -/
theorem lostFixed (x : Obs.Input) (c : Config) (i : Intent)
    (y : Obs.IRM.Certified x) :
    FixedAt (fun _ : Obs.IRM.Certified x => True)
      (fun v => Obs.IRM.bind x c i v = none) :=
  ⟨⟨y,trivial⟩,fun u v _ _ =>
    (Obs.IRM.stop_iff x c i u).trans (Obs.IRM.stop_iff x c i v).symm⟩

section Cutover
open Interconn.Configuration.Example Interconn.Configuration.Check
open Interconn.Execution.Check

/-- CB-D4 固定一個已知真 IP 的請求、來源規則、兩次交付與兩次讀的窗口。
    只把首讀的返回值與依它發起的業務撥號當作待判定量；次讀固定為新版。
    這是已給 RR 觀測的 CFG × RR × EX 切片，不從出口猜配置。 -/
def ipFrame (c : Config) : Frame c := ⟨{ip := some "203.0.113.8"},fun _ => none⟩

def dials (c : Config) (via : Path) : Prop :=
  ∃ i : Slot c, Execution.Contracts policy (standard c)
    ⟨ipFrame c,[.commit i,.issue ⟨[],[("203.0.113.8",443)]⟩ (.action i)
      (.dial "203.0.113.8" 443 via)]⟩

def during (via : Path) : Prop :=
  ∃ c, Linearizable good (overlap c swapped) ∧ dials c via

private theorem newFirst : Linearizable good (overlap swapped swapped) := by
  refine ⟨⟨Configuration.Check.joint.2.1.1,?_⟩,Fin.val,?_,?_⟩
  · intro i d
    match i with
    | ⟨0,_⟩ | ⟨1,_⟩ | ⟨2,_⟩ | ⟨3,_⟩ => simp [overlap] <;> (rintro rfl; simp)
  · unfold Ordered; decide
  · intro r c rd
    match r with
    | ⟨0,_⟩ | ⟨1,_⟩ => contradiction
    | ⟨2,_⟩ | ⟨3,_⟩ =>
      have e : swapped = c := Option.some.inj rd
      subst c
      exact ⟨1,by simp only [Latest,Fin.val_mk]; decide,rfl⟩

private theorem finalWins (c : Config) (bound : c = toy ∨ c = swapped) :
    Correct policy.language (standard c) (ipFrame c).observation (some (last c)) := by
  refine (prefix_iff (standard_laws _)).mpr ⟨Or.inl rfl,?_⟩
  intro k lt
  rcases bound with rfl|rfl <;>
    (have h : k.val = 0 ∨ k.val = 1 := by change k.val < 2 at lt; omega
     rcases h with z|z
     · have eq : k = ⟨0,by decide⟩ := Slot.ext z
       subst k; rfl
     · have eq : k = ⟨1,by decide⟩ := Slot.ext z
       subst k; rfl)

/-- CB-T7 同樣的交付和操作窗口下，舊版直連與新版代理都能給出完整見證。
    把新版生效確認提前到讀開始以前，原來讀舊的見證即不合法。
    只要用的是新版，直連發起本身也違規。 -/
theorem cutover :
    Faithful good ∧ OpenAt during (· = .direct) ∧
    ¬ Linearizable good late ∧ ¬ dials swapped .direct := by
  refine ⟨Configuration.Check.joint.1,⟨⟨.direct,?_,rfl⟩,⟨.node "H1",?_,by decide⟩⟩,
    stale_rejected,?_⟩
  · exact ⟨toy,Configuration.Check.joint.2,last toy,rfl,finalWins toy (.inl rfl),
      ⟨rfl,List.mem_cons_self,_,rfl,List.mem_cons_self⟩,trivial⟩
  · exact ⟨swapped,newFirst,last swapped,rfl,finalWins swapped (.inr rfl),
      ⟨rfl,List.mem_cons_self,_,rfl,List.mem_cons_self⟩,trivial⟩
  · rintro ⟨i,ok⟩
    simp only [Execution.Contracts,Admits] at ok
    have eq := same_success (standard_laws _) (standard_laws _) ok.2.1
      (finalWins swapped (.inr rfl))
    subst i
    have bad := obeys ok.2.2.1
    change Path.direct ∈ [Path.node "H1"] at bad
    simp at bad

end Cutover

end Interconn.Boundaries
