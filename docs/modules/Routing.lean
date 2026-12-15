import Configuration

/-! Interconn · Routing.md. A single ordinary competition over configuration slots.
    No observation, DNS, network or classifier is assumed. -/
namespace Interconn.Routing
open Interconn.Configuration

/- RT-D1: semantic model. -/
/-- Each backend may postulate its own *semantic* comparison and permitted winners.
    RT-D1 固定同一份 c 和一輪普通競爭。prior 是端內語義優先關係，不是
    實際指令順序。win s i 表示候選 s 下語義上允許選中來源位置 i，不能用
    節點名或物理行號代替。s 可是假想子集；用於真實一輪時須獨立對照來源
    命中，不能以勝者倒填 s。逐點比較關係；未預設唯一性或全序。
    前置拒絕、重新求值時點與實撥不是 win。 -/
structure Model (c : Config) where
  prior : Slot c → Slot c → Prop
  win : List (Slot c) → Slot c → Prop

variable {c : Config}

/-- RT-D2 本輪命中列表加 Final。列表僅枚舉候選，重複與列舉順序不改變
    成員資格；合規模型的勝出關係對此不變是定理。未執行不等於未命中。 -/
def live {c : Config} (hits : List (Slot c)) := last c :: hits

/- RT-D3: names used in theorem statements. -/
/-- RT-D3 嚴格全序；只比較同一域內的元素。 -/
def StrictTotal (l : Slot c → Slot c → Prop) : Prop :=
  (∀ i, ¬ l i i) ∧ (∀ i j k, l i j → l j k → l i k) ∧
  ∀ i j, i ≠ j → l i j ∨ l j i

/-- RT-D3 候選中來源下標最早者；空列表沒有最早者。 -/
def Minimum (s : List (Slot c)) (i : Slot c) : Prop :=
  i ∈ s ∧ ∀ j ∈ s, i.val ≤ j.val
/-- 僅用於反模型，非另一個合規優先序。 -/
def Maximum (s : List (Slot c)) (i : Slot c) : Prop :=
  i ∈ s ∧ ∀ j ∈ s, j.val ≤ i.val

/-- RT-D3 一輪已標註的終止性命中投影。some i 對回來源命中，none 表示
    非競爭項，不可拿來隱去會影響結果的命中。這裡不驗證標註如何產生。 -/
def hits (r : List (Option (Slot c))) : List (Slot c) := live (r.filterMap id)

/- RT-A: exactly five module axioms. C uses CFG-D4; it is not CFG-A1. -/
def V (m : Model c) : Prop := ∀ {s i}, m.win s i → i ∈ s
def T (m : Model c) : Prop := ∀ s, s ≠ [] → ∃ i, m.win s i
def P (m : Model c) : Prop := ∀ i j, m.prior i j → ¬ m.win [i,j] j
def H (m : Model c) : Prop := ∀ {s t i}, m.win s i → t ⊆ s → i ∈ t → m.win t i
def C (m : Model c) : Prop := ∀ i j, pos i j → m.prior i j

/-- RT-A 五項均量化於固定 c；包括假想競爭，不只測已觀察到的流量。
    V 禁止圈外勝者，T 要求非空有解，P 約束二元，H 約束刪減，C 錨定來源。 -/
structure Laws (m : Model c) : Prop where
  valid : V m
  total : T m
  pair : P m
  shrink : H m
  source : C m

/- RT-T1: the existence proof only uses the live menu definition and T. -/
theorem final_present {c : Config} (s : List (Slot c)) : last c ∈ live s :=
  List.mem_cons_self

theorem live_exists {m : Model c} (cover : T m) (s : List (Slot c)) :
    ∃ i, m.win (live s) i :=
  cover _ (List.ne_nil_of_mem (final_present s))

/- RT-T2: the semantic order is exactly the source order. -/
/-- A strict total order is derived. In particular, P also covers a self-edge. -/
theorem exact_order {m : Model c} (h : Laws m) (i j : Slot c) :
    m.prior i j ↔ pos i j := by
  refine ⟨fun hij => ?_, h.source i j⟩
  apply Nat.lt_of_not_ge
  intro hn
  obtain ⟨w,hw⟩ := h.total [i,j] (by simp)
  have mem := h.valid hw
  simp only [List.mem_cons,List.not_mem_nil,or_false] at mem
  rcases mem with e | e <;> subst w
  · by_cases same : i = j
    · subst j; exact h.pair i i hij hw
    · have neq : i.val ≠ j.val := fun h => same (Slot.ext h)
      have lt : pos j i := Nat.lt_of_le_of_ne hn (Ne.symm neq)
      have sub : [j,i] ⊆ [i,j] := by
        intro k hk
        simp only [List.mem_cons,List.not_mem_nil,or_false] at hk ⊢
        exact hk.symm
      exact h.pair j i (h.source j i lt) (h.shrink hw sub (by simp))
  · exact h.pair i j hij hw

theorem strict_total {m : Model c} (h : Laws m) : StrictTotal (c := c) m.prior := by
  unfold StrictTotal
  simp only [exact_order h, pos]
  refine ⟨fun i => Nat.lt_irrefl i.val,fun _ _ _ => Nat.lt_trans,?_⟩
  intro i j ne
  have diff : i.val ≠ j.val := fun e => ne (Slot.ext e)
  omega

theorem cross_order {a b : Model c} (ha : Laws a) (hb : Laws b) (i j : Slot c) :
    a.prior i j ↔ b.prior i j := (exact_order ha i j).trans (exact_order hb i j).symm

/- RT-T3: characterize every permitted winner. -/
theorem minimal {m : Model c} (h : Laws m) {s i} (hi : m.win s i) :
    Minimum s i := by
  refine ⟨h.valid hi,fun j hj => Nat.le_of_not_lt (fun hji => ?_)⟩
  have sub : [j,i] ⊆ s := by
    intro a ha
    simp only [List.mem_cons,List.not_mem_nil,or_false] at ha
    rcases ha with rfl | rfl
    · exact hj
    · exact h.valid hi
  exact h.pair j i (h.source j i hji) (h.shrink hi sub (by simp))

theorem exact_winner {m : Model c} (h : Laws m) (s : List (Slot c)) (i : Slot c) :
    m.win s i ↔ Minimum s i := by
  refine ⟨minimal h,fun hi => ?_⟩
  obtain ⟨j,hj⟩ := h.total s (List.ne_nil_of_mem hi.1)
  have hmin := minimal h hj
  have eq : j = i := Slot.ext (Nat.le_antisymm (hmin.2 i hi.1) (hi.2 j hmin.1))
  exact eq ▸ hj

theorem live_winner {m : Model c} (h : Laws m) (s : List (Slot c)) :
    ∃ i, m.win (live s) i ∧ ∀ j, m.win (live s) j → j = i := by
  obtain ⟨i,hi⟩ := live_exists h.total s
  refine ⟨i,hi,fun j hj => Slot.ext (Nat.le_antisymm ?_ ?_)⟩
  · exact (minimal h hj).2 i (h.valid hi)
  · exact (minimal h hi).2 j (h.valid hj)

theorem final_iff {m : Model c} (h : Laws m) (s : List (Slot c)) :
    m.win (live s) (last c) ↔ ∀ i ∈ s, i = last c := by
  rw [exact_winner h]
  constructor
  · intro w i hi
    by_cases he : i = last c
    · exact he
    · exact False.elim (Nat.not_le_of_gt (before_final he)
        (w.2 i (List.mem_cons_of_mem _ hi)))
  · intro he
    refine ⟨final_present s,fun i hi => ?_⟩
    have eq := (List.mem_cons.mp hi).elim id (he i)
    rw [eq]
    exact Nat.le_refl _

/- RT-T4: comparing different backends in one frame. -/
/-- Two interpretations may enumerate the hits differently, including repeats. -/
theorem cross_backend {a b : Model c} (ha : Laws a) (hb : Laws b)
    {s t : List (Slot c)} (eq : ∀ i, i ∈ s ↔ i ∈ t) (i : Slot c) :
    a.win s i ↔ b.win t i := by
  rw [exact_winner ha, exact_winner hb]
  unfold Minimum
  simp only [eq]

/-- A narrower comparison than equality of all hits: differences among later
    candidates do not matter, provided both frames name the same earliest hit. -/
theorem preserve_first {a b : Model c} (ha : Laws a) (hb : Laws b)
    {s t : List (Slot c)} {i : Slot c} (hi : a.win s i) :
    b.win t i ↔ i ∈ t ∧ ∀ j ∈ t, j ∉ s → ¬ pos j i := by
  rw [exact_winner hb]
  constructor
  · exact fun h => ⟨h.1, fun j hj _ => Nat.not_lt_of_ge (h.2 j hj)⟩
  · rintro ⟨mem,extra⟩
    refine ⟨mem,fun j hj => ?_⟩
    by_cases old : j ∈ s
    · exact (minimal ha hi).2 j old
    · exact Nat.le_of_not_lt (extra j hj old)

/-- Only terminal business *hits* in a single frozen frame; include Final once.
    No assumption that a backend actually materializes this list. -/
theorem projection {a b : Model c} (ha : Laws a) (hb : Laws b)
    {x y : List (Option (Slot c))} (same : ∀ i, some i ∈ x ↔ some i ∈ y)
    (i : Slot c) : a.win (hits x) i ↔ b.win (hits y) i := by
  apply cross_backend ha hb _ i
  intro j
  simp [hits,live,List.mem_filterMap,same]

/- RT-T5: a model exists. This is a witness, NOT a required algorithm. -/
private theorem extremum {X : Type} [DecidableEq X] (f : X → Nat) (s : List X) (ne : s ≠ []) :
    ∃ i, i ∈ s ∧ ∀ j ∈ s, f i ≤ f j := by
  induction s with
  | nil => contradiction
  | cons a t ih =>
    by_cases empty : t = []
    · subst t; exact ⟨a,by simp⟩
    obtain ⟨b,hb,small⟩ := ih empty
    rcases Nat.le_total (f a) (f b) with h | h
    · refine ⟨a,by simp,fun j hj => ?_⟩
      rcases List.mem_cons.mp hj with e | mem
      · rw [e]; exact Nat.le_refl _
      · exact Nat.le_trans h (small j mem)
    · refine ⟨b,List.mem_cons_of_mem _ hb,fun j hj => ?_⟩
      rcases List.mem_cons.mp hj with e | mem
      · rw [e]; exact h
      · exact small j mem

def standard (c : Config) : Model c := ⟨pos, Minimum⟩

theorem standard_laws (c : Config) : Laws (standard c) := by
  constructor
  · exact fun h => h.1
  · intro s ne
    exact extremum Slot.val s ne
  · exact fun i j h w => Nat.not_le_of_gt h (w.2 i (by simp))
  · exact fun w sub mem => ⟨mem,fun j hj => w.2 j (sub hj)⟩
  · exact fun _ _ h => h


theorem joint (c : Config) : ∃ m : Model c, Laws m := ⟨standard c,standard_laws c⟩

/-- Existence and pointwise uniqueness, without identifying predicates by funext. -/
theorem common_order (c : Config) :
    ∃ m : Model c, Laws m ∧ StrictTotal (c := c) m.prior ∧
      ∀ b : Model c, Laws b → ∀ i j, m.prior i j ↔ b.prior i j :=
  ⟨standard c,standard_laws c,strict_total (standard_laws c),
    fun _ h => cross_order (standard_laws c) h⟩

/-- Keeping prior as a separate symbol is optional, not a second sorting rule. -/
theorem eliminate_prior (w : List (Slot c) → Slot c → Prop) :
    (∃ m : Model c, m.win = w ∧ Laws m) ↔ Laws (⟨pos,w⟩ : Model c) := by
  constructor
  · rintro ⟨m,rfl,h⟩
    exact ⟨h.valid,h.total,fun i j ij => h.pair i j (h.source i j ij),
      h.shrink,fun _ _ p => p⟩
  · exact fun h => ⟨_,rfl,h⟩

/- RT-T6: countermodels. None of these is a conforming implementation. -/
namespace Test
open Interconn.Configuration.Example
abbrev A : Slot toy := ⟨0,by decide⟩
abbrev B : Slot toy := ⟨1,by decide⟩
abbrev F : Slot toy := last toy
def backwards (i j : Slot toy) := pos j i
def reversed : Model toy := ⟨backwards,Maximum⟩

theorem revV : V reversed := fun h => h.1
theorem revT : T reversed := by
  intro s ne
  obtain ⟨i,hi,hm⟩ := extremum (fun j => toy.rows.length - j.val) s ne
  refine ⟨i,hi,fun j hj => ?_⟩
  have e := hm j hj
  have := j.isLt
  have := i.isLt
  omega
theorem revH : H reversed := fun h sub mem => ⟨mem,fun j hj => h.2 j (sub hj)⟩
theorem revP : P reversed := fun i j lt h => Nat.not_le_of_gt lt (h.2 i (by simp))

/-- A weaker existential "some total order" permits this countermodel.
    F in this witness is deliberately treated as first, not last. -/
theorem independent_C :
    ∃ m : Model toy, V m ∧ T m ∧ P m ∧ H m ∧ ¬ C m := by
  refine ⟨reversed,revV,revT,revP,revH,fun h => ?_⟩
  have bad : B.val < A.val := h A B (by unfold pos; decide)
  exact (by decide : ¬ B.val < A.val) bad

theorem independent_P :
    ∃ m : Model toy, V m ∧ T m ∧ C m ∧ H m ∧ ¬ P m := by
  refine ⟨⟨pos,Maximum⟩,revV,revT,fun _ _ p => p,revH,fun h => ?_⟩
  apply h A B (show A.val < B.val by decide)
  change Maximum [A,B] B
  simp [Maximum,A,B]

def phantom : Model toy := ⟨pos,fun s i => s ≠ [] ∧ i = A⟩
theorem independent_V :
    ∃ m : Model toy, T m ∧ C m ∧ P m ∧ H m ∧ ¬ V m := by
  refine ⟨phantom,fun _ ne => ⟨A,ne,rfl⟩,fun _ _ p => p,?_,?_,?_⟩
  · intro i j lt h
    have impossible : i.val < j.val := lt
    rw [h.2] at impossible
    exact Nat.not_lt_zero _ impossible
  · exact fun h _ mem => ⟨List.ne_nil_of_mem mem,h.2⟩
  · exact fun h => (by decide : ¬ A ∈ [F]) (h (s := [F]) (i := A) ⟨by simp,rfl⟩)

theorem independent_T :
    ∃ m : Model toy, V m ∧ C m ∧ P m ∧ H m ∧ ¬ T m := by
  refine ⟨⟨pos,fun _ _ => False⟩, fun h => False.elim h, fun _ _ p => p,
    fun _ _ _ h => h, fun h _ _ => h, ?_⟩
  intro h
  obtain ⟨_,impossible⟩ := h [F] (by simp)
  exact impossible

def extra : Model toy := ⟨pos,fun s i => Minimum s i ∨ (A ∈ s ∧ B ∈ s ∧ F ∈ s ∧ i = F)⟩
theorem independent_H :
    ∃ m : Model toy, V m ∧ T m ∧ P m ∧ C m ∧ ¬ H m := by
  refine ⟨extra,?_,?_,?_,fun _ _ p => p,?_⟩
  · intro s i h
    rcases h with h | ⟨_,_,hf,e⟩
    · exact h.1
    · exact e.symm ▸ hf
  · intro s ne
    obtain ⟨i,hi⟩ := (standard_laws toy).total s ne
    exact ⟨i,Or.inl hi⟩
  · intro i j lt h
    rcases h with h | ⟨ha,hb,_,e⟩
    · exact (standard_laws toy).pair i j lt h
    · subst j
      have ai : A = i := (List.mem_cons.mp ha).elim id (fun x => False.elim ((by decide : ¬ A ∈ [F]) x))
      have bi : B = i := (List.mem_cons.mp hb).elim id (fun x => False.elim ((by decide : ¬ B ∈ [F]) x))
      exact (by decide : A ≠ B) (ai.trans bi.symm)
  · intro h
    have win : extra.win [A,B,F] F := Or.inr ⟨by decide,by decide,by decide,rfl⟩
    have sub : [A,F] ⊆ [A,B,F] := by
      intro x hx
      rcases List.mem_cons.mp hx with e | e
      · exact List.mem_cons.mpr (Or.inl e)
      · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ e)
    rcases h win sub (by decide) with lo | many
    · exact (by decide : ¬ F.val ≤ A.val) (lo.2 A (by decide))
    · exact (by decide : ¬ B ∈ [A,F]) many.2.1

theorem different_evidence {a b : Model toy} (ha : Laws a) (hb : Laws b) :
    a.win (live [A,B]) A ∧ b.win (live [B]) B ∧ ¬ b.win (live [B]) A := by
  rw [exact_winner ha,exact_winner hb,exact_winner hb]
  simp [Minimum,live,A,B,F,last,toy]

end Test
end Interconn.Routing

namespace Interconn.Routing
open Interconn.Configuration

/- RT-T7: compose CFG-A1 with both backends' laws. Input evidence is an
   equality of source hit sets, NOT an equality of backend instruction numbers. -/
theorem published_agreement {x y : Publishes} (hx : Faithful x) (hy : Faithful y)
    {f : File} {d v d₂ v₂ : String} {c c₂ : Config}
    (same : f.binding d v = f.binding d₂ v₂)
    (xc : x f d v c) (yc : y f d₂ v₂ c₂)
    {a : Model c} {b : Model c₂} (ha : Laws a) (hb : Laws b)
    {s : List (Slot c)} {t : List (Slot c₂)}
    (eq : ∀ k : Nat, k ∈ s.map Slot.val ↔ k ∈ t.map Slot.val)
    {i : Slot c} {j : Slot c₂} (wa : a.win (live s) i) (wb : b.win (live t) j) :
    i.val = j.val := by
  obtain rfl := publication_agreement hx hy same xc yc
  have mem (us : List (Slot c)) (u : Slot c) :
      u.val ∈ us.map Slot.val ↔ u ∈ us := by
    constructor
    · intro h
      obtain ⟨w, hw, e⟩ := List.mem_map.mp h
      exact Slot.ext e ▸ hw
    · exact fun h => List.mem_map.mpr ⟨u,h,rfl⟩
  have sameLive (u : Slot c) : u ∈ live s ↔ u ∈ live t := by
    have e := (mem s u).symm.trans ((eq u.val).trans (mem t u))
    simp only [live, List.mem_cons, e]
  have wi := (cross_backend ha hb sameLive i).mp wa
  exact Nat.le_antisymm ((minimal hb wi).2 j (hb.valid wb))
    ((minimal hb wb).2 i (hb.valid wi))

end Interconn.Routing

namespace Interconn.Routing
open Interconn.Configuration

/-- RT-T8 配置取得到單輪語義結果。前提 rd 要對照本輪真正消費的配置，
    而非只讀一個版本欄。結論中的動作是來源宣告的符號，不是外部撥號。
    不對兩輪是否重取、取得失敗如何處理或命中如何形成作出規定。 -/
theorem acquired_winner {emit : Publishes} {n : Nat} {h : History n}
    (a1 : Faithful emit) (a2 : Linearizable emit h)
    {r : Fin n} {c : Config} (rd : (h.event r).read = some c)
    {m : Model c} (laws : Laws m) (s : List (Slot c)) :
    (∃ d ∈ h.deliveries, d.snapshot = c ∧
      Bound d.source h.device h.variant c ∧ Valid c) ∧
    ∃ i, m.win (live s) i ∧ Minimum (live s) i ∧
      ∀ j, m.win (live s) j → j = i ∧ symbolAt c j = symbolAt c i := by
  obtain ⟨i,win,unique⟩ := live_winner laws s
  exact ⟨acquired_faithful a1 a2 rd,i,win,minimal laws win,
    fun j hj => ⟨unique j hj,congrArg (symbolAt c) (unique j hj)⟩⟩

end Interconn.Routing
