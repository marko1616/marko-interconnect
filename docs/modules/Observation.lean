import Selectors
import Lean.Data.Json

/-! Interconn • F2 觀測。A 決定用途，C 提供交付切面，D 刻畫觀測界線。
    OBS-0：固定同一目標與快照；before 代表對本次讀取已交付，非物理時間。
    欄位為規範值，缺少記錄不屬於可解釋的輸入。規格見 Observation.md。 -/
namespace Interconn.Obs
open Lean
structure Fact where
  flow : Nat
  before : Bool
  value : String
  deriving Repr, DecidableEq, FromJson, ToJson

structure Proc where
  flow : Nat
  before : Bool
  name : String
  path : Option String
  deriving Repr, DecidableEq, FromJson, ToJson

structure Input where
  flow : Nat
  tun : Bool
  named : Bool
  target : String
  inPool : Bool
  mapped : Option String
  oldFake : Option String
  history : List String
  sniff : Option Fact
  proc : Option Proc
  hosts : List (String × String)
  second : Bool
  reply : Option Fact
  deriving Repr, DecidableEq, FromJson, ToJson

structure View where
  process : Option String
  path : Option String
  domain : Option String
  ip : Option String
  dial : Option String
  deriving Repr, DecidableEq, FromJson, ToJson

def View.obs (v : View) : Interconn.Rules.Observation :=
  ⟨v.process, v.path, v.domain, v.ip⟩
abbrev Out := Option View

/-! A • OBS-A1–A3 來源、用途與精確報告。 -/
namespace Origin

def RealIP (x : Input) : Prop :=
  x.named = false ∧ x.mapped = none ∧ x.inPool = false

def Lost (x : Input) : Prop :=
  x.named = false ∧ x.mapped = none ∧ x.inPool = true

def Fresh (x : Input) (f : Fact) : Prop :=
  f.flow = x.flow ∧ f.before = true

def first (x : Input) (n : String) : Option String :=
  (x.hosts.find? (fun pair => pair.1 == n)).map Prod.snd

/-- 用途決定載荷；進程的兩欄不可拆成兩筆來源。 -/
inductive Use : Type → Type where
  | resolve : Use String
  | matchName : Use String
  | address : Use String
  | app : Use Proc

/-- x 同時索引流、截點和可用來源；沒有由 matchName 升格為 resolve 的規則。 -/
inductive Grant (x : Input) : {α : Type} → Use α → α → Prop where
  | explicitName : x.named = true → Grant x .resolve x.target
  | restored {n} : x.named = false → x.mapped = some n → Grant x .resolve n
  | reuse {n} : Grant x .resolve n → Grant x .matchName n
  | hint {f} : RealIP x → x.sniff = some f → Fresh x f → Grant x .matchName f.value
  | literal : RealIP x → Grant x .address x.target
  | host {n a} : Grant x .resolve n → first x n = some a → Grant x .address a
  | answer {n f} : Grant x .resolve n → first x n = none → x.second = true →
      x.reply = some f → Fresh x f → Grant x .address f.value
  | tunProc {p} : x.tun = true → x.proc = some p → p.flow = x.flow →
      p.before = true → Grant x .app p

/-- 缺失也負有證明義務；必須交付所有能推出的值。 -/
def Exact {α : Type} (x : Input) (u : Use α) (o : Option α) : Prop :=
  ∀ a, o = some a ↔ Grant x u a

def Bound (v : View) : Prop :=
  match v.ip, v.dial with
  | some a, some b => a = b
  | _, _ => True

def Valid (x : Input) (y : Out) : Prop :=
  match y with
  | none => Lost x
  | some v => ¬ Lost x ∧ Exact x .matchName v.domain ∧ Exact x .address v.ip ∧
      (∃ p : Option Proc, Exact x .app p ∧ v.process = p.map Proc.name ∧
        v.path = p.bind Proc.path) ∧ Bound v

/-- 各用途的有限取證搜尋，不產生撥號計畫。 -/
def root (x : Input) := if x.named then some x.target else x.mapped
def timely (x : Input) (o : Option Fact) :=
  o.bind fun f => if f.flow = x.flow ∧ f.before = true then some f.value else none
def appAt (x : Input) :=
  x.proc.bind fun p =>
    if x.tun = true ∧ p.flow = x.flow ∧ p.before = true then some p else none

def search (x : Input) {α : Type} : Use α → Option α
  | .resolve => root x
  | .app => appAt x
  | .matchName => match root x with
    | some n => some n
    | none => if x.inPool then none else timely x x.sniff
  | .address => match root x with
    | some n => match first x n with
      | some a => some a
      | none => if x.second then timely x x.reply else none
    | none => if x.inPool then none else some x.target

variable {x : Input} {n : String} {v : View}

theorem noRoot : root x = none ↔ x.named = false ∧ x.mapped = none := by
  cases h : x.named <;> simp [root, h]

theorem real_iff : RealIP x ↔ root x = none ∧ x.inPool = false := by
  rw [noRoot, and_assoc]; rfl

theorem timely_iff {o : Option Fact} :
    timely x o = some n ↔ ∃ f, o = some f ∧ Fresh x f ∧ f.value = n := by
  cases o with
  | none => simp [timely]
  | some f =>
    by_cases h : f.flow = x.flow ∧ f.before = true <;> simp [timely, Fresh, h]

theorem grant_search {α : Type} {u : Use α} {a : α} (g : Grant x u a) :
    search x u = some a := by
  induction g with
  | explicitName e => simp [search, root, e]
  | restored e m => simp [search, root, e, m]
  | reuse r ih => simp [search, show root x = _ from ih]
  | hint r s t =>
    obtain ⟨e, b⟩ := real_iff.mp r
    simp only [search, e, b, Bool.false_eq_true, ↓reduceIte]
    exact timely_iff.mpr ⟨_, s, t, rfl⟩
  | literal r =>
    obtain ⟨e, b⟩ := real_iff.mp r
    simp [search, e, b]
  | host r h ih => simp [search, show root x = _ from ih, h]
  | answer r h b s t ih =>
    simp only [search, show root x = _ from ih, h, b, ↓reduceIte]
    exact timely_iff.mpr ⟨_, s, t, rfl⟩
  | tunProc t p f b => simp [search, appAt, t, p, f, b]

theorem root_iff : root x = some n ↔ Grant x .resolve n := by
  constructor
  · unfold root
    split
    · intro e; cases e; exact .explicitName ‹_›
    · intro e; exact .restored (by simp_all) e
  · exact grant_search

theorem search_grant {α : Type} {u : Use α} {a : α} (h : search x u = some a) :
    Grant x u a := by
  cases u with
  | resolve => exact root_iff.mp h
  | app =>
    cases e : x.proc with
    | none => simp [search, appAt, e] at h
    | some p =>
      simp only [search, appAt, e, Option.bind] at h
      split at h
      · rename_i ok
        cases h
        exact .tunProc ok.1 e ok.2.1 ok.2.2
      · contradiction
  | matchName =>
    cases e : root x with
    | some n =>
      simp [search, e] at h
      exact .reuse (root_iff.mp (h ▸ e))
    | none =>
      cases b : x.inPool with
      | true => simp [search, e, b] at h
      | false =>
        obtain ⟨f, s, t, rfl⟩ := (timely_iff (x := x) (o := x.sniff) (n := a)).mp
          (by simpa [search, e, b] using h)
        exact .hint (real_iff.mpr ⟨e, b⟩) s t
  | address =>
    cases e : root x with
    | none =>
      cases b : x.inPool with
      | true => simp [search, e, b] at h
      | false =>
        simp [search, e, b] at h
        exact h ▸ Grant.literal (real_iff.mpr ⟨e, b⟩)
    | some n =>
      have r := root_iff.mp e
      cases k : first x n with
      | some d =>
        simp [search, e, k] at h
        exact .host r (h ▸ k)
      | none =>
        cases b : x.second with
        | false => simp [search, e, k, b] at h
        | true =>
          obtain ⟨f, s, t, rfl⟩ := (timely_iff (x := x) (o := x.reply) (n := a)).mp
            (by simpa [search, e, k, b] using h)
          exact .answer r k b s t

theorem exact_iff {α : Type} {u : Use α} {o : Option α} :
    Exact x u o ↔ o = search x u := by
  constructor
  · intro h
    cases e : search x u with
    | some a => exact (h a).mpr (search_grant e)
    | none =>
      cases o with
      | none => rfl
      | some a => exact absurd (grant_search ((h a).mp rfl)) (by simp [e])
  · rintro rfl a; exact ⟨search_grant, grant_search⟩

instance (x : Input) : Decidable (Lost x) := by unfold Lost; infer_instance
instance (v : View) : Decidable (Bound v) := by
  unfold Bound; cases v.ip <;> cases v.dial <;> infer_instance

def check (x : Input) (y : Out) : Bool :=
  match y with
  | none => decide (Lost x)
  | some w =>
    let p := search x .app
    decide (¬ Lost x ∧ w.domain = search x .matchName ∧ w.ip = search x .address ∧
      (w.process = p.map Proc.name ∧ w.path = p.bind Proc.path) ∧ Bound w)

theorem reflectCheck {y : Out} : check x y = true ↔ Valid x y := by
  cases y <;> simp [check, Valid, exact_iff]

theorem sound {x : Input} {y : Out} (h : check x y = true) : Valid x y :=
  reflectCheck.mp h

theorem complete {x : Input} {y : Out} (h : Valid x y) : check x y = true :=
  reflectCheck.mpr h

theorem absent {α : Type} {u : Use α} {o : Option α} (h : Exact x u o) :
    o = none ↔ ∀ a, ¬ Grant x u a := by
  constructor
  · intro e a g; have := (h a).mpr g; simp [e] at this
  · intro k
    cases o with
    | none => rfl
    | some a => exact False.elim (k a ((h a).mp rfl))

theorem real_no_resolve (r : RealIP x) : ¬ Grant x .resolve n := by
  intro g
  have h := root_iff.mpr g
  rw [(real_iff.mp r).1] at h
  contradiction

theorem real_source (h : Valid x (some v)) (r : RealIP x) :
    v.domain = some n ↔ ∃ f, x.sniff = some f ∧ Fresh x f ∧ f.value = n := by
  obtain ⟨e, b⟩ := real_iff.mp r
  rw [exact_iff.mp h.2.1]
  simpa [search, e, b] using (timely_iff (x := x) (o := x.sniff) (n := n))

def Bad (x : Input) (flow : Nat) (before : Bool) : Prop :=
  flow ≠ x.flow ∨ before = false

theorem bad_sniff (h : Valid x (some v)) (r : RealIP x) {f : Fact}
    (s : x.sniff = some f) (bad : Bad x f.flow f.before) : v.domain = none := by
  cases e : v.domain with
  | none => rfl
  | some n =>
    obtain ⟨g, t, ok, _⟩ := (real_source h r).mp e
    obtain rfl := Option.some.inj (s.symm.trans t)
    simp [Bad, ok.1, ok.2] at bad

theorem pinned (h : Valid x (some v)) (r : RealIP x) :
    v.ip = some x.target ∧ (∀ d, v.dial = some d → d = x.target) := by
  have i := (h.2.2.1 _).mpr (.literal r)
  refine ⟨i, ?_⟩
  intro d e
  have k := h.2.2.2.2
  simpa [Bound, i, e, eq_comm] using k

theorem name_preserved (h : Valid x (some v)) (g : Grant x .resolve n) :
    v.domain = some n := (h.2.1 _).mpr (.reuse g)

theorem no_backfill (h : Valid x (some v)) (g : Grant x .resolve n)
    (k : first x n = none) (b : x.second = false) : v.ip = none := by
  rw [exact_iff.mp h.2.2.1]
  simp [search, root_iff.mpr g, k, b]

theorem answer_source (h : Valid x (some v)) (g : Grant x .resolve n)
    (k : first x n = none) {a : String} :
    v.ip = some a ↔ x.second = true ∧ ∃ f, x.reply = some f ∧ Fresh x f ∧ f.value = a := by
  rw [exact_iff.mp h.2.2.1]
  cases b : x.second <;> simp [search, root_iff.mpr g, k, b, timely_iff]

theorem bad_answer (h : Valid x (some v)) (g : Grant x .resolve n)
    (k : first x n = none) {f : Fact} (s : x.reply = some f)
    (bad : Bad x f.flow f.before) : v.ip = none := by
  cases e : v.ip with
  | none => rfl
  | some a =>
    obtain ⟨_, t, u, ok, _⟩ := (answer_source h g k).mp e
    obtain rfl := Option.some.inj (s.symm.trans u)
    simp [Bad, ok.1, ok.2] at bad

theorem app_pair (h : Valid x (some v)) {p : Proc} (g : Grant x .app p) :
    v.process = some p.name ∧ v.path = p.path := by
  obtain ⟨o, t, a, b⟩ := h.2.2.2.1
  rw [(t p).mpr g] at a b
  exact ⟨a,b⟩

theorem bad_app (h : Valid x (some v)) {p : Proc} (e : x.proc = some p)
    (bad : x.tun = false ∨ Bad x p.flow p.before) :
    v.process = none ∧ v.path = none := by
  obtain ⟨o, t, a, b⟩ := h.2.2.2.1
  have neg : ¬ (x.tun = true ∧ p.flow = x.flow ∧ p.before = true) := by
    rintro ⟨j, k, l⟩; simp [Bad, j, k, l] at bad
  have z : o = none := by rw [exact_iff.mp t]; simp [search, appAt, e, neg]
  simp [a, b, z]

theorem decoy_irrelevance (xs : List String) (old : Option String) (y : Out) :
    Valid {x with history := xs, oldFake := old} y ↔ Valid x y := by
  rw [← reflectCheck, ← reflectCheck]
  cases y <;> rfl

theorem obs_unique {w : View} (h : Valid x (some v)) (g : Valid x (some w)) :
    v.obs = w.obs := by
  obtain ⟨p, t, a, b⟩ := h.2.2.2.1
  obtain ⟨q, u, c, d⟩ := g.2.2.2.1
  simp only [View.obs, a, b, c, d, exact_iff.mp t, exact_iff.mp u,
    exact_iff.mp h.2.1, exact_iff.mp g.2.1, exact_iff.mp h.2.2.1, exact_iff.mp g.2.2.1]


theorem host_preserved (h : Valid x (some v)) (g : Grant x .resolve n)
    {a : String} (k : first x n = some a) :
    v.ip = some a ∧ (∀ d, v.dial = some d → d = a) := by
  have e := (h.2.2.1 _).mpr (.host g k)
  refine ⟨e, ?_⟩
  intro d hd
  simpa [Bound, e, hd, eq_comm] using h.2.2.2.2

theorem app_source (h : Valid x (some v)) (e : v.process = some n) :
    ∃ p, x.proc = some p ∧ x.tun = true ∧ p.flow = x.flow ∧ p.before = true ∧
      p.name = n ∧ v.path = p.path := by
  obtain ⟨o, t, a, b⟩ := h.2.2.2.1
  cases o with
  | none => simp [a] at e
  | some p =>
    have s := grant_search ((t p).mp rfl)
    cases eq : x.proc with
    | none => simp [search, appAt, eq] at s
    | some q =>
      simp only [search, appAt, eq, Option.bind] at s
      split at s
      · rename_i k
        cases s
        exact ⟨_, rfl, k.1, k.2.1, k.2.2, Option.some.inj (a.symm.trans e), b⟩
      · contradiction

/-- 任意換掉提示、進程、hosts、回覆甚至流，只要仍是同一真 IP，
    兩筆實際存在的業務撥號地址不得分歧。 -/
theorem hint_isolation {z : Input} {w : View} {a b : String}
    (h : Valid x (some v)) (g : Valid z (some w)) (r : RealIP x) (s : RealIP z)
    (same : x.target = z.target) (da : v.dial = some a) (db : w.dial = some b) :
    a = b :=
  ((pinned h r).2 a da).trans (same.trans ((pinned g s).2 b db).symm)

end Origin

/-! C • OBS-C1 固定因果偏序與一次讀取。排程只是可執行順序。 -/
namespace Causal

/-- 嚴格偏序：傳遞閉包已在輸入圖中，不把排程序號當作因果。 -/
structure Graph (E : Type) where
  hb : E → E → Bool
  irrefl : ∀ a, hb a a = false
  trans : ∀ a b c, hb a b = true → hb b c = true → hb a c = true

variable {E : Type} (g : Graph E)

def Parallel (a b : E) := g.hb a b = false ∧ g.hb b a = false

structure Legal (s : E → Nat) : Prop where
  unique : ∀ a b, s a = s b → a = b
  respects : ∀ a b, g.hb a b = true → s a < s b

def flipAt (k i : Nat) := if i = k then k+1 else if i = k+1 then k else i

theorem swapLegal {s : E → Nat} (h : Legal g s) {a b : E}
    (p : Parallel g a b) (next : s b = s a + 1) :
    Legal g (fun e => flipAt (s a) (s e)) := by
  constructor
  · intro u v he
    apply h.unique
    simp only [flipAt] at he
    (repeat' split at he) <;> omega
  · intro u v edge
    have lt := h.respects u v edge
    have forbid : ¬ (s u = s a ∧ s v = s a + 1) := by
      intro ⟨hu,hv⟩
      rw [h.unique u a hu, h.unique v b (hv.trans next.symm), p.1] at edge
      contradiction
    simp only [flipAt]
    by_cases hu : s u = s a
    · have hv : s v ≠ s a + 1 := fun e => forbid ⟨hu,e⟩
      clear forbid
      (repeat' split) <;> omega
    · clear forbid
      (repeat' split) <;> omega

/-- 在一個事件切面，每一來源至多一筆交付；flow 是歸屬而非時鐘。 -/
structure Delivery (E A : Type) where
  event : E
  flow : Nat
  data : A

structure Trace (E : Type) where
  cut : E
  sniff : Option (Delivery E String)
  proc : Option (Delivery E (String × Option String))
  reply : Option (Delivery E String)

/-- x 只供應固定快照及輪次；三個動態槽全部覆寫。 -/
def project (x : Input) (t : Trace E) (seen : E → Bool) : Input :=
  { x with
    sniff := t.sniff.map fun d => ⟨d.flow, seen d.event, d.data⟩
    proc := t.proc.map fun d => ⟨d.flow, seen d.event, d.data.1, d.data.2⟩
    reply := t.reply.map fun d => ⟨d.flow, seen d.event, d.data⟩ }

def cutInput (x : Input) (t : Trace E) :=
  project x t (fun e => g.hb e t.cut)

def replay (x : Input) (t : Trace E) (s : E → Nat) :=
  project x t (fun e => decide (s e < s t.cut) && g.hb e t.cut)

theorem projection (x : Input) (t : Trace E) {s : E → Nat} (h : Legal g s) :
    replay g x t s = cutInput g x t := by
  unfold replay cutInput
  apply congrArg (project x t)
  funext e
  cases he : g.hb e t.cut with
  | false => simp
  | true => simp [h.respects e t.cut he]

theorem laterInvisible {a c : E} (h : g.hb c a = true) : g.hb a c = false := by
  cases e : g.hb a c with
  | false => rfl
  | true =>
    have bad := g.trans c a c h e
    rw [g.irrefl] at bad
    contradiction

theorem downClosed {a b : E} (t : Trace E)
    (ab : g.hb a b = true) (bc : g.hb b t.cut = true) : g.hb a t.cut = true :=
  g.trans a b t.cut ab bc

def Admits (x : Input) (t : Trace E) (y : Out) := Origin.Valid (cutInput g x t) y

theorem schedule (x : Input) (t : Trace E) (y : Out) {s : E → Nat} (h : Legal g s) :
    Origin.check (replay g x t s) y = true ↔ Admits g x t y := by
  rw [projection g x t h, Origin.reflectCheck]; rfl

theorem swapPreserves (x : Input) (t : Trace E) (y : Out) {s : E → Nat}
    (h : Legal g s) {a b : E} (p : Parallel g a b) (next : s b = s a + 1) :
    Origin.check (replay g x t (fun e => flipAt (s a) (s e))) y =
      Origin.check (replay g x t s) y := by
  rw [projection g x t (swapLegal g h p next), projection g x t h]

/-- OBS-C2 有嗅探交付槽時，匹配所需的兩個條件缺一不可。 -/
theorem predecessorUse (x : Input) (t : Trace E) (d : Delivery E String)
    (slot : t.sniff = some d) (r : Origin.RealIP (cutInput g x t)) :
    (Origin.Grant (cutInput g x t) .matchName d.data ↔
       d.flow = x.flow ∧ g.hb d.event t.cut = true) ∧
    ¬ Origin.Grant (cutInput g x t) .resolve d.data := by
  refine ⟨?_, Origin.real_no_resolve r⟩
  obtain ⟨no,pool⟩ := Origin.real_iff.mp r
  rw [← (show Origin.Exact (cutInput g x t) .matchName
       (Origin.search (cutInput g x t) .matchName) from Origin.exact_iff.mpr rfl) d.data]
  simp only [Origin.search,no,pool,Bool.false_eq_true,↓reduceIte]
  by_cases same : d.flow = x.flow <;> cases h : g.hb d.event t.cut <;>
    simp [Origin.timely, cutInput, project, slot, same, h]

theorem futureDNS (x : Input) (t : Trace E) (d : Delivery E String)
    (slot : t.reply = some d) (later : g.hb t.cut d.event = true)
    {v : View} {n : String} (ok : Admits g x t (some v))
    (named : Origin.Grant (cutInput g x t) .resolve n) (miss : Origin.first x n = none) :
    v.ip = none := by
  exact Origin.bad_answer ok named miss (f := ⟨d.flow, g.hb d.event t.cut, d.data⟩)
    (by simp [cutInput, project, slot]) (.inr (laterInvisible g later))

/-! OBS-C3 兩條互不依賴的流：每條只有交付和讀取。 -/
namespace Two
inductive Point where
  | sendA | readA | sendB | readB
  deriving DecidableEq, Repr
open Point

def pair : Graph Point where
  hb i j := match i,j with
    | sendA,readA | sendB,readB => true
    | _,_ => false
  irrefl := by intro i; cases i <;> rfl
  trans := by intro i j k; cases i <;> cases j <;> cases k <;> decide

def interleaved : Point → Nat
  | sendA => 0 | sendB => 1 | readB => 2 | readA => 3

def serial : Point → Nat
  | sendB => 0 | readB => 1 | sendA => 2 | readA => 3

theorem legalInterleaved : Legal pair interleaved := by
  constructor <;> intro a b <;> cases a <;> cases b <;> decide
theorem legalSerial : Legal pair serial := by
  constructor <;> intro a b <;> cases a <;> cases b <;> decide

def base (id : Nat) (ip : String) : Input :=
  ⟨id,false,false,ip,false,none,none,[],none,none,[],false,none⟩
def atRead (r h : Point) (id : Nat) (name : String) : Trace Point :=
  ⟨r,some ⟨h,id,name⟩,none,none⟩
def left (ip a : String) := cutInput pair (base 1 ip) (atRead readA sendA 1 a)
def right (ip b : String) := cutInput pair (base 2 ip) (atRead readB sendB 2 b)

theorem independent (ip a b : String) {v w : View}
    (ha : Origin.Valid (left ip a) (some v)) (hb : Origin.Valid (right ip b) (some w)) :
    v.domain = some a ∧ w.domain = some b ∧ v.ip = some ip ∧ w.ip = some ip :=
  ⟨(ha.2.1 a).mpr (.hint (f := ⟨1,true,a⟩) ⟨rfl,rfl,rfl⟩ rfl ⟨rfl,rfl⟩),
   (hb.2.1 b).mpr (.hint (f := ⟨2,true,b⟩) ⟨rfl,rfl,rfl⟩ rfl ⟨rfl,rfl⟩),
   (Origin.pinned ha ⟨rfl,rfl,rfl⟩).1, (Origin.pinned hb ⟨rfl,rfl,rfl⟩).1⟩

/-- 拆開測試：流號對、無邊，或者有邊、流號錯。 -/
theorem unrelated (ip s : String) {v : View}
    (h : Admits pair (base 1 ip) (atRead readA sendB 1 s) (some v) ∨
         Admits pair (base 1 ip) (atRead readA sendA 2 s) (some v)) :
    v.domain = none := by
  rcases h with h | h
  · exact Origin.bad_sniff h ⟨rfl,rfl,rfl⟩ (f := ⟨1,false,s⟩) rfl (.inr rfl)
  · exact Origin.bad_sniff h ⟨rfl,rfl,rfl⟩ (f := ⟨2,true,s⟩) rfl (.inl (by change (2 : Nat) ≠ 1; decide))

/-! OBS-C4 對接真正的 CFG-D6 Window。區間序的交叉律。 -/
open Interconn.Configuration
def before (a b : Window) := a.finish < b.start

theorem cross (a b c d : Window) (ab : before a b) (cd : before c d) :
    before a d ∨ before c b := by
  cases Nat.le_total a.finish c.finish with
  | inl le => exact .inl (Nat.lt_of_le_of_lt le cd)
  | inr le => exact .inr (Nat.lt_of_le_of_lt le ab)

theorem noExactWindows :
    ¬ ∃ w : Point → Window, ∀ i j, pair.hb i j = true ↔ before (w i) (w j) := by
  rintro ⟨w,h⟩
  have ab := (h sendA readA).mp rfl
  have cd := (h sendB readB).mp rfl
  rcases cross _ _ _ _ ab cd with ad | cb
  · exact Bool.false_ne_true ((h sendA readB).mpr ad)
  · exact Bool.false_ne_true ((h sendB readA).mpr cb)

/-- CFG-A2 實際使用 [ready,finish]，生效窗口的左端還受交付完成限制。 -/
def effective {n : Nat} {h : History n} {rank : Fin n → Nat}
    (ok : Ordered h rank) (i : Fin n) : Window :=
  ⟨(h.event i).ready,(h.event i).span.finish,ok.1 i⟩

theorem cfgCross {n : Nat} {h : History n} {rank : Fin n → Nat} (ok : Ordered h rank)
    (i j k l : Fin n) (a : (h.event i).span.finish < (h.event j).ready)
    (b : (h.event k).span.finish < (h.event l).ready) :
    rank i < rank l ∨ rank k < rank j := by
  rcases cross (effective ok i) (effective ok j) (effective ok k) (effective ok l) a b with u | v
  · exact .inl (ok.2.2 i l u)
  · exact .inr (ok.2.2 k j v)
end Two
end Causal
/-! D • OBS-D1–D3 相同觀測、隱藏意圖與完整報告。 -/
namespace Worlds

/- 可見投影與相對於一組允許世界的知識。 -/
def Same {W A : Type} (see : W → A) (u v : W) : Prop := see u = see v

theorem same_equiv {W A : Type} (p : W → A) : Equivalence (Same p) :=
  ⟨fun _ => rfl, fun h => Eq.symm h, fun h k => Eq.trans h k⟩

def Knows {W A : Type} (p : W → A) (ok : W → Prop) (w : W) (q : W → Prop) :=
  ∀ v, ok v → Same p w v → q v

theorem collision {W A : Type} {p : W → A} {ok : W → Prop}
    {u v : W} {q : W → String} (hu : ok u) (hv : ok v)
    (e : Same p u v) (ne : q u ≠ q v) :
    (¬ ∃ s, Knows p ok u (fun w => q w = s)) ∧
    (∀ read : A → String, ¬ ∀ w, ok w → read (p w) = q w) := by
  constructor
  · rintro ⟨_, h⟩
    exact ne ((h u hu rfl).trans (h v hv e).symm)
  · intro read h
    exact ne (((h u hu).symm.trans (congrArg read e)).trans (h v hv))

structure World where
  row : Input
  intent : String

/-- 比路由器更強：連不合格事件和完整有序歷史都給；只遮住舊表標籤與意圖。 -/
def rich (w : World) : Input := { w.row with oldFake := none }

abbrev fresh := Origin.timely

def CDN (w : World) : Prop :=
  w.row.named = false ∧ w.row.mapped = none ∧ w.row.inPool = false ∧
  fresh w.row w.row.sniff = none ∧ w.intent ∈ w.row.history

theorem cdn_ambiguous (x : Input) (a b : String) (hne : a ≠ b)
    (hr : x.named = false) (hm : x.mapped = none) (hp : x.inPool = false)
    (hs : fresh x x.sniff = none) (ha : a ∈ x.history) (hb : b ∈ x.history) :
    (¬ ∃ s, Knows rich CDN ⟨x,a⟩ (fun w => w.intent = s)) ∧
    (∀ read : Input → String, ¬ ∀ w, CDN w → read (rich w) = w.intent) :=
  collision (v := World.mk x b) (q := World.intent)
    ⟨hr,hm,hp,hs,ha⟩ ⟨hr,hm,hp,hs,hb⟩ rfl hne

def Stale (w : World) : Prop :=
  w.row.named = false ∧ w.row.oldFake = some w.intent ∧
  w.row.mapped ≠ some w.intent ∧ (w.row.inPool = true ∨ w.row.mapped ≠ none)

def prior (x : Input) (s : String) : World := ⟨{ x with oldFake := some s }, s⟩

/-- 遺失且仍在池內，或已重配（新表即使不在池內也優先）。 -/
theorem stale_ambiguous (x : Input) (a b : String) (hne : a ≠ b)
    (hr : x.named = false) (ha : x.mapped ≠ some a) (hb : x.mapped ≠ some b)
    (hp : x.inPool = true ∨ x.mapped ≠ none) :
    (¬ ∃ s, Knows rich Stale (prior x a) (fun w => w.intent = s)) ∧
    (∀ read : Input → String, ¬ ∀ w, Stale w → read (rich w) = w.intent) :=
  collision (v := prior x b) (q := World.intent)
    ⟨hr,rfl,ha,hp⟩ ⟨hr,rfl,hb,hp⟩ rfl hne

theorem declaration_not_intent (x : Input) (s : String)
    (h : fresh x x.sniff = some s) :
    Knows rich (fun _ => True) ⟨x,s⟩
      (fun w => fresh w.row w.row.sniff = some s) ∧
    ¬ Knows rich (fun _ => True) ⟨x,s⟩ (fun w => w.intent = s) := by
  constructor
  · intro v _ e
    exact (congrArg (fun r : Input => fresh r r.sniff) e).symm.trans h
  · intro k
    have h₁ : "a" = s := k ⟨x,"a"⟩ trivial rfl
    have h₂ : "b" = s := k ⟨x,"b"⟩ trivial rfl
    exact (by decide : "a" ≠ "b") (h₁.trans h₂.symm)

/- 每欄的「證據內容」世界：缺值不指向某個特定字串。
   fallback 是邏輯補全，不是缺失時替 Rust 猜的值。 -/
structure Slot where
  evidence : Option String
  fallback : String

def content (w : Slot) := w.evidence.getD w.fallback

def Certain (e : Option String) (s : String) : Prop :=
  Knows Slot.evidence (fun _ => True) ⟨e,""⟩ (fun w => content w = s)

theorem certain_iff (e : Option String) (s : String) :
    Certain e s ↔ e = some s := by
  constructor
  · intro k
    cases e with
    | some t => exact congrArg some (show t = s from k ⟨some t,""⟩ trivial rfl)
    | none =>
      have ha : "a" = s := k ⟨none,"a"⟩ trivial rfl
      have hb : "b" = s := k ⟨none,"b"⟩ trivial rfl
      exact False.elim ((by decide : "a" ≠ "b") (ha.trans hb.symm))
  · rintro rfl w _ h
    change some s = w.evidence at h
    simp [content, ← h]

/-- 不僅不能虛報，也不能隱瞞已知。 -/
def Reports (e out : Option String) := ∀ s, out = some s ↔ Certain e s

theorem reports_iff (e out : Option String) : Reports e out ↔ out = e := by
  constructor
  · intro h
    cases out with
    | some s => exact ((certain_iff e s).mp ((h s).mp rfl)).symm
    | none =>
      cases e with
      | none => rfl
      | some s => exact (h s).mpr ((certain_iff _ _).mpr rfl)
  · rintro rfl s
    exact (certain_iff _ _).symm

/-- D 不重寫來源政策；只觀察 A 的報告投影。 -/
abbrev Evidence := Interconn.Rules.Observation
def cut (x : Input) : Option Evidence :=
  if Origin.Lost x then none else
  let p := Origin.search x .app
  some ⟨p.map Proc.name,p.bind Proc.path,Origin.search x .matchName,Origin.search x .address⟩

def ReportAt (e : Option Evidence) (y : Out) : Prop :=
  match e,y with
  | none, none => True
  | some c,some v =>
      Reports c.domain v.domain ∧ Reports c.ip v.ip ∧
      (Reports c.process v.process ∧ Reports c.path v.path) ∧ Origin.Bound v
  | _,_ => False

theorem report_iff (x : Input) (y : Out) :
    Origin.Valid x y ↔ ReportAt (cut x) y := by
  by_cases h : Origin.Lost x <;> cases y <;>
    simp [Origin.Valid, Origin.exact_iff, ReportAt, cut, h, reports_iff]

theorem recover {x : Input} {y : Out} (h : Origin.Valid x y) :
    y.map View.obs = cut x := by
  have hr := (report_iff x y).mp h
  cases hc : cut x <;> rw [hc] at hr <;> cases y <;>
    simp [ReportAt,reports_iff,View.obs] at hr ⊢
  obtain ⟨d,i,⟨p,q⟩,_⟩ := hr
  rw [p,q,d,i]

/-- 無計畫是一個存在見證，不是另一台要求工程實作模仿的求值器。 -/
def probe (c : Option Evidence) : Out :=
  c.map fun e => ⟨e.process,e.path,e.domain,e.ip,none⟩

theorem probe_valid (x : Input) : Origin.Valid x (probe (cut x)) := by
  rw [report_iff]
  cases cut x with
  | none => trivial
  | some e =>
    cases e with
    | mk p q d i => cases i <;> simp [ReportAt,probe,reports_iff,Origin.Bound]

theorem full_abstraction (x z : Input) :
    Same cut x z ↔ ∀ y, Origin.Valid x y ↔ Origin.Valid z y := by
  constructor
  · intro e y; rw [report_iff,report_iff z,show cut x = cut z from e]
  · intro h
    exact (recover (probe_valid x)).symm.trans (recover ((h _).mp (probe_valid x)))

theorem known_but_forbidden (x : Input) (s : String) (r : Origin.RealIP x)
    (hs : fresh x x.sniff = none) (mem : s ∈ x.history) :
    Knows rich CDN ⟨x,s⟩ (fun w => s ∈ w.row.history) ∧
    ∀ v : View, v.domain = some s → ¬ Origin.Valid x (some v) := by
  constructor
  · intro v _ e
    have he := congrArg Input.history (show rich ⟨x,s⟩ = rich v from e)
    change x.history = v.row.history at he
    exact he ▸ mem
  · intro v hd h
    have hit : fresh x x.sniff = some s := Origin.timely_iff.mpr ((Origin.real_source h r).mp hd)
    rw [hs] at hit; contradiction
end Worlds

/-! 銜接 • 同一觀測不攜帶解析資格；有資格不代表讀取行為已被認證。 -/
namespace Joint


/-- An explicit target and a sniffed hint can have identical observations,
    identical Hosts and even the same concrete planned address. -/
def hint : Input := ⟨7, false, false, "192.0.2.4", false, none, none, [],
  some ⟨7,true,"s.test"⟩, none, [("s.test","192.0.2.4")],false,none⟩
def explicitTarget : Input := {hint with named := true, target := "s.test", sniff := none}
def output : View := ⟨none,none,some "s.test",some "192.0.2.4",some "192.0.2.4"⟩

theorem differentUses :
    Origin.Valid hint (some output) ∧ Origin.Valid explicitTarget (some output) ∧
    Origin.Grant hint .matchName "s.test" ∧ ¬ Origin.Grant hint .resolve "s.test" ∧
    Origin.Grant explicitTarget .resolve "s.test" :=
  ⟨Origin.sound (by decide),Origin.sound (by decide),
   Origin.Grant.hint (f := ⟨7,true,"s.test"⟩) ⟨rfl,rfl,rfl⟩ rfl ⟨rfl,rfl⟩,
   Origin.real_no_resolve ⟨rfl,rfl,rfl⟩,Origin.Grant.explicitName (x := explicitTarget) rfl⟩

theorem noPermissionDecoder :
    ¬ ∃ read : View → Prop, ∀ x v, Origin.Valid x (some v) →
      (read v ↔ Origin.Grant x .resolve "s.test") := by
  obtain ⟨hh,he,_,deny,allow⟩ := differentUses
  rintro ⟨read,h⟩
  exact deny ((h hint output hh).mp ((h explicitTarget output he).mpr allow))

/-- 聲明必須報告，但不能升格為解析目標或已確認的意圖。 -/
theorem declarationLimit (x : Input) (s : String) (real : Origin.RealIP x)
    (seen : Worlds.fresh x x.sniff = some s) {v : View} (ok : Origin.Valid x (some v)) :
    v.domain = some s ∧ ¬ Origin.Grant x .resolve s ∧
    ¬ Worlds.Knows Worlds.rich (fun _ => True) ⟨x,s⟩ (fun w => w.intent = s) := by
  refine ⟨?_,Origin.real_no_resolve real,(Worlds.declaration_not_intent x s seen).2⟩
  exact (Origin.real_source ok real).mpr (Origin.timely_iff.mp seen)

/-- The input and the visible result can be identical even if two derivations
    take the name from different places. This is a statement about the observer. -/
inductive ReadSite where | sniff | hosts
def readName (x : Input) (r : ReadSite) : Option String :=
  match r with
  | .sniff => x.sniff.map Fact.value
  | .hosts => x.hosts.head?.map Prod.fst

def observed (x : Input) (r : ReadSite) : Input × View :=
  (x,{output with domain := readName x r})

theorem noReadDecoder :
    ¬ ∃ read : Input × View → Prop, ∀ r, read (observed hint r) ↔ r = .sniff := by
  rintro ⟨read,h⟩
  have hit : read (observed hint .hosts) := (h .sniff).mpr rfl
  have : ReadSite.hosts = .sniff := (h .hosts).mp hit
  contradiction

def varied := {hint with hosts := [("other.test","192.0.2.4")]}
theorem separates :
    Origin.Valid varied (some (observed varied .sniff).2) ∧
    ¬ Origin.Valid varied (some (observed varied .hosts).2) := by
  refine ⟨Origin.sound (by decide), ?_⟩
  rw [← Origin.reflectCheck]
  decide

/-- A × C × D：交付屬本流且在當次讀取之前 → 應報、不可升格、不可推知。 -/
theorem deliveredLimit {E : Type} (g : Causal.Graph E) (x : Input) (t : Causal.Trace E)
    (d : Causal.Delivery E String) (slot : t.sniff = some d)
    (real : Origin.RealIP (Causal.cutInput g x t)) (same : d.flow = x.flow)
    (pre : g.hb d.event t.cut = true) {v : View} (ok : Causal.Admits g x t (some v)) :
    v.domain = some d.data ∧ ¬ Origin.Grant (Causal.cutInput g x t) .resolve d.data ∧
    ¬ Worlds.Knows Worlds.rich (fun _ => True)
      ⟨Causal.cutInput g x t,d.data⟩ (fun w => w.intent = d.data) := by
  have grant := (Causal.predecessorUse g x t d slot real).1.mpr ⟨same,pre⟩
  have h : Origin.Valid (Causal.cutInput g x t) (some v) := ok
  exact declarationLimit _ _ real (Origin.timely_iff.mpr
    ((Origin.real_source h real).mp ((h.2.1 d.data).mpr grant))) h
end Joint

/-! 與 IRM-1 銜接。成功才能建立 Frame，保留獨立提供的配置與手選。 -/
namespace IRM
open Interconn.Configuration Interconn.Routing
def frame (c : Config) (intent : Execution.Intent) (y : Out) : Option (Execution.Frame c) :=
  y.map fun v => ⟨v.obs,intent⟩

def Certified (x : Input) := {y : Out // Origin.Valid x y}
def bind (x : Input) (c : Config) (intent : Execution.Intent) (y : Certified x) :=
  frame c intent y.val

theorem stop_iff (x : Input) (c : Config) (i : Execution.Intent) (y : Certified x) :
    bind x c i y = none ↔ Origin.Lost x := by
  rcases y with ⟨_|v,h⟩
  · exact ⟨fun _ => h,fun _ => rfl⟩
  · exact ⟨fun bad => (by cases bad),fun bad => (h.1 bad).elim⟩

theorem ordinary_fixed (x : Input) (c : Config) (lang : Rules.Language)
    {v w : View} (p : Origin.Valid x (some v)) (q : Origin.Valid x (some w)) :
    Rules.ordinary lang c v.obs = Rules.ordinary lang c w.obs := by
  rw [Origin.obs_unique p q]

theorem noProcessHit {x : Input} {v : View} (ok : Origin.Valid x (some v))
    (empty : ∀ p, ¬ Origin.Grant x .app p)
    (a : Rules.Predicate) (f : String → Bool) (needs : a.process = some f) :
    Rules.test a v.obs = false := by
  obtain ⟨p,h,e,_⟩ := ok.2.2.2.1
  rw [(Origin.absent h).mpr empty] at e
  exact Rules.missing_process a f needs e

/-- 新的對照義務：Subject 內每個業務 DNS 問題都來自可解析的目標。
    EX-A 原來只核對同名和問題清單，不能從清單自身推出這個義務。 -/
def Scoped (x : Input) (s : Execution.Subject) : Prop :=
  ∀ q ∈ s.questions, Origin.Grant x .resolve q.name

theorem noRealDNS {x : Input} (r : Origin.RealIP x)
    {c : Config} {p : Execution.Policy} {f : Execution.Frame c}
    {out : Option (Slot c)} {s : Execution.Subject} (sc : Scoped x s)
    {src : Execution.Origin c} {q : Execution.Query} {ch : Execution.Channel} :
    ¬ Execution.Justified p f out s src (.dns q ch) := by
  intro h
  exact Origin.real_no_resolve r (sc q h.2.1.2)

/-- A2 指出配置交付；F2 指出觀測。兩者不共用同一個時間秩。 -/
theorem acquiredFrame {n : Nat} {h : History n} {emit : Publishes}
    (ok : Linearizable emit h) {r : Fin n} {c : Config} (rd : (h.event r).read = some c)
    {x : Input} (intent : Execution.Intent) (y : Certified x)
    {f : Execution.Frame c} (used : bind x c intent y = some f) :
    (∃ w d, (h.event w).op = .activate d ∧ d ∈ h.deliveries ∧ d.snapshot = c ∧
      d.atTick ≤ (h.event r).span.finish) ∧
      some f.observation = Worlds.cut x ∧ f.intent = intent := by
  refine ⟨acquired_origin ok rd, ?_⟩
  obtain ⟨_|v,valid⟩ := y
  · cases used
  · have eq : (⟨v.obs,intent⟩ : Execution.Frame c) = f := Option.some.inj used
    subst f
    exact ⟨Worlds.recover valid,rfl⟩
end IRM
end Interconn.Obs
