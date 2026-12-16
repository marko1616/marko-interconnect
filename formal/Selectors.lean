import Execution
/-! F1 • 靜態單選。身份按帶標籤的鍵比較，不按顯示名、可達性或連線等價比較。
    SEL-D1–D6 對應 Selectors.md。rank 是完整引用的下降見證，不是配置欄位。 -/
namespace Interconn.Selectors
open Interconn.Execution Interconn.Configuration Interconn.Routing

inductive Member where
  | node (id : String)
  | group (key : String)
  deriving DecidableEq, Repr

/-- SEL-D1 已編譯的有限圖；members 在 keys 外的值無語義。 -/
structure Graph where
  keys : List String
  nodes : List String
  members : String → List Member
  point : (k : {s // s ∈ keys}) → {m // m ∈ members k.val}
  rank : String → Nat
  known : ∀ k ∈ keys, ∀ n, Member.node n ∈ members k → n ∈ nodes
  down : ∀ k ∈ keys, ∀ j, Member.group j ∈ members k → j ∈ keys ∧ rank j < rank k

abbrev Key (g : Graph) := {s // s ∈ g.keys}
abbrev Node (g : Graph) := {s // s ∈ g.nodes}
abbrev S (g : Graph) (k : Key g) := {m // m ∈ g.members k.val}
/-- SEL-D2 意圖與有效選擇是兩個不同的依賴積。 -/
abbrev Choice (g : Graph) := (k : Key g) → Option (S g k)
abbrev Eff (g : Graph) := (k : Key g) → S g k
variable {g : Graph}

def eps (c : Choice g) : Eff g := fun k => (c k).getD (g.point k)
def eta (e : Eff g) : Choice g := fun k => some (e k)
def blank (g : Graph) : Choice g := fun _ => none

-- SEL-T1
theorem split_epi (e : Eff g) : eps (eta e) = e := rfl

theorem lossy (k : Key g) :
    blank g ≠ eta g.point ∧ eps (blank g) = eps (eta g.point) := by
  refine ⟨fun h => ?_, rfl⟩
  have h0 := congrFun h k
  simp [blank, eta] at h0

/-- SEL-D3 以子型別攜帶終點存在或下一跳嚴降的證據。 -/
abbrev Next (g : Graph) (k : Key g) :=
  Sum (Node g) {j : Key g // g.rank j.val < g.rank k.val}

def step (k : Key g) (m : S g k) : Next g k :=
  match m with
  | ⟨.node n, h⟩ => .inl ⟨n, g.known _ k.property n h⟩
  | ⟨.group j, h⟩ =>
    let d := g.down _ k.property j h
    .inr ⟨⟨j, d.1⟩, d.2⟩

def fold {X : Type} (a : Key g → Node g → X) (b : Key g → X → X)
    (e : Eff g) (k : Key g) : X :=
  match step k (e k) with
  | .inl n => a k n
  | .inr j => b k (fold a b e j.val)
termination_by g.rank k.val
decreasing_by exact j.property

def eval (e : Eff g) := fold (fun _ n => n) (fun _ x => x) e
def trail (e : Eff g) := fold (fun k _ => [k]) (fun k xs => k :: xs) e

def rhs (e : Eff g) (f : Key g → Node g) (k : Key g) : Node g :=
  match step k (e k) with
  | .inl n => n
  | .inr j => f j.val

-- SEL-T2
theorem equation (e : Eff g) (k : Key g) : eval e k = rhs e (eval e) k := by
  unfold eval rhs
  rw [fold]

theorem unique (e : Eff g) (f : Key g → Node g)
    (h : ∀ k, f k = rhs e f k) : f = eval e := by
  funext k
  induction k using (measure fun k : Key g => g.rank k.val).wf.induction with
  | h k ih =>
    rw [h k, equation e k]
    unfold rhs
    cases step k (e k) with
    | inl => rfl
    | inr j => exact ih j.val j.property

theorem trail_eq (e : Eff g) (k : Key g) : trail e k =
    k :: (match step k (e k) with
      | .inl _ => []
      | .inr j => trail e j.val) := by
  unfold trail
  rw [fold]
  cases step k (e k) <;> rfl

/-- SEL-T3 舊路徑上所有局部讀值不變，則整條軌跡和葉均不變。 -/
theorem local_path (e u : Eff g) (k : Key g) :
    (∀ j ∈ trail e k, e j = u j) →
    eval e k = eval u k ∧ trail e k = trail u k := by
  induction k using (measure fun k : Key g => g.rank k.val).wf.induction with
  | h k ih =>
    intro same
    rw [trail_eq] at same
    have hk := same k (by simp)
    rw [equation e k, equation u k, trail_eq e k, trail_eq u k]
    unfold rhs
    rw [← hk]
    cases hs : step k (e k) with
    | inl => exact ⟨rfl, rfl⟩
    | inr j =>
      rw [hs] at same
      obtain ⟨a,b⟩ := ih j.val j.property (fun l hl => same l (List.mem_cons_of_mem _ hl))
      exact ⟨a, congrArg (List.cons k) b⟩

/-- SEL-D4 不看目前意圖，只問某條結構路徑能否到達。 -/
inductive Reaches (g : Graph) : Key g → Node g → Prop
  | stop {k n} (m : S g k) : step k m = .inl n → Reaches g k n
  | via {k n} (m : S g k) (j : {j : Key g // g.rank j.val < g.rank k.val}) :
      step k m = .inr j → Reaches g j.val n → Reaches g k n

theorem origin (e : Eff g) (k : Key g) : Reaches g k (eval e k) := by
  induction k using (measure fun k : Key g => g.rank k.val).wf.induction with
  | h k ih =>
    rw [equation]
    unfold rhs
    cases hs : step k (e k) with
    | inl => exact .stop _ hs
    | inr j => exact .via _ j hs (ih j.val j.property)

theorem trail_rank (e : Eff g) (k : Key g) :
    ∀ l ∈ trail e k, g.rank l.val ≤ g.rank k.val := by
  induction k using (measure fun k : Key g => g.rank k.val).wf.induction with
  | h k ih =>
    rw [trail_eq]
    intro l hl
    rcases List.mem_cons.mp hl with rfl | hl
    · exact Nat.le_refl _
    · cases hs : step k (e k) with
      | inl => simp [hs] at hl
      | inr j =>
        rw [hs] at hl
        exact Nat.le_trans (ih j.val j.property l hl) (Nat.le_of_lt j.property)

def setAt (e : Eff g) (k : Key g) (m : S g k) : Eff g :=
  fun l => if h : k = l then h ▸ m else e l

-- SEL-T4
theorem possible (k : Key g) (n : Node g) :
    Reaches g k n ↔ ∃ e : Eff g, eval e k = n := by
  constructor
  · intro hr
    induction hr with
    | @stop k n m hm =>
      refine ⟨setAt g.point k m, ?_⟩
      rw [equation]
      simp [rhs, setAt, hm]
    | @via k n m j hm _ ih =>
      obtain ⟨e, he⟩ := ih
      have stay := local_path e (setAt e k m) j.val (by
        intro l hl
        have ne : k ≠ l := by
          intro eq
          subst l
          exact Nat.not_le_of_lt j.property (trail_rank e j.val k hl)
        simp [setAt, ne])
      refine ⟨setAt e k m, ?_⟩
      rw [equation]
      have atK : setAt e k m k = m := by simp [setAt]
      simp [rhs, atK, hm, ← stay.1, he]
  · rintro ⟨e, rfl⟩
    exact origin e k


/-- SEL-D5 跨圖共用的偏函數，以 Some 的圖包含為資訊序。 -/
abbrev Raw := String → Option Member
def Sub (a b : Raw) : Prop := ∀ k m, a k = some m → b k = some m
def embed (c : Choice g) : Raw := fun s =>
  if h : s ∈ g.keys then (c ⟨s,h⟩).map Subtype.val else none

def replay (g : Graph) (i : Raw) : Choice g := fun k =>
  match i k.val with
  | none => none
  | some m => if h : m ∈ g.members k.val then some ⟨m,h⟩ else none

def trim (g : Graph) (i : Raw) : Raw := embed (replay g i)

theorem trim_iff (i : Raw) (k : String) (m : Member) :
    trim g i k = some m ↔ i k = some m ∧ k ∈ g.keys ∧ m ∈ g.members k := by
  by_cases hk : k ∈ g.keys
  · cases hi : i k with
    | none => simp [trim, embed, hk, replay, hi]
    | some x =>
      by_cases hx : x ∈ g.members k
      · simp [trim, embed, hk, replay, hi, hx]
        exact fun eq => eq ▸ hx
      · simp [trim, embed, hk, replay, hi, hx]
        exact fun eq => eq ▸ hx
  · simp [trim, embed, hk]

theorem embed_valid (c : Choice g) (k : String) (m : Member) (h : embed c k = some m) :
    k ∈ g.keys ∧ m ∈ g.members k := by
  unfold embed at h
  split at h
  · rename_i hk
    cases he : c ⟨k,hk⟩ with
    | none => simp [he] at h
    | some x =>
      simp [he] at h
      exact ⟨hk, h ▸ x.property⟩
  · contradiction

/-- SEL-T5 嵌入的右伴隨，右側用嵌入誘導的序。 -/
theorem adjunction (c : Choice g) (i : Raw) :
    Sub (embed c) i ↔ Sub (embed c) (embed (replay g i)) := by
  constructor
  · intro h k m h0
    exact (trim_iff (g := g) i k m).mpr ⟨h k m h0, embed_valid c k m h0⟩
  · intro h k m h0
    exact ((trim_iff (g := g) i k m).mp (h k m h0)).1

theorem retract (c : Choice g) : replay g (embed c) = c := by
  funext k
  rcases k with ⟨s, hs⟩
  simp only [replay, embed, dif_pos hs]
  cases c ⟨s,hs⟩ with
  | none => rfl
  | some m => simp [m.property]

theorem idem (i : Raw) : trim g (trim g i) = trim g i := by
  unfold trim
  rw [retract]

/-- SEL-D6 有界讀取。0 步不能讀取當前組，直接節點佔 1 步。 -/
def walk (e : Eff g) : Nat → Key g → Option (Node g)
  | 0, _ => none
  | b+1, k =>
    match step k (e k) with
    | .inl n => some n
    | .inr j => walk e b j.val

-- SEL-T7
theorem budget (e : Eff g) (b : Nat) (k : Key g) :
    walk e b k = if (trail e k).length ≤ b then some (eval e k) else none := by
  induction b generalizing k with
  | zero => rw [walk, trail_eq]; simp
  | succ b ih =>
    rw [walk, trail_eq, equation e k]
    unfold rhs
    cases step k (e k) with
    | inl => simp
    | inr j => simp [ih]

theorem short (e : Eff g) (k : Key g) :
    (trail e k).length ≤ g.rank k.val + 1 := by
  induction k using (measure fun k : Key g => g.rank k.val).wf.induction with
  | h k ih =>
    rw [trail_eq]
    cases step k (e k) with
    | inl => simp
    | inr j =>
      have a := ih j.val j.property
      have b := j.property
      simp only [List.length_cons]
      omega

def leaves (g : Graph) (i : Raw) (b : Nat) (s : String) : List Path :=
  if h : s ∈ g.keys then
    match walk (eps (replay g i)) b ⟨s,h⟩ with
    | some n => [.node n.val]
    | none => []
  else []

theorem singleton (i : Raw) (k : Key g) (b : Nat) (hb : g.rank k.val < b) :
    leaves g i b k.val = [.node (eval (eps (replay g i)) k).val] := by
  have h := Nat.le_trans (short (eps (replay g i)) k) hb
  simp [leaves, k.property, budget, h]

/-- SEL-D6 解釋固定於同一完整來源。Config 的路由切片本身不足以重建組圖。
    只要求外部字串編碼有左逆；不可識別的字串應在進入 Frame 前拒絕。 -/
structure Codec where
  enc : Member → String
  dec : String → Option Member
  round : ∀ m, dec (enc m) = some m

def encode (t : Codec) (c : Choice g) : Intent := fun s => (embed c s).map t.enc
def decode (t : Codec) (i : Intent) : Raw := fun s => (i s).bind t.dec

theorem decode_encode (t : Codec) (c : Choice g) :
    replay g (decode t (encode t c)) = c := by
  have h : decode t (encode t c) = embed c := by
    funext s
    simp only [decode, encode]
    cases embed c s <;> simp [t.round]
  rw [h, retract]

def bindPolicy (p : Policy) (g : Graph) (t : Codec) (b : Nat) : Policy :=
  {p with leaves := fun _ i s => leaves g (decode t i) b s}

theorem group_paths {c : Config} (p : Policy) (t : Codec) (b : Nat)
    (f : Frame c) (i : Slot c) (s : String) (ht : p.target (symbolAt c i) = .group s) :
    paths (bindPolicy p g t b) f i = leaves g (decode t f.intent) b s := by
  simp [paths, bindPolicy, ht]

-- SEL-T6
theorem no_grants {c : Config} (p : Policy) (f : Frame c) (i : Slot c)
    (h : paths p f i = []) (e : Effect) : ¬ Grants p f i e := by
  cases e <;> simp [Grants, h]


/-- SEL-X 非單射在整份有效向量上已發生，任何其後的觀測均無法補回。 -/
theorem no_predictor {X Y : Type} (obs : Eff g → X) (later : Choice g → Y)
    (a b : Choice g) (same : eps a = eps b) (diff : later a ≠ later b) :
    ¬ ∃ f : X → Y, ∀ c, f (obs (eps c)) = later c := by
  rintro ⟨f,h⟩
  exact diff (by rw [← h a, ← h b, same])

namespace Example
open Member
/-- D1、D2。鍵 JP/Video/Music 用小寫；葉以 J1/J2/S1 代替固定 id。 -/
def members (flat : Bool) (s : String) : List Member :=
  if s = "video" then
    if flat then [node "J1", node "J2", node "S1"] else [group "jp", node "S1"]
  else [node "J1", node "J2"]

def demo (flat changed : Bool) : Graph where
  keys := ["jp","video","music"]
  nodes := ["J1","J2","S1"]
  members := members flat
  point := fun k => ⟨if k.val = "video" ∧ flat = false then group "jp"
    else if k.val = "music" ∧ changed = true then node "J2" else node "J1", by
      obtain ⟨k,hk⟩ := k
      simp at hk
      rcases hk with rfl|rfl|rfl <;> cases flat <;> cases changed <;> simp [members]⟩
  rank := fun s => if s = "video" then 1 else 0
  known := by
    intro k hk n hn
    simp at hk
    rcases hk with rfl|rfl|rfl <;> cases flat <;> simp [members] at hn ⊢
    all_goals first | exact hn | exact Or.inr (Or.inr hn) | exact hn.imp_right Or.inl
  down := by
    intro k hk j hj
    simp at hk
    rcases hk with rfl|rfl|rfl <;> cases flat <;> simp [members] at hj ⊢
    subst j
    decide

def before : Raw := fun s => if s = "music" then some (node "J1") else none
def after : Raw := fun s => if s = "jp" then some (node "J2") else before s
def untouched : Raw := fun _ => none

theorem d1 :
    leaves (demo false false) before 32 "video" = [.node "J1"] ∧
    leaves (demo false false) after 32 "video" = [.node "J2"] ∧
    leaves (demo false false) after 32 "music" = [.node "J1"] ∧
    leaves (demo true false) after 32 "video" = [.node "J1"] := by decide

theorem d2 :
    leaves (demo false false) before 32 "music" =
      leaves (demo false false) untouched 32 "music" ∧
    leaves (demo false true) before 32 "music" = [.node "J1"] ∧
    leaves (demo false true) untouched 32 "music" = [.node "J2"] := by decide

theorem d2_loss :
    ¬ ∃ f : (Key (demo false false) → Node (demo false false)) → List Path,
      ∀ c : Choice (demo false false),
        f (eval (eps c)) = leaves (demo false true) (embed c) 32 "music" := by
  apply no_predictor eval (fun c => leaves (demo false true) (embed c) 32 "music")
    (replay _ before) (replay _ untouched)
  · funext k
    obtain ⟨s,h⟩ := k
    change s ∈ ["jp","video","music"] at h
    simp at h
    rcases h with rfl|rfl|rfl <;> rfl
  · decide
end Example


/-- 一個具體的、可逆的 IRM-1 字串橋接。成員本身可以含冒號。 -/
def tagged : Codec where
  enc m := match m with
    | .node n => String.mk ('n' :: ':' :: n.toList)
    | .group j => String.mk ('g' :: ':' :: j.toList)
  dec s := match s.toList with
    | 'n' :: ':' :: xs => some (.node (String.mk xs))
    | 'g' :: ':' :: xs => some (.group (String.mk xs))
    | _ => none
  round m := by cases m <;> rfl

/-- SEL-T6 已知來源組、合法編碼及足夠預算，組目標只有原選擇求出的葉。 -/
theorem authorized {c : Config} (p : Policy) (t : Codec) (b : Nat)
    (f : Frame c) (i : Slot c) (k : Key g) (a : Choice g)
    (ht : p.target (symbolAt c i) = .group k.val)
    (hi : f.intent = encode t a) (hb : g.rank k.val < b) :
    paths (bindPolicy p g t b) f i = [.node (eval (eps a) k).val] := by
  rw [group_paths p t b f i k.val ht, singleton _ k b hb, hi, decode_encode]

/-- SEL-T7 能以 b 次讀完所有分支的結構判定，不查手選。 -/
def fits (g : Graph) : Nat → Key g → Prop
  | 0, _ => False
  | b+1, k => ∀ m : S g k, match step k m with
      | .inl _ => True
      | .inr j => fits g b j.val

theorem all_paths (b : Nat) (k : Key g) :
    fits g b k ↔ ∀ e : Eff g, (trail e k).length ≤ b := by
  induction b generalizing k with
  | zero =>
    simp only [fits, false_iff]
    intro h
    have h0 := h g.point
    rw [trail_eq] at h0
    simp at h0
  | succ b ih =>
    rw [fits]
    constructor
    · intro ok e
      have he := ok (e k)
      rw [trail_eq]
      cases hs : step k (e k) with
      | inl => simp
      | inr j =>
        rw [hs] at he
        exact Nat.succ_le_succ ((ih j.val).mp he e)
    · intro ok m
      cases hs : step k m with
      | inl => trivial
      | inr j =>
        apply (ih j.val).mpr
        intro e
        have stay := local_path e (setAt e k m) j.val (by
          intro l hl
          have ne : k ≠ l := by
            intro eq
            subst l
            exact Nat.not_le_of_lt j.property (trail_rank e j.val k hl)
          simp [setAt, ne])
        have whole := ok (setAt e k m)
        have atK : setAt e k m k = m := by simp [setAt]
        rw [trail_eq, atK, hs] at whole
        rw [stay.2]
        exact Nat.le_of_succ_le_succ whole


/-- SEL-T7 組高度：每個直接節點貢獻 0；每條引用貢獻 1 加子組高度。
    對有限列表取最大。rank 只作遞迴下降見證，不參與數值。 -/
def peak {α : Type} (cost : α → Nat) : List α → Nat
  | [] => 0
  | x :: xs => max (cost x) (peak cost xs)

theorem peak_le {α : Type} (cost : α → Nat) (xs : List α) (b : Nat) :
    peak cost xs ≤ b ↔ ∀ x ∈ xs, cost x ≤ b := by
  induction xs with
  | nil => simp [peak]
  | cons x xs ih => simp [peak, Nat.max_le, ih]

def height (g : Graph) (k : Key g) : Nat :=
  peak (fun m : S g k =>
    match step k m with
    | .inl _ => 0
    | .inr j => height g j.val + 1) (g.members k.val).attach
termination_by g.rank k.val
decreasing_by exact j.property

theorem fits_height (b : Nat) (k : Key g) :
    fits g b k ↔ height g k < b := by
  induction b generalizing k with
  | zero => simp [fits]
  | succ b ih =>
    rw [fits, height, Nat.lt_succ_iff, peak_le]
    constructor
    · intro h m _
      have h0 := h m
      cases hs : step k m with
      | inl => exact Nat.zero_le _
      | inr j =>
        rw [hs] at h0
        exact (ih j.val).mp h0
    · intro h m
      have h0 := h m (by simp)
      cases hs : step k m with
      | inl => trivial
      | inr j =>
        rw [hs] at h0
        exact (ih j.val).mpr h0

theorem height_iff (b : Nat) (k : Key g) :
    (∀ e : Eff g, walk e b k ≠ none) ↔ height g k < b := by
  rw [← fits_height, all_paths]
  apply forall_congr'
  intro e
  rw [budget]
  split <;> simp_all


/-- SEL-D2 固定一欄，尊重手選的消去函數與基點一一對應。 -/
def fill {α : Type} (d : α) : Option α → α := fun x => x.getD d

theorem fill_point {α : Type} (d : α) : fill d none = d := rfl

theorem fill_manual {α : Type} (d x : α) : fill d (some x) = x := rfl

theorem fill_unique {α : Type} (f : Option α → α) (manual : ∀ x, f (some x) = x) :
    f = fill (f none) := by
  funext x
  cases x with
  | none => rfl
  | some x => exact manual x

theorem eps_fill (c : Choice g) (k : Key g) :
    eps c k = fill (g.point k) (c k) := rfl

end Interconn.Selectors
