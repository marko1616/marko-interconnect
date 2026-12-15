import Std

/-! Interconn · Configuration.md. Routing slice of a source configuration.
    All obligations are predicates; no global Lean axiom or parser is assumed.

    解釋契約（規範性文字，不是 Lean 已證的程式精化）：下列值均從原始輸入、
    對外交付與實際消費結果獨立取得，不可事後挑選一組方便證明的值。
    String 按值比較；跨端須使用同一套來源標識與符號編碼，不得把語義不同的
    內容編成同一符號。符號的執行效果、解析器與網路協議不在此模型。 -/
namespace Interconn.Configuration

/- CFG-D1: named source declarations and the bound rows. -/
/-- CFG-D1 一條來源規則的有效內容（填入來源格式的缺省值後）。
    test 是完整匹配條件的符號，不是本次命中結果；action 是指定目標，不是
    最後選到的節點；dns 是模式而非 DNS 答案；mandatory 在此僅限制排列。
    四欄均相同才是相同 Body；規則鍵與顯示名不屬於 Body。 -/
structure Body where
  test : String      -- uninterpreted label for the predicate
  action : String    -- uninterpreted symbolic target
  dns : String
  mandatory : Bool

/-- CFG-D1 來源策略的有序引用鍵與 Final 符號動作。不是排序後的生成物。
    列表的長度、順序、每個鍵及 Final 都參與相等性。 -/
structure PolicyText where
  refs : List String
  fallback : String

/-- CFG-D1 一份固定的來源路由切片，三張偏映射按查詢結果解釋。
    defs、policies 用來源鍵；binding 用裝置和 variant，none 代表未定義。
    不代表 JSON 位元組、當前執行狀態或從客戶端輸出逆推的檔案。 -/
structure File where
  defs : String → Option Body
  policies : String → Option PolicyText
  binding : String → String → Option String  -- device, variant ↦ policy key

/-- CFG-D1 一份綁定結果的抽象值。逐項比較有序 (來源鍵, Body) 以及 Final。
    不含交付/生效事件身份；同值可多次生效。非原生指令、快取或 UI 列表。 -/
structure Config where
  rows : List (String × Body)
  fallback : String

/- CFG-D2. -/
/-- CFG-D2 唯一允許的來源解釋：固定裝置和 variant，逐位置忠實展開列表。
    缺引不得跳過，不能由顯示名代替來源鍵；不要求未引用內容也合法。 -/
def Bound (f : File) (device variant : String) (c : Config) : Prop :=
  ∃ k p, f.binding device variant = some k ∧ f.policies k = some p ∧
    c.rows.map Prod.fst = p.refs ∧ c.fallback = p.fallback ∧
    ∀ row ∈ c.rows, f.defs row.1 = some row.2

/- CFG-D3: admissibility of the order. -/
/-- CFG-D3 同一策略中前一項為 normal 時，後一項不得為 mandatory。 -/
def EarlierOK (a b : String × Body) : Prop :=
  a.2.mandatory = true ∨ b.2.mandatory = false
instance (a b : String × Body) : Decidable (EarlierOK a b) := by
  unfold EarlierOK; infer_instance

/-- CFG-D3 僅順序切片的合法域：至多 256 個不重複引用，mandatory 在前。
    不是完整格式驗證，也不是每個平台必須接受的配置集合。 -/
def Valid (c : Config) : Prop :=
  c.rows.length ≤ 256 ∧ (c.rows.map Prod.fst).Nodup ∧ c.rows.Pairwise EarlierOK

/- CFG-D4: the source coordinate system. The last slot is NOT a matching rule yet. -/
/-- CFG-D4 一個指定 Config 中的來源位置，非生成行號。最後一格留給 Final。
    即使列表等長，配置值不同也不直接共用位置。相同配置值的兩次生效
    共享座標系，但不是同一事件。不能把裸下標重包成新配置的命中證據。 -/
structure Slot (c : Config) where
  val : Nat
  isLt : val < c.rows.length + 1
  deriving DecidableEq

theorem Slot.ext {c : Config} {i j : Slot c} (e : i.val = j.val) : i = j := by
  cases i; cases j; congr

/-- 保留位；是否參賽見 Routing.live。 -/
def last (c : Config) : Slot c := ⟨c.rows.length, by omega⟩
/-- 同一份配置內的來源先後。 -/
def pos {c : Config} (a b : Slot c) : Prop := a.val < b.val

/-- CFG-A1 的關係 E。某端把 c 作為原始 f 對 d、v 的成功交付結果；
    必須覆蓋全部真實交付，不能省略不符者。拒絕、下載通知、開始生效
    和落盤不是此關係的定義。E 沒有次數、時間，不能充當某次交付的收據。 -/
abbrev Publishes := File → String → String → Config → Prop

/-- CFG-A1 交付忠實性。只限制成功交付，不承諾成功，也不表示已生效。 -/
def Faithful (emit : Publishes) : Prop :=
  ∀ {f d v c}, emit f d v c → Bound f d v c ∧ Valid c

/- CFG-T1: the same references retrieve the same bodies.
   Helper and proofs, not additional input requirements. -/
private theorem lift₂ {X Y Z : Type} (f : X → Y → Z) {x x' : X} {y y' : Y}
    (hx : x = x') (hy : y = y') : f x y = f x' y' := by rw [hx,hy]

theorem same_rows (f : File) (xs ys : List (String × Body))
    (keys : xs.map Prod.fst = ys.map Prod.fst)
    (hx : ∀ r ∈ xs, f.defs r.1 = some r.2)
    (hy : ∀ r ∈ ys, f.defs r.1 = some r.2) : xs = ys := by
  induction xs generalizing ys with
  | nil => simpa using keys.symm
  | cons x xs ih =>
    cases ys with
    | nil => simp at keys
    | cons y ys =>
      simp only [List.map_cons, List.cons.injEq] at keys
      have he := hx x (by simp)
      rw [keys.1, hy y (by simp)] at he
      exact lift₂ List.cons (Prod.ext keys.1 (Option.some.inj he.symm))
        (ih ys keys.2 (fun r h => hx r (by simp [h])) (fun r h => hy r (by simp [h])))

theorem bind_unique {f : File} {d v : String} {a b : Config}
    (ha : Bound f d v a) (hb : Bound f d v b) : a = b := by
  obtain ⟨k,p,hk,hp,ka,fa,da⟩ := ha
  obtain ⟨l,q,hl,hq,kb,fb,db⟩ := hb
  have kl := Option.some.inj (hk.symm.trans hl)
  subst l
  have pq := Option.some.inj (hp.symm.trans hq)
  subst q
  cases a; cases b
  exact lift₂ Config.mk (same_rows f _ _ (ka.trans kb.symm) da db)
    (fa.trans fb.symm)

/-- Different devices and variants may bind to the very same source policy. -/
theorem shared_binding {f : File} {d v d₂ v₂ : String} {a b : Config}
    (same : f.binding d v = f.binding d₂ v₂) (ha : Bound f d v a) (hb : Bound f d₂ v₂ b) :
    a = b := by
  apply bind_unique ha
  unfold Bound at hb ⊢
  rwa [same]

/- CFG-T2: CFG-A1 applied to two implementations. -/
theorem publication_agreement {x y : Publishes} (hx : Faithful x) (hy : Faithful y)
    {f : File} {d v d₂ v₂ : String} {a b : Config}
    (same : f.binding d v = f.binding d₂ v₂)
    (xa : x f d v a) (yb : y f d₂ v₂ b) : a = b :=
  shared_binding same (hx xa).1 (hy yb).1

/- CFG-T3: being last concerns rank only, not activation. -/
theorem before_final {c : Config} {a : Slot c} (ha : a ≠ last c) : pos a (last c) := by
  have ne : a.val ≠ c.rows.length := fun h => ha (Slot.ext h)
  change a.val < c.rows.length
  have := a.isLt
  omega

/-- CFG-D4 按同一配置解釋來源位置的符號動作。讀表，不是執行承諾。 -/
def symbolAt (c : Config) (i : Slot c) : String :=
  match c.rows[i.val]? with
  | some row => row.2.action
  | none => c.fallback

theorem final_symbol (c : Config) : symbolAt c (last c) = c.fallback := by
  simp [symbolAt, last, List.getElem?_eq_none]

/- CFG-T4: non-vacuity example. These values are NOT normative defaults. -/
namespace Example
def app : Body := ⟨"P", "SG", "follow-route", false⟩
def web : Body := ⟨"d", "HK", "follow-route", false⟩
def toy : Config := ⟨[("app",app),("web",web)],"Direct"⟩
def file : File where
  defs k := if k = "app" then some app else if k = "web" then some web else none
  policies k := if k = "work" then some ⟨["app","web"],"Direct"⟩ else none
  binding d v := if (d = "desktop" ∨ d = "laptop") ∧ v = "canonical" then some "work" else none

theorem fits : Valid toy ∧ Bound file "desktop" "canonical" toy ∧
    Bound file "laptop" "canonical" toy := by
  constructor
  · unfold Valid toy; decide
  · constructor
    all_goals
      refine ⟨"work",⟨["app","web"],"Direct"⟩,by decide,rfl,rfl,rfl,?_⟩
      simp [toy,file]

theorem satisfiable :
    ∃ emit : Publishes, Faithful emit ∧ emit file "desktop" "canonical" toy :=
  ⟨fun f d v c => Bound f d v c ∧ Valid c, fun h => h, fits.2.1, fits.1⟩

end Example
end Interconn.Configuration

namespace Interconn.Configuration

/-! CFG-D5–D8 / CFG-A2。同一執行域 = 同一客戶端內共用一個活動
    策略的裝置、variant 與一次運行期。不能按讀取執行緒或版本拆域。
    量化於從空狀態開始、有限且操作已結束的完整歷史；啟動載入也要生效。
    不涉及崩潰時未完成操作、跨端時鐘、跨重啟耐久性或何時必須更新。 -/

/-- CFG-D5 快照只觀察綁定配置值；不含生效事件身份、鎖或記憶體地址。
    不在建構子內預設 Bound 或 Valid：否則不能表述 A1 的反例。 -/
abbrev Snapshot := Config

/-- CFG-D5 與來源一同記錄一次已完成交付。
    atTick 是交付完成的證據序位，不是版本號。等值記錄可重複；
    是否在本域交付過看 History.deliveries，不以 Bound 或 E 推測。 -/
structure Delivery where
  source : File
  snapshot : Snapshot
  atTick : Nat

/-- CFG-D6 同一段歷史內的邏輯事件序位，保留能觀察到的先後，非牆鐘。
    已知先完成再開始必須編成嚴格小於，不可把它們抹成同時。 -/
structure Window where
  start : Nat
  finish : Nat
  ordered : start ≤ finish

/-- CFG-D7 操作的實際結果。activate 表示正式切換到該次交付（包含啟動、
    主動回滾），不是按下 Reload、驗證完或寫快取。acquire 是對外給消費者
    的完整配置值，不是自報的版本號；failedRead 明確沒有取得值。
    不改變活動配置的下載或失敗嘗試不計作 activate。停止服務可無後續讀取。
    一旦實際切換，即使持久化失敗，也不能把這次切換當作不存在。 -/
inductive Operation where
  | activate (origin : Delivery)
  | acquire (snapshot : Snapshot)
  | failedRead

/-- CFG-D7 呼叫至完成確認。activate 不遲於「已生效」確認；acquire 止於
    交給消費者，不得延長至連線結束。未對外提供確認時用操作實際完成點。 -/
structure Event where
  span : Window
  op : Operation

/-- CFG-D8 所有相關交付、切換及取得。Fin n 是操作身份，不是時間或優先級；
    即使內容相同，兩次生效也有不同身份。不能只抽出對自己有利的讀寫。
    啟動時已備妥的來源可在起點記錄，仍要獨立核對其交付來源。 -/
structure History (n : Nat) where
  device : String
  variant : String
  deliveries : List Delivery
  event : Fin n → Event

variable {n : Nat}

/-- 正式生效的內容；無生效的操作沒有寫值。 -/
def Event.written (e : Event) : Option Config :=
  match e.op with
  | .activate d => some d.snapshot
  | _ => none

/-- 成功交給讀者的內容；失敗不產生任何替代配置。 -/
def Event.read (e : Event) : Option Config :=
  match e.op with
  | .acquire c => some c
  | _ => none

/-- 切換可以先開始準備，但最早生效點不得早於對應交付完成。 -/
def Event.ready (e : Event) : Nat :=
  match e.op with
  | .activate d => max e.span.start d.atTick
  | _ => e.span.start

/-- 實際交付在 E 內；每次切換有本域的交付記錄。反向不成立。
    未套用的交付不自動成為讀取目標。 -/
def Anchored (emit : Publishes) (h : History n) : Prop :=
  (∀ d ∈ h.deliveries, emit d.source h.device h.variant d.snapshot) ∧
  ∀ i d, (h.event i).op = .activate d → d ∈ h.deliveries

/-- CFG-D8 共用的線性化次序。每個合法窗口 [ready,finish] 非空。
    不同事件有不同秩，窗口嚴格分離就必須保序；重疊不指定誰先。
    秩只編碼次序，不是時刻；不要求與列表下標、版本號或物理時鐘相同。 -/
def Ordered (h : History n) (rank : Fin n → Nat) : Prop :=
  (∀ i, (h.event i).ready ≤ (h.event i).span.finish) ∧
  (∀ i j, rank i = rank j → i = j) ∧
  ∀ i j, (h.event i).span.finish < (h.event j).ready → rank i < rank j

/-- 讀 r 之前最近的一次生效 w。比較的是事件身份，不能把等值回滾去重。 -/
def Latest (h : History n) (rank : Fin n → Nat) (w r : Fin n) : Prop :=
  (h.event w).written.isSome = true ∧ rank w < rank r ∧
  ∀ j, (h.event j).written.isSome = true → rank j < rank r → rank j ≤ rank w

/-- 每一次成功讀都必須能對回該共同次序的最近生效，且整份 Config 相等。
    不能逐欄選擇來源；初次生效之前無成功讀。 -/
def ReadsFrom (h : History n) (rank : Fin n → Nat) : Prop :=
  ∀ r c, (h.event r).read = some c →
    ∃ w, Latest h rank w r ∧ (h.event w).written = some c

/-- CFG-A2每段實際歷史必須滿足此式。先量化一個秩，再量化所有讀。
    不預設 A1、不保證有成功讀、不要求每次交付都生效。 -/
def Linearizable (emit : Publishes) (h : History n) : Prop :=
  Anchored emit h ∧ ∃ rank, Ordered h rank ∧ ReadsFrom h rank

/-- 端的歷史集合須來自獨立的實現解釋，不能自行過濾不合規的歷史。
    A1 與 A2 分列；同一 E 同時用於兩條，並非給 Lean 增加全域假設。 -/
structure Contracts (emit : Publishes) (runs : ∀ n, History n → Prop) : Prop where
  a1 : Faithful emit
  a2 : ∀ n h, runs n h → Linearizable emit h

variable {emit : Publishes} {h : History n} {rank : Fin n → Nat}

/-- CFG-T5 成功讀必有實際交付，並能指出這次生效。僅需 A2。 -/
theorem acquired_origin (ok : Linearizable emit h) {r : Fin n} {c : Config}
    (rd : (h.event r).read = some c) :
    ∃ w d, (h.event w).op = .activate d ∧ d ∈ h.deliveries ∧
      d.snapshot = c ∧ d.atTick ≤ (h.event r).span.finish := by
  obtain ⟨anchor,seq,ord,reads⟩ := ok
  obtain ⟨w,hw,eq⟩ := reads r c rd
  unfold Event.written at eq
  cases e : (h.event w).op <;> rw [e] at eq <;> try contradiction
  case activate d =>
    refine ⟨w,d,e,anchor.2 w d e,Option.some.inj eq,?_⟩
    have ht : (h.event w).ready ≤ (h.event r).span.finish :=
      Nat.le_of_not_gt fun lt => Nat.lt_asymm hw.2.1 (ord.2.2 r w lt)
    simp only [Event.ready,e] at ht
    exact Nat.le_trans (Nat.le_max_right _ _) ht

/-- CFG-T5 A2 找到交付，A1 才能推出真實綁定與順序合法性。 -/
theorem acquired_faithful (a1 : Faithful emit) (a2 : Linearizable emit h)
    {r : Fin n} {c : Config} (rd : (h.event r).read = some c) :
    ∃ d ∈ h.deliveries, d.snapshot = c ∧
      Bound d.source h.device h.variant c ∧ Valid c := by
  obtain ⟨_,d,_,mem,eq,_⟩ := acquired_origin a2 rd
  subst c
  exact ⟨d,mem,rfl,a1 (a2.1.1 d mem)⟩

/-- CFG-T5 一段沒有任何生效的歷史不能成功讀取。即使已經交付亦然。 -/
theorem no_unactivated_read (ok : Linearizable emit h)
    (noneActive : ∀ i, (h.event i).written = none) (r : Fin n) :
    (h.event r).read = none := by
  cases e : (h.event r).read with
  | none => rfl
  | some c =>
    obtain ⟨_,_,_,reads⟩ := ok
    obtain ⟨w,_,eq⟩ := reads r c e
    rw [noneActive] at eq
    contradiction

/-- CFG-T6 固定共同次序，一次讀的最近生效事件唯一；不主張次序唯一。 -/
theorem latest_unique (ord : Ordered h rank) {i j r : Fin n}
    (hi : Latest h rank i r) (hj : Latest h rank j r) : i = j :=
  ord.2.1 i j (Nat.le_antisymm (hj.2.2 i hi.1 hi.2.1) (hi.2.2 j hj.1 hj.2.1))

/-- CFG-T6 同一可解釋的最近生效下，讀值完全一致。 -/
theorem stable_read (ord : Ordered h rank) (reads : ReadsFrom h rank)
    {w r : Fin n} {c : Config} (recent : Latest h rank w r)
    (rd : (h.event r).read = some c) : (h.event w).written = some c := by
  obtain ⟨j,latest,eq⟩ := reads r c rd
  rwa [latest_unique ord recent latest]

/-- CFG-T7 生效完成後才開始讀，其他生效皆在它之前或本次讀之後。
    本條不裁決與另外一次切換重疊的讀。 -/
theorem after_applied (ok : Linearizable emit h) {w r : Fin n} {x y : Config}
    (wr : (h.event w).written = some x) (rd : (h.event r).read = some y)
    (before : (h.event w).span.finish < (h.event r).ready)
    (quiet : ∀ j, (h.event j).written.isSome = true → j ≠ w →
      (h.event j).span.finish < (h.event w).ready ∨
      (h.event r).span.finish < (h.event j).ready) : y = x := by
  obtain ⟨_,seq,ord,reads⟩ := ok
  have recent : Latest h seq w r := by
    refine ⟨by simp [wr],ord.2.2 w r before,?_⟩
    intro j jw jr
    by_cases eq : j = w
    · exact Nat.le_of_eq (congrArg seq eq)
    rcases quiet j jw eq with e | e
    · exact Nat.le_of_lt (ord.2.2 _ _ e)
    · exact False.elim (Nat.lt_asymm jr (ord.2.2 _ _ e))
  exact Option.some.inj ((stable_read ord reads recent rd).symm.trans wr)

/-- CFG-T8 僅有兩種生效內容，無論重疊與否，讀不到第三種拼接配置。 -/
theorem old_or_new (ok : Linearizable emit h) {old new seen : Config} {r : Fin n}
    (only : ∀ w c, (h.event w).written = some c → c = old ∨ c = new)
    (rd : (h.event r).read = some seen) : seen = old ∨ seen = new := by
  obtain ⟨_,_,_,reads⟩ := ok
  obtain ⟨w,_,eq⟩ := reads r seen rd
  exact only w _ eq

/-- CFG-T9 非重疊讀的來源事件秩不倒退。主動回滾是新的生效，並非倒退。 -/
theorem no_reversal (ord : Ordered h rank) {u v r s : Fin n}
    (first : Latest h rank u r) (second : Latest h rank v s)
    (before : (h.event r).span.finish < (h.event s).ready) : rank u ≤ rank v :=
  second.2.2 u first.1 (Nat.lt_trans first.2.1 (ord.2.2 r s before))

/-- CFG-T9 若每種讀值只對應唯一一次生效，先讀新再讀舊不可能，
    即使兩次讀都與切換重疊。若有再次生效則不能套用唯一性前提。 -/
theorem no_new_then_old (ok : Linearizable emit h) {u v r s : Fin n} {x y : Config}
    (old : ∀ i, (h.event i).written = some x → i = u)
    (new : ∀ i, (h.event i).written = some y → i = v)
    (switch : (h.event u).span.finish < (h.event v).ready)
    (first : (h.event r).read = some y) (second : (h.event s).read = some x)
    (before : (h.event r).span.finish < (h.event s).ready) : False := by
  obtain ⟨_,seq,ord,reads⟩ := ok
  obtain ⟨i,hi,ei⟩ := reads r _ first
  obtain ⟨j,hj,ej⟩ := reads s _ second
  have le := no_reversal ord hi hj before
  rw [new i ei,old j ej] at le
  exact Nat.not_le_of_gt (ord.2.2 u v switch) le

end Interconn.Configuration

/-! CFG-T10 可實現性、獨立性與回歸反例。這裡的時間、來源、配置和秩
    都只是見證，不是端內演算法或產品缺省值。 -/
namespace Interconn.Configuration.Check
open Interconn.Configuration.Example

def swapped : Config := ⟨[("web",web),("app",app)],"HK"⟩
def zero : Slot toy := ⟨0,by decide⟩

/-- 前版能把 first : Slot toy 直接用作 Slot swapped。此處要求該寫法不能通過。 -/
theorem slot_regression :
    symbolAt toy zero = "SG" ∧ symbolAt swapped ⟨0,by decide⟩ = "HK" := by
  fail_if_success
    have wrong : Slot swapped := zero
  exact ⟨rfl,rfl⟩

def good : Publishes := fun f d v c => Bound f d v c ∧ Valid c
def old : Delivery := ⟨file,toy,0⟩
def otherFile : File := { file with
  policies := fun k => if k = "work" then some ⟨["web","app"],"HK"⟩ else none }
def new : Delivery := ⟨otherFile,swapped,2⟩

private theorem good_pair :
    good file "desktop" "canonical" toy ∧ good otherFile "desktop" "canonical" swapped := by
  refine ⟨⟨fits.2.1,fits.1⟩,?_,?_⟩
  · refine ⟨"work",⟨["web","app"],"HK"⟩,by decide,rfl,rfl,rfl,?_⟩
    simp [swapped,otherFile,file]
  · unfold Valid swapped; decide

/-- 首次生效 [0,1]，切換 [2,9]，兩個不重疊的讀 [3,4]、[5,6]。
    改動兩個讀值，不改交付或時間。 -/
def overlap (x y : Config) : History 4 where
  device := "desktop"
  variant := "canonical"
  deliveries := [old,new]
  event i := match i.val with
    | 0 => ⟨⟨0,1,by decide⟩,.activate old⟩
    | 1 => ⟨⟨2,9,by decide⟩,.activate new⟩
    | 2 => ⟨⟨3,4,by decide⟩,.acquire x⟩
    | _ => ⟨⟨5,6,by decide⟩,.acquire y⟩

private theorem grounded (x y : Config) : Anchored good (overlap x y) := by
  constructor
  · simp only [overlap,List.mem_cons,List.not_mem_nil,or_false]
    rintro d (rfl|rfl)
    · exact good_pair.1
    · exact good_pair.2
  · intro i d
    match i with
    | ⟨0,_⟩ | ⟨1,_⟩ | ⟨2,_⟩ | ⟨3,_⟩ => simp [overlap] <;> (rintro rfl; simp)

def middle (i : Fin 4) : Nat :=
  match i.val with | 0 => 0 | 1 => 2 | 2 => 1 | _ => 3

/-- A1、A2 共同的非空模型：兩個讀分居切換兩側，儘管都與切換重疊。 -/
theorem joint : Faithful good ∧ Linearizable good (overlap toy swapped) := by
  refine ⟨fun h => h,grounded _ _,middle,?_,?_⟩
  · unfold Ordered; decide
  · intro r c rd
    match r with
    | ⟨0,_⟩ | ⟨1,_⟩ => contradiction
    | ⟨2,_⟩ =>
      have e : toy = c := Option.some.inj rd
      subst c
      exact ⟨0,by change Latest _ _ 0 2; unfold Latest; decide,rfl⟩
    | ⟨3,_⟩ =>
      have e : swapped = c := Option.some.inj rd
      subst c
      exact ⟨1,by change Latest _ _ 1 3; unfold Latest; decide,rfl⟩

/-- A1 及交付記錄皆正確仍會違反 A2：同一切換內先新後舊。 -/
theorem independent_A2 : Faithful good ∧ Anchored good (overlap swapped toy) ∧
    ¬ Linearizable good (overlap swapped toy) := by
  refine ⟨joint.1,grounded _ _,fun ok =>
    no_new_then_old ok (u := 0) (v := 1) (r := 2) (s := 3)
      (x := toy) (y := swapped) ?_ ?_ (by decide) rfl rfl (by decide)⟩
  · intro i eq
    match i with
    | ⟨0,_⟩ => rfl
    | ⟨1,_⟩ =>
      have ne : swapped.rows.map Prod.fst ≠ toy.rows.map Prod.fst := by decide
      exact False.elim (ne (congrArg (fun c : Config => c.rows.map Prod.fst)
        (Option.some.inj eq)))
    | ⟨2,_⟩ | ⟨3,_⟩ => contradiction
  · intro i eq
    match i with
    | ⟨1,_⟩ => rfl
    | ⟨0,_⟩ =>
      have ne : toy.rows.map Prod.fst ≠ swapped.rows.map Prod.fst := by decide
      exact False.elim (ne (congrArg (fun c : Config => c.rows.map Prod.fst)
        (Option.some.inj eq)))
    | ⟨2,_⟩ | ⟨3,_⟩ => contradiction

/-- 真正交付了一份對錯來源的配置，之後完美一致地使用它。 -/
def wrong : Delivery := ⟨file,swapped,0⟩
def bogus : Publishes := fun f d v c =>
  f = file ∧ d = "desktop" ∧ v = "canonical" ∧ c = swapped
def short (d : Delivery) (op : Operation) : History 2 where
  device := "desktop"
  variant := "canonical"
  deliveries := [d]
  event i := if i.val = 0 then ⟨⟨2,3,by decide⟩,.activate d⟩ else ⟨⟨4,5,by decide⟩,op⟩

theorem independent_A1 :
    Linearizable bogus (short wrong (.acquire swapped)) ∧ ¬ Faithful bogus := by
  constructor
  · refine ⟨⟨?_,?_⟩,Fin.val,?_,?_⟩
    · simp [short,bogus,wrong]
    · intro i d
      match i with | ⟨0,_⟩ | ⟨1,_⟩ => simp [short] <;> (rintro rfl; simp)
    · unfold Ordered; decide
    · intro r c rd
      match r with
      | ⟨0,_⟩ => contradiction
      | ⟨1,_⟩ =>
        have e : swapped = c := Option.some.inj rd
        subst c
        exact ⟨0,by change Latest _ _ 0 1; unfold Latest; decide,rfl⟩
  · intro a1
    have same := bind_unique fits.2.1
      (a1 (f := file) (d := "desktop") (v := "canonical") (c := swapped)
        ⟨rfl,rfl,rfl,rfl⟩).1
    have ne : toy.rows.map Prod.fst ≠ swapped.rows.map Prod.fst := by decide
    exact ne (congrArg (fun c : Config => c.rows.map Prod.fst) same)

/-- 交付正確仍可明確取得失敗；不產生兜底配置。 -/
theorem failed_allowed : Faithful good ∧ Linearizable good (short old .failedRead) := by
  refine ⟨joint.1,⟨?_,?_⟩,Fin.val,?_,?_⟩
  · intro d mem
    obtain rfl := List.mem_singleton.mp mem
    exact good_pair.1
  · intro i d
    match i with | ⟨0,_⟩ | ⟨1,_⟩ => simp [short] <;> (rintro rfl; simp)
  · unfold Ordered; decide
  · intro r c rd
    match r with | ⟨0,_⟩ | ⟨1,_⟩ => contradiction

/-- 兩份都已正式生效，第二次已確認，後續第一讀仍回傳舊值。 -/
def late : History 4 :=
  { overlap toy swapped with
    event := fun i => if i.val = 1 then ⟨⟨2,2,by decide⟩,.activate new⟩
                      else (overlap toy swapped).event i }

theorem stale_rejected : ¬ Linearizable good late := by
  intro ok
  have eq := after_applied ok (w := 1) (r := 2) (x := swapped) (y := toy)
    rfl rfl (by decide) (by decide)
  have ne : toy.rows.map Prod.fst ≠ swapped.rows.map Prod.fst := by decide
  exact ne (congrArg (fun c : Config => c.rows.map Prod.fst) eq)

/-- 舊列表配新 Final：通過 Valid，但不等於任何生效值。 -/
def torn : Config := {toy with fallback := swapped.fallback}
theorem torn_valid : Valid torn := fits.1
theorem torn_rejected : ¬ Linearizable good (overlap torn swapped) := by
  intro ok
  have bad := old_or_new ok (old := toy) (new := swapped) (r := 2) (seen := torn) ?_ rfl
  · rcases bad with eq | eq
    · exact (by decide : torn.fallback ≠ toy.fallback) (congrArg Config.fallback eq)
    · exact (by decide : torn.rows.map Prod.fst ≠ swapped.rows.map Prod.fst)
        (congrArg (fun c : Config => c.rows.map Prod.fst) eq)
  · intro w c eq
    match w with
    | ⟨0,_⟩ => exact Or.inl (Option.some.inj eq).symm
    | ⟨1,_⟩ => exact Or.inr (Option.some.inj eq).symm
    | ⟨2,_⟩ | ⟨3,_⟩ => contradiction

/-- 同一份交付不能在其交付完成之前就宣告生效。 -/
theorem future_rejected :
    ¬ Linearizable good (short { old with atTick := 5 } (.acquire toy)) := by
  rintro ⟨_,_,ord,_⟩
  exact (by decide : ¬ (5 : Nat) ≤ 3) (ord.1 0)

end Interconn.Configuration.Check
