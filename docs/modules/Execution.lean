import Rules

/-! 規則執行。單一業務需求的 DNS 與業務連線嘗試。
    不假設讀取無副作用。每次發起都要用發起前的有效輸入單獨檢查，
    包含失敗、取消、競速輸家、預取和沒有回傳給使用者的操作。
    不假設本模組能從網路封包自行重建操作歸屬或快照。 -/
namespace Interconn.Execution
open Interconn.Configuration Interconn.Routing Interconn.Rules

/-- EX-D1 業務路徑。node 是配置中葉節點身份，非顯示名或地理位置。 -/
inductive Path where
  | direct
  | node (key : String)
  deriving DecidableEq

/-- EX-D1 DNS 路徑必須同時對上解析器與傳輸；endpoint 含服務、協議及路徑。 -/
structure Channel where
  endpoint : String
  via : Path
  deriving DecidableEq

/-- EX-D1 規範化問題，kind 包含記錄類型等區分解析需求的參數。 -/
structure Query where
  name : String
  kind : String
  deriving DecidableEq

/-- EX-D1 實際發起而非建議的計畫。一次可歸屬的外部 DNS 讀也是事件。 -/
inductive Effect where
  | dns (q : Query) (channel : Channel)
  | dial (ip : String) (port : Nat) (via : Path)
  deriving DecidableEq

/-- EX-D2 來源動作的解碼；拒絕沒有執行路徑。 -/
inductive Target where
  | reject
  | direct
  | group (key : String)

/-- EX-D2 從有效配置重建路徑所需的顯式意圖。省略表示無手選；
    鍵為來源組，值為成員身份。不含流量歷史、上次選出的葉節點快取。 -/
abbrev Intent := String → Option String

/-- EX-D2 跨端共用且在審查前獨立固定的解釋。target 按來源解碼；
    leaves 只給該完整來源版本下依使用者意圖合法的葉路徑；
    channels 由版本、來源 DNS 模式（none 表示 Final 的預設）和業務路徑
    共同指定合法解析器及傳輸。不可從已發出的事件反推授權。選擇子圖、
    DNS 設定雖未收入 Config，仍須從同一版本的來源取得並固定於此解釋；
    換版本時重建。缺少解釋不能宣稱已通過驗證。 -/
structure Policy where
  language : Language
  target : String → Target
  leaves : Config → Intent → String → List Path
  channels : Config → Option String → Path → List Channel

/-- EX-D2 一次決策的獨立重算輸入。配置參數須對應這次確實取得且仍可使用的
    配置；不得任選一個舊版本辯護。觀測按本輪固定，不從舊結果倒填。 -/
structure Frame (c : Config) where
  observation : Observation
  intent : Intent

variable {c : Config} {m : Model c} {p : Policy} {f : Frame c}
  {i : Slot c} {out : Option (Slot c)} {e : Effect}

/-- EX-D2 單一來源位置的 DNS 模式，未另給 Final 虛構一條 Body。 -/
def dnsMode (c : Config) (i : Slot c) : Option String :=
  c.rows[i.val]?.map fun row => row.2.dns

/-- EX-D2 先按同一 c 讀出動作，然後按其對應的來源圖重新解釋。 -/
def paths (p : Policy) (f : Frame c) (i : Slot c) : List Path :=
  match p.target (symbolAt c i) with
  | .reject => []
  | .direct => [.direct]
  | .group key => p.leaves c f.intent key

/-- EX-D2 唯一可採用的路徑集合由來源決定，不保證集合非空或只有一項。 -/
def Grants (p : Policy) (f : Frame c) (i : Slot c) : Effect → Prop
  | .dial _ _ via => via ∈ paths p f i
  | .dns _ channel => ∃ via ∈ paths p f i, channel ∈ p.channels c (dnsMode c i) via

/-- EX-D3 入口問題和業務目的地的對照，與是否已有快取、是否在途無關。
    每次發起前獨立對照同一請求；集合來自入口及可歸屬該目標的地址，不得從外發倒填。
    本模組只涵蓋同名 DNS 和直接業務撥號；CNAME 後繼等另待定義。 -/
structure Subject where
  questions : List Query
  endpoints : List (String × Nat)

/-- 目標一致性。端點由獨立工程對照提供，不在這裡規定地址選擇算法。 -/
def SameSubject (o : Observation) (s : Subject) : Effect → Prop
  | .dns q _ => o.domain = some q.name ∧ q ∈ s.questions
  | .dial ip port _ => (ip,port) ∈ s.endpoints

/-- EX-D4 導致外發的來源分支，非封包欄位或事後貼的標籤。
    action 包括勝者自己的業務解析；fallthrough 專指普通規則落空後的
    IP 再分類查詢；尚未有分支承擔的推測外發也必須記錄。 -/
inductive Origin (c : Config) where
  | action (i : Slot c)
  | fallthrough
  | speculative

/-- EX-A 發起時已確定的決策須正是發起分支的授權來源。
    落空分類借用 Final，不能把其查詢改記為勝者自身的解析。
    out 是發起當刻已成立的語義結果，不是稍後的最終結果。 -/
def Owns (out : Option (Slot c)) (src : Origin c) (e : Effect) : Prop :=
  match src with
  | .action i => out = some i
  | .fallthrough => out = some (last c) ∧ ∃ q ch, e = .dns q ch
  | .speculative => False

/-- EX-A 錨定同一發起的分支、業務目標和授權路徑。沒有次數或去重要求。 -/
def Justified (p : Policy) (f : Frame c) (out : Option (Slot c))
    (s : Subject) (src : Origin c) (e : Effect) : Prop :=
  Owns out src e ∧ SameSubject f.observation s e ∧
    ∃ i, out = some i ∧ Grants p f i e

/-- EX-D5 單輪事件序列。pureDone 是無受管副作用的本地完成標記，非勝出。
    commit 指已有語義上可採用的勝者，不要求具體事件或日誌指令。
    issue 是不可事後抹去的外發開始，包括輸掉的競速。每次帶發起前的目標對照，
    不可用後來收到的地址替先前撥號作證。 -/
inductive Step (c : Config) where
  | pureDone (k : Slot c)
  | commit (k : Slot c)
  | issue (s : Subject) (src : Origin c) (e : Effect)

/-- EX-A 的時序展開，一輪從 none 開始。無提交可明確失敗。
    不涉及跨輪狀態、併發同步或收集全部命中。 -/
def Admits (p : Policy) (m : Model c) (f : Frame c) :
    Option (Slot c) → List (Step c) → Prop
  | _, [] => True
  | out, .pureDone _ :: tail => Admits p m f out tail
  | out, .commit i :: tail =>
    out = none ∧ Correct p.language m f.observation (some i) ∧ Admits p m f (some i) tail
  | out, .issue s src e :: tail =>
    Justified p f out s src e ∧ Admits p m f out tail

/-- EX-D5 一輪固定配置、意圖、匹配證據；完整記錄該決策及其外發。
    下一次分類另起一輪。發起前的事實須獨立核對，並非由 Lean 還原。 -/
structure Round (c : Config) where
  frame : Frame c
  trace : List (Step c)

/-- EX-A 合規入口。必須從無決策開始檢查真實次序；不得拿最終結果
    初始化 Admits。含 RR-A 檢查；排序五公理由 Laws 另行提供。 -/
def Contracts (p : Policy) (m : Model c) (r : Round c) : Prop :=
  Admits p m r.frame none r.trace

variable {s : Subject} {src : Origin c} {j : Slot c}

/-- EX-D2 冷啟動參考：固定同一份來源、當前選擇意圖及本輪證據，從零重算
    合法路徑。不讀端內勝者快取或舊綁定，不以實際結果當參考。
    比較路徑授權而非時間、地址、成功率、快取命中率或外發次數。 -/
def Cold (p : Policy) (f : Frame c) (e : Effect) : Prop :=
  ∃ i, Minimum (live (ordinary p.language c f.observation)) i ∧ Grants p f i e

/-- EX-T1 RT-06：發起者不得替換勝者指定的政策路徑。 -/
theorem obeys (ok : Justified p f (some i) s src e) : Grants p f i e := by
  obtain ⟨j,eq,g⟩ := ok.2.2
  exact Option.some.inj eq.symm ▸ g

theorem no_decision : ¬ Justified p f none s src e := by
  rintro ⟨_,_,_,eq,_⟩
  contradiction

/-- EX-T2 RT-09：熱路徑每一步皆能由同一輸入冷算授權。無逆向執行義務。 -/
theorem restart (laws : Laws m) (rr : Correct p.language m f.observation out)
    (ex : Justified p f out s src e) : Cold p f e := by
  obtain ⟨i,eq,g⟩ := ex.2.2
  exact ⟨i,minimal laws (rr i eq),g⟩

/-- 同一合法決策下，兩方向對齊的是授權集合，而不是實際發生的事件。 -/
theorem cold_iff (laws : Laws m) (rr : Correct p.language m f.observation (some i)) :
    Cold p f e ↔ Grants p f i e := by
  have win := minimal laws (rr _ rfl)
  constructor
  · rintro ⟨j,hj,g⟩
    have eq := Slot.ext (Nat.le_antisymm (hj.2 _ win.1) (win.2 _ hj.1))
    exact eq ▸ g
  · exact fun g => ⟨i,win,g⟩

/-- EX-T1 任意前綴後的狀態仍是有效決策，且只有前綴內的提交能改變狀態。 -/
theorem after_prefix {pre post : List (Step c)}
    (initial : Correct p.language m f.observation out)
    (ok : Admits p m f out (pre ++ post)) :
    ∃ now, Correct p.language m f.observation now ∧
      (now = out ∨ ∃ i, now = some i ∧ Step.commit i ∈ pre) ∧ Admits p m f now post := by
  induction pre generalizing out with
  | nil => exact ⟨out,initial,Or.inl rfl,ok⟩
  | cons x xs ih =>
    have step (u) (hu : Correct p.language m f.observation u)
        (h : u = out ∨ ∃ i, u = some i ∧ x = .commit i)
        (rest : Admits p m f u (xs ++ post)) :
        ∃ now, Correct p.language m f.observation now ∧
          (now = out ∨ ∃ i, now = some i ∧ Step.commit i ∈ x :: xs) ∧
          Admits p m f now post := by
      obtain ⟨now,hc,origin,tail⟩ := ih hu rest
      refine ⟨now,hc,?_,tail⟩
      rcases origin with eq | ⟨i,hi,mem⟩
      · rcases h with same | ⟨i,hi,hx⟩
        · exact Or.inl (eq.trans same)
        · exact Or.inr ⟨i,eq.trans hi,List.mem_cons.mpr (Or.inl hx.symm)⟩
      · exact Or.inr ⟨i,hi,List.mem_cons_of_mem _ mem⟩
    cases x with
    | pureDone _ => exact step out initial (Or.inl rfl) ok
    | commit k =>
      simp only [List.cons_append,Admits] at ok
      exact step (some k) ok.2.1 (Or.inr ⟨k,rfl,rfl⟩) ok.2.2
    | issue _ _ _ =>
      simp only [List.cons_append,Admits] at ok
      exact step out initial (Or.inl rfl) ok.2

/-- EX-T1 任取一次外發（以切分位置區分重複事件），授權一定早於該次發起。
    此定理把時序入口接回所有逐事件定理；後綴即使有提交也不能充數。 -/
theorem at_issue {r : Round c} {pre post : List (Step c)}
    (ok : Contracts p m r) (sent : r.trace = pre ++ (.issue s src e :: post)) :
    ∃ i, Step.commit i ∈ pre ∧ Correct p.language m r.frame.observation (some i) ∧
      Justified p r.frame (some i) s src e := by
  unfold Contracts at ok
  rw [sent] at ok
  obtain ⟨now,hc,origin,rest⟩ := after_prefix (explicit_failure _ _ _) ok
  simp only [Admits] at rest
  rcases origin with eq | ⟨i,hi,mem⟩
  · subst now; exact False.elim (no_decision rest.1)
  · subst now; exact ⟨i,mem,hc,rest.1⟩

/-- 若正式的取得與消費對照成立，A1、A2 把重算輸入追到真實交付。 -/
theorem acquired_restart {n : Nat} {h : History n} {emit : Publishes} {a : Fin n}
    (a1 : Faithful emit) (a2 : Linearizable emit h) (read : (h.event a).read = some c)
    {r : Round c} (laws : Laws m) (ok : Contracts p m r) {pre post : List (Step c)}
    (sent : r.trace = pre ++ (.issue s src e :: post)) :
    (∃ d ∈ h.deliveries, d.snapshot = c ∧ Bound d.source h.device h.variant c ∧ Valid c) ∧
      Cold p r.frame e := by
  obtain ⟨_,_,rr,ex⟩ := at_issue ok sent
  exact ⟨acquired_faithful a1 a2 read,restart laws rr ex⟩

/-- EX-T3 RT-07：已由本輪取得的拒絕不授權外部查詢或撥號。不回溯之前的輪次。 -/
theorem reject_silent (rej : p.target (symbolAt c i) = .reject) :
    ¬ Justified p f (some i) s src e := by
  intro ok
  have g := obeys ok
  cases e <;> simp [Grants,paths,rej] at g

/-- EX-T4 有更早命中，較後分支不能發起任何受管操作，即使共用同一路徑。 -/
theorem short_circuit (laws : Laws m)
    (rr : Correct p.language m f.observation out)
    (lt : pos i j) (hitI : hit p.language f.observation i = true) :
    ¬ Justified p f out s (.action j) e := by
  intro ok
  have h : out = some j := ok.1
  subst out
  exact Bool.noConfusion (hitI.symm.trans (((prefix_iff laws).mp rr).2 i lt))

/-- EX-T4 直接從整輪契約排除未勝分支，無須另外假定某次外發已合規。 -/
theorem trace_short_circuit {r : Round c} (laws : Laws m) (ok : Contracts p m r)
    (lt : pos i j) (hitI : hit p.language r.frame.observation i = true) :
    Step.issue s (.action j) e ∉ r.trace := by
  intro sent
  obtain ⟨pre,post,eq⟩ := List.append_of_mem sent
  obtain ⟨_,_,rr,ex⟩ := at_issue (pre := pre) (post := post) ok eq
  exact short_circuit laws rr lt hitI ex

/-- EX-T5 只有該輪所有普通規則落空，才可能走分類解析。 -/
theorem classification_missed (laws : Laws m)
    (rr : Correct p.language m f.observation out)
    (ok : Justified p f out s .fallthrough e) :
    ∀ i : Slot c, hit p.language f.observation i = false := by
  have h : out = some (last c) := ok.1.1
  subst out
  intro k
  by_cases lt : k.val < c.rows.length
  · exact ((prefix_iff laws).mp rr).2 k lt
  · have eq : k = last c := Slot.ext (by
      have hk := k.isLt
      simp only [last] at *
      omega)
    subst k
    simp [hit,last,List.getElem?_eq_none (Nat.le_refl c.rows.length)]

/-- EX-T6 未有可歸屬分支的外發，不能由之後命中的規則追認。 -/
theorem no_speculation : ¬ Justified p f out s .speculative e := fun h => h.1

/-- EX-T7 在相同授權與目標對照仍然成立的條件下，重複同一外發不違規。
    不是允許在提交前插入，也不保證之後授權仍然有效。 -/
theorem repeat_allowed (pre post : List (Step c)) (out : Option (Slot c))
    (ok : Admits p m f out (pre ++ (.issue s src e :: post))) :
    Admits p m f out (pre ++ (.issue s src e :: .issue s src e :: post)) := by
  induction pre generalizing out with
  | nil =>
    simp only [List.nil_append,Admits] at *
    exact ⟨ok.1,ok⟩
  | cons x xs ih =>
    cases x <;> simp only [List.cons_append,Admits] at ok ⊢
    · exact ih _ ok
    · exact ⟨ok.1,ok.2.1,ih _ ok.2.2⟩
    · exact ⟨ok.1,ih _ ok.2⟩

/-- EX-T9 可在任意位置加入、刪去本地計算完成標記，因而可任意重排。
    不允許把影響後續授權或產生外發的步驟標為純計算。 -/
theorem local_irrelevant (pre post : List (Step c)) (i : Slot c) (out : Option (Slot c)) :
    Admits p m f out (pre ++ (.pureDone i :: post)) ↔ Admits p m f out (pre ++ post) := by
  induction pre generalizing out with
  | nil => simp [Admits]
  | cons x xs ih => cases x <;> simp only [List.cons_append, Admits, ih]

theorem cannot_backdate (pre : List (Slot c)) (post : List (Step c))
    (s : Subject) (src : Origin c) (e : Effect) :
    ¬ Admits p m f none (pre.map Step.pureDone ++ (.issue s src e :: post)) := by
  induction pre with
  | nil => exact fun ok => no_decision ((show Justified p f none s src e ∧ _ from ok).1)
  | cons _ _ ih => simpa only [List.map_cons, List.cons_append, Admits] using ih

end Interconn.Execution

namespace Interconn.Execution.Check
open Interconn.Configuration Interconn.Configuration.Example
open Interconn.Routing Interconn.Rules Interconn.Rules.Check
def q : Query := ⟨"login.example","A"⟩
def ch : Channel := ⟨"upstream",.node "S1"⟩
def readDNS : Effect := .dns q ch
def directDNS : Effect := .dns q ⟨"bootstrap",.direct⟩
def warm : Frame toy := ⟨both,fun _ => none⟩
def policy : Policy where
  language := language
  target sym := if sym = "Direct" then .direct else .group sym
  leaves _ _ key := if key = "SG" then [.node "S1"] else [.node "H1"]
  channels _ _ via := [⟨"upstream",via⟩]

def subj : Subject := ⟨[q],[("203.0.113.8",443)]⟩
def working : Round toy := ⟨warm,[.commit a,.issue subj (.action a) readDNS]⟩

theorem permitted : Grants policy warm a readDNS :=
  ⟨.node "S1",List.mem_cons_self,List.mem_cons_self⟩

theorem joint : Contracts policy (standard toy) working := by
  exact ⟨rfl,first_ok,⟨rfl,⟨rfl,List.mem_cons_self⟩,a,rfl,permitted⟩,trivial⟩

/-- EX-T8 兩條分支使用相同通道，仍不能以較後分支名義發相同封包。 -/
theorem losing_branch :
    Grants {policy with leaves := fun _ _ _ => [.node "S1"]} warm b readDNS ∧
    ¬ Contracts {policy with leaves := fun _ _ _ => [.node "S1"]} (standard toy)
      ⟨warm,[.commit a,.issue subj (.action b) readDNS]⟩ := by
  refine ⟨⟨.node "S1",List.mem_cons_self,List.mem_cons_self⟩,fun ok => ?_⟩
  exact trace_short_circuit (s := subj) (e := readDNS) (standard_laws _) ok
    (i := a) (j := b) (by change 0 < 1; decide) rfl (by simp)

/-- EX-T8 允許明確失敗；不能以不外發為由容許錯誤決策。 -/
theorem quiet :
    Contracts policy (standard toy) ⟨warm,[]⟩ ∧
    ¬ Contracts policy (standard toy) ⟨warm,[.commit b]⟩ := by
  refine ⟨trivial,fun ok => ?_⟩
  simp only [Contracts,Admits] at ok
  exact omission ok.2.1

/-- EX-T8 同一目標與真勝者，不得自行替換 DNS 傳輸。 -/
theorem wrong_channel :
    ¬ Contracts policy (standard toy) ⟨warm,[.commit a,.issue subj (.action a) directDNS]⟩ := by
  intro ok
  simp only [Contracts,Admits] at ok
  have g := obeys ok.2.2.1
  obtain ⟨via,hv,chan⟩ := g
  change via ∈ [Path.node "S1"] at hv
  obtain rfl := List.mem_singleton.mp hv
  have eq := List.mem_singleton.mp chan
  contradiction

/-- 同一條通道上，改用不屬於這次請求的目的埠仍然違規。 -/
theorem wrong_port : ¬ Justified policy warm (some a) subj (.action a)
    (.dial "203.0.113.8" 80 (.node "S1")) := by
  intro h
  have bad : ("203.0.113.8",80) ∈ subj.endpoints := h.2.1
  simp [subj] at bad

/-- 同一問題、同一解析器、同一出口，改由落空分支發起則不合規。 -/
theorem same_packet :
    Justified policy warm (some a) subj (.action a) readDNS ∧
    ¬ Justified policy warm (some a) subj .fallthrough readDNS :=
  ⟨⟨rfl,⟨rfl,List.mem_cons_self⟩,a,rfl,permitted⟩,fun h =>
    Bool.noConfusion ((classification_missed (standard_laws _) first_ok h a).symm.trans
      (show hit policy.language warm.observation a = true from rfl))⟩

theorem wrong_name :
    ¬ Justified policy warm (some a) subj (.action a)
      (.dns ⟨"other.example","A"⟩ ch) := by
  intro h
  have bad : some "login.example" = some "other.example" := h.2.1.1
  contradiction

/-- EX-T8 圖例：僅給域名，第一條只匹配 IP；第二條是可切換的域名拒絕。 -/
def named : Observation := {domain := some "login.example"}
def cfg (on : Bool) : Config :=
  ⟨[("net",⟨"net","HK","follow-route",false⟩),
    ("guard",⟨if on then "allNames" else "otherName","Reject","follow-route",false⟩)],"Direct"⟩
def gate : Policy := { policy with
  language := fun k => if k = "net" then [{ip := some (· == "203.0.113.8")}]
                       else if k = "allNames" then [{domain := some (fun d => !d.isEmpty)}]
                       else [{domain := some (· == "other.example")}]
  target := fun k => if k = "Reject" then .reject else policy.target k
  channels := fun _ _ via => [⟨"bootstrap",via⟩] }
def view (on : Bool) : Frame (cfg on) := ⟨named, fun _ => none⟩
def guardSlot (on : Bool) : Slot (cfg on) := ⟨1,by change 1 < 3; decide⟩

theorem unguarded :
    Correct gate.language (standard (cfg false)) named (some (last (cfg false))) ∧
    Justified gate (view false) (some (last (cfg false))) subj .fallthrough directDNS := by
  refine ⟨(prefix_iff (standard_laws _)).mpr ⟨Or.inl rfl,?_⟩,
    ⟨⟨rfl,q,_,rfl⟩,⟨rfl,List.mem_cons_self⟩,_,rfl,.direct,List.mem_cons_self,List.mem_cons_self⟩⟩
  intro k lt
  have h : k.val = 0 ∨ k.val = 1 := by change k.val < 2 at lt; omega
  rcases h with z|z
  · have eq : k = (⟨0,by decide⟩ : Slot (cfg false)) := Slot.ext z
    subst k; rfl
  · have eq : k = (guardSlot false) := Slot.ext z
    subst k; rfl

theorem guarded :
    Correct gate.language (standard (cfg true)) named (some (guardSlot true)) ∧
    ∀ src e, ¬ Justified gate (view true) (some (guardSlot true)) subj src e := by
  refine ⟨(prefix_iff (standard_laws _)).mpr ⟨Or.inr rfl,?_⟩,
    fun _ _ => reject_silent (p := gate) (i := (guardSlot true)) rfl⟩
  intro k lt
  have eq : k = (⟨0,by decide⟩ : Slot (cfg true)) := Slot.ext (by
    change k.val < 1 at lt; change k.val = 0; omega)
  subst k; rfl

def updated : Config :=
  ⟨[("app",{app with action := "HK"}),("web",web)],"Direct"⟩
def after : Frame updated := ⟨both,fun _ => none⟩
def updatedPolicy : Policy :=
  {policy with leaves := fun _ _ key => if key = "SG" then [.direct] else [.node "H1"]}
def aNew : Slot updated := ⟨0,by decide⟩
def mixed : Effect := .dial "203.0.113.8" 443 .direct

theorem mixed_forbidden :
    updatedPolicy.leaves updated after.intent (symbolAt toy a) = [.direct] ∧
    ¬ Cold policy warm mixed ∧ ¬ Cold updatedPolicy after mixed := by
  have win : Correct updatedPolicy.language (standard updated) after.observation (some aNew) := by
    rw [prefix_iff (standard_laws _)]
    exact ⟨Or.inr rfl,fun _ lt => False.elim (Nat.not_lt_zero _ lt)⟩
  refine ⟨rfl,fun x => ?_,fun y => ?_⟩
  · have bad : Path.direct ∈ [Path.node "S1"] :=
      (cold_iff (standard_laws _) (p := policy) (f := warm) first_ok).mp x
    simp at bad
  · have bad : Path.direct ∈ [Path.node "H1"] := (cold_iff (standard_laws _) win).mp y
    simp at bad

/-- 用兩個已解釋的域名測試表示正則的外延，不涉及任何正則引擎。
    兩者對 login.example 皆真；較晚位置可以先算完。 -/
def pair : Policy := {policy with language := fun k =>
  if k = "P" then [{domain := some (· == "login.example")}]
  else [{domain := some (fun d => d.toList.reverse.take 8 == ".example".toList.reverse)}]}
def dom : Frame toy := ⟨webOnly,fun _ => none⟩

theorem parallel_ok :
    hit pair.language dom.observation a = true ∧ hit pair.language dom.observation b = true ∧
    Admits pair (standard toy) dom none
      [.pureDone b,.pureDone a,.commit a,.issue subj (.action a) readDNS] ∧
    ¬ Admits pair (standard toy) dom none
      [.pureDone b,.issue subj (.action a) readDNS,.pureDone a,.commit a] := by
  refine ⟨rfl,rfl,?_,cannot_backdate (p := pair) (m := standard toy) (f := dom)
    [b] [.pureDone a,.commit a] subj (.action a) readDNS⟩
  simp only [Admits]
  refine ⟨trivial,(prefix_iff (standard_laws _)).mpr ⟨Or.inr rfl,fun _ lt => False.elim (Nat.not_lt_zero _ lt)⟩,
    ⟨rfl,⟨rfl,List.mem_cons_self⟩,a,rfl,?_⟩,trivial⟩
  exact ⟨.node "S1",List.mem_cons_self,List.mem_cons_self⟩

end Interconn.Execution.Check
