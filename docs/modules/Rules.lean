import Routing

/-! 路由規則｜本模組產生語義命中，排序只引用 Routing。
    無 JSON、OS 觀測或網路 I/O。RR-A 對每次實際普通求值成立，不以稽核
    日誌是否存在為限。先從獨立資料還原輸入，再對照實現，不反向擬合。 -/
namespace Interconn.Rules
open Interconn.Configuration Interconn.Routing

/-- RR-D1 一輪已交付的規範化證據，按四欄的值比較。none 表示沒有提供，
    不代表可任意丟掉已交付的證據、空字串、沒有進程或必須主動觀測。
    ip 是本輪供匹配的地址，不必等於稍後才解析出的業務地址。 -/
structure Observation where
  process : Option String := none
  path : Option String := none
  domain : Option String := none
  ip : Option String := none

/-- RR-D2 一個原子內，每個受限欄位有一個來源判定（欄內可含多種選項）。
    none 是此原子不限制這欄，與觀測缺失不同。反轉只對證據齊全的非空
    原子生效。本子語言不要求產品接受任意合取或提供任何新語法。 -/
structure Predicate where
  process : Option (String → Bool) := none
  path : Option (String → Bool) := none
  domain : Option (String → Bool) := none
  ip : Option (String → Bool) := none
  invert : Bool := false

/-- RR-D2 單欄：不限制則真，有限制但值缺失則無判定。 -/
def field (p : Option (String → Bool)) (x : Option String) : Option Bool :=
  match p with
  | none => some true
  | some f => x.map f

/-- RR-D2 欄間合取。缺失與空原子在反轉前就排除。 -/
def test (p : Predicate) (o : Observation) : Bool :=
  if !(p.process.isSome || p.path.isSome || p.domain.isSome || p.ip.isSome) then false
  else match field p.process o.process, field p.path o.path,
             field p.domain o.domain, field p.ip o.ip with
    | some a, some b, some d, some i => p.invert != (a && b && d && i)
    | _, _, _, _ => false

/-- RR-D3 固定的來源語言解釋，按同一符號的判定結果作外延比較。
    須由規格與規則資產獨立提供，所有端共用，不能依失敗史/後端改寫。
    只討論已賦義的輸入。未支援不等於空列表，不能用假解碼冒充無命中。
    未驗證實際 regex、CIDR、資產解碼、大小寫及平台到規範值的映射。 -/
abbrev Language := String → List Predicate

/-- RR-D3 每個來源位置的真值；普通位置以原子析取。Final 另由 live 加入。 -/
def hit (lang : Language) (o : Observation) {c : Config} (i : Slot c) : Bool :=
  match c.rows[i.val]? with
  | none => false
  | some row => (lang row.2.test).any fun p => test p o

/-- RR-D3 參考集合，不是端內真的跑過哪些查找，也不是執行次序。 -/
def ordinary (lang : Language) (c : Config) (o : Observation) : List (Slot c) :=
  ((List.finRange (c.rows.length + 1)).map fun i => (⟨i.val,i.isLt⟩ : Slot c)).filter
    (hit lang o)

variable {c : Config} {m : Model c} {lang : Language} {o : Observation}
  {i j : Slot c} {out : Option (Slot c)}

/-- RR-A 成功的語義位置（含內部實際採用的結果）必須是參考命中的勝者。
    none 是未交出決策的明確失敗，不能代表命中 Reject 或發出後失敗。
    只要採用了位置就記 some；合併/短路可提交等價證據而不保存位置。 -/
def Correct (lang : Language) (m : Model c) (o : Observation)
    (out : Option (Slot c)) : Prop :=
  ∀ i, out = some i → m.win (live (ordinary lang c o)) i

/-- RR-T1 進程證據缺失時，即使反轉也不能靠缺失取得進程原子的命中。 -/
theorem missing_process (p : Predicate) (f : String → Bool)
    (req : p.process = some f) (absent : o.process = none) : test p o = false := by
  simp [test,field,req,absent]

theorem ordinary_iff : i ∈ ordinary lang c o ↔ hit lang o i = true := by
  rw [ordinary, List.mem_filter]
  refine ⟨And.right,fun h => ⟨?_,h⟩⟩
  exact List.mem_map.mpr ⟨⟨i.val,i.isLt⟩,by unfold List.finRange; exact List.mem_ofFn.mpr ⟨_,rfl⟩,Slot.ext rfl⟩

/-- RR-T2 成功答案一定真實參賽（RT-02），且不能漏掉任何更早真命中（RT-01）。
    反向給出最短的短路驗收判準。 -/
theorem prefix_iff (laws : Laws m) :
    Correct lang m o (some i) ↔
      (i = last c ∨ hit lang o i = true) ∧
        ∀ j, pos j i → hit lang o j = false := by
  have eq : Correct lang m o (some i) ↔ m.win (live (ordinary lang c o)) i := by
    constructor
    · exact fun h => h i rfl
    · rintro w j e
      exact Option.some.inj e ▸ w
  rw [eq, exact_winner laws]
  constructor
  · intro h
    refine ⟨by simpa [live,ordinary_iff] using h.1,fun j lt => ?_⟩
    cases e : hit lang o j with
    | false => rfl
    | true => exact False.elim (Nat.not_le_of_gt lt
        (h.2 j (List.mem_cons_of_mem _ (ordinary_iff.mpr e))))
  · rintro ⟨mem,noEarlier⟩
    refine ⟨by simpa [live,ordinary_iff] using mem,fun j hj => ?_⟩
    rcases List.mem_cons.mp hj with e | e
    · subst j
      exact Nat.le_of_lt_succ i.isLt
    · exact Nat.le_of_not_lt fun lt =>
        Bool.noConfusion ((noEarlier j lt).symm.trans (ordinary_iff.mp e))

/-- RR-T3 不同端或歷史，只要規則解釋、配置及輸入相同，成功位置必相同。
    不要求成功率相同，也不把隱藏狀態放進觀測。 -/
theorem same_success {b : Model c} (ha : Laws m) (hb : Laws b)
    (x : Correct lang m o (some i)) (y : Correct lang b o (some j)) : i = j := by
  have u := minimal ha (x _ rfl)
  have v := minimal hb (y _ rfl)
  exact Slot.ext (Nat.le_antisymm (u.2 _ v.1) (v.2 _ u.1))

/-- RR-T4 可取得一個合規成功值；只是存在見證。 -/
theorem possible (lang : Language) (o : Observation) (laws : Laws m) :
    ∃ i, Correct lang m o (some i) := by
  obtain ⟨i,w,_⟩ := live_winner laws (ordinary lang c o)
  refine ⟨i,?_⟩
  rintro j e
  exact Option.some.inj e ▸ w

theorem explicit_failure (lang : Language) (m : Model c) (o : Observation) :
    Correct lang m o none := by
  intro i h
  contradiction

/- RR-T5 兩個試例使用 Configuration.Example 的來源，非宣告平台功能。 -/
namespace Check
open Interconn.Configuration.Example

def language : Language := fun key =>
  if key = "P" then [{process := some (· == "app")}]
  else if key = "d" then [{domain := some (· == "login.example")}] else []
def both : Observation := {process := some "app", domain := some "login.example"}
def webOnly : Observation := {domain := some "login.example"}
def a : Slot toy := ⟨0,by decide⟩
def b : Slot toy := ⟨1,by decide⟩

theorem first_ok : Correct language (standard toy) both (some a) := by
  rw [prefix_iff (standard_laws _)]
  exact ⟨Or.inr rfl,fun _ lt => False.elim (Nat.not_lt_zero _ lt)⟩

theorem omission : ¬ Correct language (standard toy) both (some b) := by
  intro h
  exact (by decide : a ≠ b) (same_success (standard_laws _) (standard_laws _) first_ok h)

theorem invention : ¬ Correct language (standard toy) webOnly (some a) := by
  intro h
  rcases ((prefix_iff (standard_laws _)).mp h).1 with e|e
  · exact (by decide : a ≠ last toy) e
  · contradiction

end Check
end Interconn.Rules
