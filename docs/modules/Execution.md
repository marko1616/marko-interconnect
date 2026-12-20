# 規則執行｜只對受管外部副作用強制短路

[模組索引](README.md) · [Lean 證明](Execution.lean) · [路由規則](Rules.md) · [路由排序](Routing.md) · [配置警告與範例](Configuration.md)

兩條域名正則都命中。位置 1 可以比位置 0 先算完，但不能搶先查 DNS。**短路限制的是誰可以發起外部操作，不是誰可以先計算。** 即使兩個分支會送出完全相同的封包，授權也不能互借。各端須分別提供符合本規格的證據。

> **DNS 讀取也算外發。** 若普通規則全落空，實現可能依 Final 解析再以 IP 分類；IP 拒絕撤銷不了已送出的查詢。要避免這條路徑，請在首次可能外發前以當時已知的條件命中不外查的終止規則。域名已選定代理，不代表該代理不會為連線解析。

## 一、形式化部分

### 定義

**EX-D1　受管事件** · [Effect](Execution.lean#L29)

計算實際發起的業務 DNS 讀、業務連線嘗試及本切片的 UDP 目標外發。查詢記錄問題、類型、解析器與傳輸路徑；撥號記錄地址、埠和葉路徑。逾時、取消、競速落敗或未採用答案均不抹去已發起事件。純本地正則與無外發的快取讀不算；經本地 API 觸發外查仍算。

**EX-D2　有效輸入與授權** · [Policy](Execution.lean#L50) · [Grants](Execution.lean#L77) · [Cold](Execution.lean#L152)

固定仍可使用的配置 c、同源規則資產、選擇子圖、DNS 解釋、顯式使用者意圖和本輪證據。按來源位置取符號動作與 DNS 模式，Final 使用預設。Reject 無路徑，Direct 只含直連，組動作只含按本版本及意圖允許的葉路徑。DNS 還要對上此路徑和模式可用的解析器與傳輸組合。Cold 從同一有效輸入的最小命中位置重算路徑授權，不從熱執行結果反推。

**EX-D3　目標對照** · [Subject、SameSubject](Execution.lean#L84)

每次發起前，從同一入口請求和可歸屬於它的地址獨立確定問題與端點。DNS 要求本輪域名與問題名稱相同，且問題含記錄類型在清單中；撥號要求地址和埠成對在清單中。另按[觀測契約](Observation.md)的 `IRM.Scoped` 核對每個業務問題的解析資格；同名不代表可以查詢。這是目標對應，不規定快取、去重、重試或最少發包次數。不能把發起後才到達的地址倒填到此前的端點清單。

**EX-D4　來源分支** · [Origin](Execution.lean#L96) · [Owns](Execution.lean#L104)

`action(i)` 是位置 i 自身的操作，含執行勝者的撥號解析；`fallthrough` 專指普通規則落空後、依 Final 授權為 IP 重判發起的分類 DNS；`speculative` 指缺少決策承擔的先行外發。分支依實際因果關係認定，不能僅因解析器相同便重貼標籤。一般的 Final 業務撥號屬於 `action(last)`，不是 `fallthrough`。

**EX-D5　單輪事件序列** · [Step、Admits](Execution.lean#L119) · [Round、Contracts](Execution.lean#L138)

一輪固定配置、匹配證據和意圖。從無決策開始，按發起順序讀取：

| 事件 | 前提 | 結果 |
|---|---|---|
| pureDone(i) | 僅表示純本地計算完成 | 決策不變 |
| commit(i) | 尚未提交且 i 滿足 RR-A | 本輪勝者確定為 i |
| issue(s, src, e) | 按當時已確定的勝者及目標對照 s 檢查 EX-A | 決策不變 |

commit 表示語義上已能確定勝者，不要求具體指令或日誌。未提交即可明確失敗，不可外發；已提交也不必成功執行。再次分類另起一輪，不能改寫原來的序列。相同事件按出現位置逐筆審查。

### 公理

**EX-A　外發只屬於發起時已勝出的分支** · [Justified](Execution.lean#L110)

對每筆受管外發，令 u 為其**之前**已成立的決策，要求：

$$
\operatorname{Owns}(u,src,e) \land \operatorname{SameSubject}(o,s,e)
\land \exists i,\;u=\operatorname{some}(i)\land \operatorname{Grants}(p,f,i,e).
$$

成功決策另須符合 RR-A。每輪的合規入口是 `Contracts p m r`，即 `Admits p m r.frame none r.trace`；排序五公理由 `Laws m` 給出。只檢查最終位置與外發清單不夠：兩者可能完全相同，但發起順序不同。不得用最終勝者初始化檢查、虛構缺少已知證據的一輪，或把推測外發移到提交後。允許在相同授權和目標仍適用時重複操作。

### 定理與證明

**EX-T1　發起時已有正確勝者（RT-06）** · [after_prefix](Execution.lean#L181) · [at_issue](Execution.lean#L213) · [obeys、no_decision](Execution.lean#L156)

**定理。** 任取合規輪次中的一次外發，嚴格在其之前有正確提交，該位置授權此次操作。
**證明。** 在該事件處切分序列，對前綴歸納。純計算和外發不改變狀態，只有通過 RR-A 的提交能從無決策改成已決策。無決策不能滿足 Justified。由 some 單射性取回同一位置的 Grants。

**EX-T2　弱重啟等價（RT-09）** · [restart、cold_iff](Execution.lean#L165) · [acquired_restart](Execution.lean#L226)

**定理。** 相同有效輸入下，成功位置的路徑授權等於冷算授權；實際發起只要求落在該集合。另有對應取得及 CFG-A1/A2 時，可追到真實忠實交付。
**證明。** 由 EX-T1 和排序最小元唯一性代入 Grants，再用 CFG-T5。未要求重放封包、快取、結果或整條請求共用一個快照。

**EX-T3–6　拒絕與短路（RT-03、07、08）** · [reject_silent](Execution.lean#L236) · [short_circuit、trace_short_circuit](Execution.lean#L243) · [classification_missed](Execution.lean#L262) · [no_speculation](Execution.lean#L279)

**定理。** Reject 不授權本輪外發。有更早的真命中時，較晚分支不得外發。落空分類查詢要求全部普通規則均未命中。未決推測不能外發。
**證明。** Reject 的路徑集合為空。由 EX-T1 取出發起前的合法決策；Owns 要求它就是發起位置，與 RR-T2 的前綴無命中條件合用。落空分類的見證是 Final，所有普通位置都更早。推測分支沒有 Owns 見證。結論不回溯撤銷先前其他輪次的合法查詢。

**EX-T7–8　重複自由與辨別案例** · [repeat_allowed](Execution.lean#L283) · [Check](Execution.lean#L313)

**定理與證明。** 對前綴歸納，在相同檢查點可重複已獲授權的外發。構造有真實抽象外發的 joint、無外發但錯判的 quiet、同路徑不同分支的 losing_branch、相同封包的 same_packet、錯誤通道／名稱／埠、跨版本混用，以及僅改一項域名匹配條件的 guarded 和 unguarded。後兩例只給域名且 IP 不可見，即使 IP 規則在前也不能僅憑缺失的 IP 命中。

**EX-T9　純計算順序自由（RT-03）** · [local_irrelevant、cannot_backdate](Execution.lean#L298) · [parallel_ok](Execution.lean#L452)

**定理與證明。** 對任意前綴歸納，加入或移除 pureDone 不改變合規性，因而完成標記可任意重排。兩條域名條件均真，位置 1 先完成仍可由位置 0 發起 DNS；同一 DNS 若提到提交前則不合規。這是判定結果的例子，並非對正則引擎或執行緒安全的證明。

## 二、實現部分

- [Windows 決策](../../client/src/v1/policy.rs#L523)：普通落空、有域名而無 IP、Final 不是 Reject 且存在 CIDR 時才返回 Resolve。[規劃器](../../client/src/v1/flow.rs#L236) 在 Resolve 分支拿到地址再判；普通 Route 分支也可能為撥號解析，但不以答案重判。[應用 DNS](../../client/src/v1/dns.rs#L193) 是獨立入口。
- [原生生成器](../../server/compiler.py#L289) 可能在終止動作前生成 resolve，[兩段間](../../server/compiler.py#L353) 另有 resolve。應按來源分支審查，不把生成行號當來源位置，也不能將配置結構測試當成已驗證核心發包順序。
- **審查邊界。** 覆蓋所有受管發起，核對操作前已知的證據、實際來源分支、通道、目標、快照和提交點。判定前在入口偷偷外查也要計入。僅有封包或最終出口都不能證明因果歸屬。Lean 不從系統還原事件，不能自行驗證 Subject 清單、Policy 同源性、地址來源、跨輪取得資格或歷史是否完整。CNAME 後繼、基礎設施解析、健康探測和其他外部操作不在此切片。缺證據時不能宣稱實現通過。
