# 配置文件｜交付的是哪份策略，現在可以讀到哪一份？

[模組索引與審查規則](README.md) · [Lean 證明](Configuration.lean) · 下游：[路由](Routing.md) · [規則執行](Execution.md)

`app` 在規則字典先宣告，`login` 卻在裝置使用的策略裡先被引用。兩端應該把哪條叫做「位置 0」？本模組回答這個問題，也研究切換期間兩次取得是否一致，**不決定哪條命中、誰勝出**。例如宣告順序相同、策略分別引用 `[login, app]` 和 `[app, login]`，位置 0 分別是 login 和 app。

> CFG-A1 檢查交付內容。CFG-A2 要求所有讀者看到的結果能按同一個生效順序解釋，單位是**取得一次配置**，不是整條連線。

## 一、形式化部分

**工程解釋是契約的一部分。** 同編號 Lean Docstring 給出對照邊界；Lean 檢查定義、命題與證明，不會驗證註解或替實現挑選正確的對照。凡下文稱「完整」只指 CFG-D1 的路由切片，不含整個應用狀態。

### 定義

**CFG-D1　來源檔與綁定結果** · [Lean](Configuration.lean#L17)

只取路由相關的來源資訊 $G=(D,Q,B)$。$D$ 按鍵找規則內容；$Q$ 按策略鍵找有序引用列表及 Final 動作；$B$ 按裝置和 variant 找策略鍵。三者均可未定義。規則內容保留謂詞、動作、DNS 模式與 mandatory 標記；前三項當作不透明的符號，不在這裡解釋。

綁定結果 $c$ 由「來源鍵與內容的有序列」及「Final 動作」構成。它不是某個平台編譯出的指令列表。

對照時須從固定輸入取出三張映射（按查詢結果相等），不能從輸出倒推一份方便的檔案。`Body` 的 test、action、dns 是完整條件、指定動作、解析模式的來源符號，不是本次判斷結果、葉節點或 DNS 回覆。各端使用共同的無歧義符號編碼，按字串值比較，不把不同語義壓成同一標籤。未形式化 JSON 到符號的翻譯與符號的網路效果。

**CFG-D2　綁定關係** · [`Bound`](Configuration.lean#L46)

若 $B(d,v)=k$、$Q(k)=([u_0,\ldots,u_{n-1}],f)$，且所有 $D(u_i)$ 存在，則且僅則下列結果與這次綁定相符：

$$
c=\bigl([(u_0,D(u_0)),\ldots,(u_{n-1},D(u_{n-1}))],f\bigr).
$$

因此未引用的字典項沒有位置；字典遍歷順序與顯示標籤不參與編號。缺失的引用不能悄悄刪掉。

**CFG-D3　順序相關的合法性** · [`Valid`](Configuration.lean#L60)

普通位置數 $0\le n\le256$，引用鍵不重複，mandatory 構成前綴。等價地，任何兩條前後有序的普通規則，不能前者為 normal 而後者為 mandatory。這不是整個 JSON schema 的合法性判定。

**CFG-D4　來源位置** · [`Slot`、`last`、`pos`](Configuration.lean#L67)

位置集合 $I_c$ 共 $n+1$ 格。普通位置為 $0,\dots,n-1$，最後一格 $f_c=n$ 保留給 Final。$i<_c j$ 表示兩格的來源下標嚴格遞增。它是位置的關係，不是規則命中的宣告。兩份等長配置不因下標相同就代表同一規則。

位置集合與 $\operatorname{Fin}(n+1)$ 同構，但用帶配置參數的結構 `Slot c`，不再是抹去 c 的縮寫。[symbolAt](Configuration.lean#L145) 讀取同一配置的符號動作。內容相等可在證明後搬運位置；不同配置等長不允許直接代入。裸下標重新封裝仍可通過界限檢查，不等於有跨配置重用的證據。

**CFG-D5　快照與交付** · [Snapshot、Delivery](Configuration.lean#L188)

快照是不可變的抽象配置值 $c$，按有序的鍵與內容及 Final 全部相等判定，不以物件地址或版本標記判定。交付紀錄 $d=(G,c,t_d)$ 帶來源與完成序位，所屬歷史固定裝置和 variant。允許同值多次交付、同份交付多次生效。值本身不攜帶「已合法」證明，否則無法表達錯誤交付。

**CFG-D6　操作窗口** · [Window](Configuration.lean#L200)

一次操作從呼叫 $b_i$ 至完成 $e_i$，$b_i\le e_i$。用自然數表示事件的邏輯順序，不要求讀取物理時鐘。已知先完成再呼叫必須保留嚴格先後；不能用低解析度時間戳抹平。切換可提前準備，最早生效點 $l_i=\max(b_i,t_d)$；其餘操作 $l_i=b_i$。

**CFG-D7　操作結果** · [Operation、Event](Configuration.lean#L210)

- `activate d`：實際切換至 d，包含首次啟動載入與主動回滾。窗口止於確認已生效；若無確認，止於切換實際完成。下載、驗證、按下 Reload、快取寫入都不自動算切換。
- `acquire c`：消費者成功取得的實際配置語義；窗口止於取得，而非撥號結束。可用不可變引用或等價的編譯結果表示，不要求實際複製。不能只讀版本號作證。
- `failedRead`：取得失敗且沒有交付任何值，不等於回傳舊策略、空策略或 Direct。沒有改變活動狀態的更新嘗試無須列為切換；已切換後持久化失敗仍要列入切換。未承諾更新失敗後必須繼續服務或停止服務。

**CFG-D8　執行歷史與共同次序** · [History](Configuration.lean#L224) · [Anchored、Ordered、Latest、ReadsFrom](Configuration.lean#L252)

同一端的同一裝置、variant、同一次運行中共用活動策略的所有讀者構成一域。從尚未生效開始記錄有限、操作均已結束的完整歷史 $h$；啟動時可有已備妥的交付，但仍要記首次生效。不可按執行緒、快照或輸出拆域。$I_h=\operatorname{Fin}(n)$ 只是本段操作身份，非時間；兩次生效即使內容相同仍是兩個事件。$W_h$ 是生效事件集合，$R_h$ 是成功取得集合。記 $D_h$ 為本域交付紀錄列表。

- $\operatorname{Anchored}(E,h)$：每個交付紀錄 $(G,c,t)\in D_h$ 滿足 $E(G,d_h,v_h,c)$（$d_h,v_h$ 是此域的裝置與 variant），且每個生效事件的來源交付都在 $D_h$ 中。反向不要求。
- $\operatorname{Ordered}(h,\rho)$：每個 $l_i\le e_i$，$\rho:I_h\to\mathbb N$ 是單射，$e_i<l_j\Rightarrow\rho(i)<\rho(j)$。秩表示共同先後，不是版本或時鐘值。重疊窗口允許選序，仍須與整段歷史一致。
- $\operatorname{Latest}_\rho(w,r)$：$w\in W_h$、$\rho(w)<\rho(r)$，且任一在 r 之前的生效 j 有 $\rho(j)\le\rho(w)$。最近指最近生效，不是最後下載。

### 公理

**CFG-A1　成功交付必須忠實綁定** · [`Faithful`](Configuration.lean#L86)

用 $E(G,d,v,c)$ 表示某實現把 c 作為該來源、裝置和 variant 的策略交付。要求：

$$
\forall G,d,v,c,\quad E(G,d,v,c)\;\Longrightarrow\;
\operatorname{Bound}(G,d,v,c)\land\operatorname{Valid}(c).
$$

這是把原來「合法且已綁定」的輸入前提改寫成的**配置模組義務**。它不是第六條路由公理。不要求任意檔案皆能發布；也不允許把靜默改序後的輸出倒稱為原始輸入。後端若只有編譯產物，應對照其所代表的來源策略，不要求逐位元相同。

**工程邊界。** $E$ 涵蓋該端的所有成功交付，與 [CFG-D5](Configuration.lean#L188) 的實際交付紀錄共用解釋。A1 不包含時間；即使 $E(G,d,v,c)$ 成立，也不能推斷某次運行已拿到或已啟用 c。拒絕交付不違反這個單向蘊涵。

**CFG-A2　配置取得的共同線性化** · [Linearizable、Contracts](Configuration.lean#L277)

對該實現的**每段**適用歷史 $h\in\mathcal H$，必須滿足：

$$
\begin{aligned}
&\operatorname{Anchored}(E,h)\ \land\ \exists\rho,\;\operatorname{Ordered}(h,\rho)\\
&\qquad\land\ \forall r\in R_h,\;\exists w\in W_h,\quad
\operatorname{Latest}_\rho(w,r)\land c_r=c_w .
\end{aligned}
$$

**每段歷史必須存在一個對所有讀都成立的解釋，不要求它唯一。** $\forall h\;\exists\rho\;\forall r$，不能改成 $\forall h\;\forall r\;\exists\rho$。其中 $c_r$ 是成功取得的值，$c_w$ 是 w 所指交付中的值。一次成功取得的全部欄位同屬最近一次生效。初次生效前不可成功讀。明確失敗無讀值，不承諾可用性、熱更新、更新期限、耐久性或崩潰中未完成操作的結果。A2 不自行保證交付忠實，這是 A1 的工作。

**判別例。** 舊策略已生效。切換窗口 [2,9]，兩次讀分別為 [3,4]、[5,6]。若舊新內容不同且只有一次切換，舊舊、舊新、新新各有共同解釋；新舊沒有，儘管每個讀單獨看都與切換重疊。若另有一次正式回滾則重新判斷。兩個端不必在同一時刻生效。

### 定理與證明

**CFG-T1　綁定唯一** · [`same_rows`、`bind_unique`、`shared_binding`](Configuration.lean#L94)

**定理。** 同一來源、裝置與 variant 的成功綁定至多有一個結果。同一檔案的兩個綁定若指向相同策略且都有結果，結果也相同。這裡不需要 CFG-A1。

**證明。** 映射 B 決定策略鍵，Q 決定引用次序與 Final；對引用列表歸納，每個鍵的內容由 D 唯一決定。沒有可供兩個結果分歧的位置。

**CFG-T2　兩個配置實現交付一致** · [`publication_agreement`](Configuration.lean#L131)

**定理。** 兩實現都遵守 CFG-A1、使用同一來源且綁定到同一策略、都交付成功，則交付的抽象配置相等。

**證明。** CFG-A1 提供兩份 Bound 證據；由 CFG-T1 即得。若只知道同名策略，不知道是同一份來源，不能套用。

**CFG-T3　Final 位置在後** · [`before_final`](Configuration.lean#L138)

**定理。** 每個非 Final 位置都嚴格早於 Final。

**證明。** 任意下標小於 $n+1$ 且不等於 $n$，故小於 $n$。這不能推出 Final 必然參賽；參賽由路由 RT-D2 定義。

**CFG-T4　要求可同時滿足** · [`Example.fits`、`Example.satisfiable`](Configuration.lean#L154)

**定理。** 存在忠實而且至少交付過一份合法策略的實現模型。

**證明。** 取交付關係為 Bound 與 Valid 的合取，構造兩台裝置引用同一份兩條規則的策略。這是非空見證，不是要求實現採用範例值或支持所有平台。

**CFG-T5　成功讀的來源** · [acquired_origin、acquired_faithful、no_unactivated_read](Configuration.lean#L289)

**定理。** A2 保證讀值可追溯到該域的生效與交付，交付不晚於讀完成；沒有生效就沒有成功讀。加 A1 才推出該來源的 Bound 和 Valid。

**證明。** ReadsFrom 給出生效 w，Anchored 給出交付。若交付在讀完成後才發生，窗口保序迫使讀先於 w，矛盾。對該次交付套用 A1。

**CFG-T6　最近生效唯一** · [latest_unique、stable_read](Configuration.lean#L326)

**定理。** 固定共同秩，一個讀只能有一個最近生效事件。指向同一生效的成功讀得到相同內容。

**證明。** 兩個最大秩互不大於對方，由單射得事件相同。用 ReadsFrom 代入。

**CFG-T7　生效可見** · [after_applied](Configuration.lean#L339)

**定理。** 切換完成後才開始的成功讀，若其他生效窗口均在該切換前或該讀後，必得該切換的內容。

**證明。** 保序把其他生效排除在兩者之間，再用 CFG-T6。

**CFG-T8　無第三種拼接值** · [old_or_new](Configuration.lean#L357)

**定理。** 若所有生效內容只可能是舊或新，成功讀也只可能是兩者之一，即使讀與切換重疊。

**證明。** ReadsFrom 要求整個值等於某次生效的值。不能僅靠 Valid 排除混合配置。

**CFG-T9　先後讀不倒退** · [no_reversal、no_new_then_old](Configuration.lean#L365)

**定理。** 前讀完成才開始後讀，後讀的來源事件秩不早於前讀的來源事件秩。若新舊內容各只對應一次生效、舊先新後，就不可能先讀新再讀舊。

**證明。** 前讀的來源也早於後讀，因此不晚於後讀的最近來源。對兩個讀分別套用來源唯一的前提即得矛盾。這不是對配置字串排序。

**CFG-T10　共同模型、獨立性和反例** · [Check](Configuration.lean#L389)

**命題與證明（具體構造）。** `joint` 在兩次交付、兩次生效、兩次讀的非空歷史給出共同秩。`independent_A1` 把錯誤排列當作正確來源交付，後續讀完全一致；`independent_A2` 保持忠實交付、同一切換內先讀新再讀舊。取各自單段歷史作為模型的歷史集，即得兩方向獨立性。這些是抽象見證，不是合規客戶端。

`failed_allowed` 允許明確取得失敗；`late` 中生效在 2 結束，之後讀舊被 `stale_rejected` 排除；`future_rejected` 排除交付尚未完成就宣告生效。舊配置 [app, web] / Direct，新配置 [web, app] / HK，混合 [app, web] / HK：`torn_valid` 證明通過順序合法性，`torn_rejected` 仍排除這個讀值。`slot_regression` 同時檢查兩份等長配置的第 0 格符號不同且位置不能直接混用。

## 二、實現部分

**基線及約束強度見[索引](README.md)。**以下描述現有 Python 服務端。

- [v2 schema](../../server/schema/config-v2.json#L2170) 將 `routing.policies[k].rules` 定為有序、唯一引用的陣列，另列 final。[驗證](../../server/configuration.py#L242) 拒絕 mandatory 落在 normal 後，並不替使用者重排。
- [裝置綁定](../../server/configuration.py#L385) 分別處理 canonical 與各 variant，沿策略列表取規則，展開匹配項，補上缺省的 normal 和 follow-route。`label` 可以覆蓋輸出 `id`，不可把輸出顯示名等同來源鍵。
- [舊版遷移](../../server/migration.py#L233) 先產生來源列表：強制鏈應用、其餘應用、目的地、適用的 network、direct、domestic、sg、foreign，再另給 Final。實際項目依啟用狀態與模式而定。**這是產生特定配置的方法，不是所有裝置都要採用的謂詞類別優先序。**
- [Windows 投影](../../server/v1_projection.py#L116) 與[原生生成](../../server/compiler.py#L235) 可把同一來源展開為不同數目的指令。跨端如何比較見路由 RT-T4、RT-T7。

**強制審查示例。** 改寫綁定器，先把字典按文字排序以便儲存，再按引用陣列取回，可以符合 CFG-A1；若直接按排序後的字典交付，則違反 CFG-D2、CFG-A1。兩者都涉及契約，都要代碼審查。至少測試引用序與宣告序相反、空列表、缺失引用、非法 mandatory 次序，並保留原始輸入供比對。

### 配置警告：IP 拒絕不能撤銷先前的 DNS 讀取

> **想避免未收錄的域名落入 IP 分類而外查，必須在第一次可能外發前，用已知資訊短路解析。** 只有域名、普通規則全落空時，實現可能依 Final 的 DNS 授權查詢，再拿地址重判。即使 IP 最終命中 Reject，解析器也可能已記錄名稱。快取命中、逾時、丟棄回覆都不是保密契約。這是[執行契約 EX-A](Execution.md)的配置提示，不是 CFG-A1、A2 的額外合法性條件。

**進程和域名都可以用來短路，但前提是入口確實拿得到。** 不希望洩漏時，請讓代理入口直接提供域名，或讓 TUN 提供有效的進程名或路徑，並在允許分類或解析之前放置拒絕規則。缺少證據時也不能放行，就要同時檢查 IP 例外和預設拒絕。Windows 不再用歷史 DNS 回答替真 IP 猜名稱：多個域名可能共用 CDN 位址。Mixed 沒有原進程，嗅探也可能沒有結果。進程規則不涵蓋獨立的應用 DNS；選中代理仍可為連線解析。見 [Windows 對照](../../client/docs/irm1.md)。

v2 的 `routing.rules` 中可添加下列具名規則（片段），並在該裝置實際引用的策略 `rules` 陣列內把 guard 放到允許項之後、可能觸發分類的 IP 規則之前。只定義不引用不生效。

```json
{
  "guard": {
    "match": {"any": [{"domain_regex": ["^.+$"]}]},
    "route": {"kind": "reject"}
  }
}
```

它拒絕其位置上所有帶非空域名的剩餘請求，包括同時有名稱和 IP 者；不是只拒絕某個特定網段。只有 IP 而無名稱時不匹配。如果前面已有其他授權 DNS 的勝者，這個 guard 不會生效。應用先前的獨立 DNS、入口之外的查詢及節點自身解析也不能由本輪撤銷。若只想避開直連 DNS 而仍允許遠端查詢，應另查該規則的解析器及傳輸授權。

例如在 `routing.policies` 選定的策略中，假設已有例外 `login` 及網段規則 `net`：

```json
{"rules":["login","guard","net"],"final":{"kind":"direct"}}
```

- 只給未收錄的 `other.example`：命中 guard。本輪沒有外查或業務撥號授權。去掉 guard，在沒有 Hosts、快取等本地答案時，Windows 的分類解析可能走直連 Bootstrap；之後才看到網段結果。
- 同時提供 `other.example` 與命中 net 的 IP：以上順序由 guard 勝出；調成 login、net、guard 則由 net 勝出。僅給 IP 時 guard 不匹配。若要保留已知 IP 的特定例外，須審查這個差別。
- 允許項自身仍可依授權解析。應用的獨立 DNS 入口也要核對，不能假設它會拿到業務連線的進程資訊。範例只代表非空規範域名，不覆蓋入口外的 DNS。

### Windows 生效與取得的審查入口

- [刷新結果](../../client/src/v1/refresh.rs#L35) 區分 Applied、RestartRequired、Failed 等。請求重新載入不是已生效；[前綴變更需重啟](../../client/src/v1/forward.rs#L1386) 不自動算切換。
- [原地更新或換核心](../../client/src/v1/forward.rs#L1085)都在[同一把寫鎖](../../client/src/v1/selection.rs#L58)內替換策略與配套的撥號器。替換是生效點，早於[記錄 Applied](../../client/src/v1/forward.rs#L1433)及離線快取保存。未通過檢查的候選核心不替換當前值。
- [Router::plan 與 answer](../../client/src/v1/flow.rs#L109) 各自取得策略和撥號器。審查要追到消費者實際取得的內容，不能把一條長壽連線的開始時間當成所有後續新取得的開始時間。如何界定一次取得須對照端的實際接口與資料依賴，不按測試結果事後重劃。
- 一次取得後持有多久、是否重取、在途撥號是否取消、先前取得的舊值能否繼續用、失敗後是否停服、跨重啟恢復及使用者手選皆未由 A2 裁決。參見 [Forward T2](Forward.md) 與 [Windows 舊引用回歸測試](../../client/docs/irm1.md)。
