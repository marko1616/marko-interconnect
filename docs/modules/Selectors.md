# 選擇子｜規則勝出後，誰決定這次的出口？

[模組索引與審查規則](README.md) · [Lean 證明](Selectors.lean) · [配置文件](Configuration.md) · [單輪路由](Routing.md) · [規則執行](Execution.md)

有三個組。方括號內是這個組可以直接選的東西，第一項是預設。Music 的使用者親自點過 J1。

```text
JP       [ J1, J2 ]       沒有手選
Video    [ JP, S1 ]       沒有手選
Music    [ J1, J2 ]       手選 J1
```

三個組目前都走 J1。現在把 JP 切到 J2，**Video 跟著變，Music 不變**。再把 Music 的預設改為 J2，Music 仍然不變。另一台從沒點過 Music 的機器，這時卻會走 J2。

這兩次變化回答的是不同問題。第一次要知道 Video **在讀誰的選擇**；第二次要知道 Music **有沒有記下選擇**。一張「組 → 目前出口」的表，兩個問題都答不了。

### 一次讀取，從選單到授權

假設已切換 JP，而 Video 仍用預設。沿著圖從上往下讀，每一步只回答一個問題：

```text
配置      Video 可選 JP 或 S1，預設 JP
  ↓       讀取手選
意圖      Video 沒點過，JP 點了 J2
  ↓       空白欄補上預設
直接成員  Video 選 JP，JP 選 J2
  ↓       從 Video 沿引用走
求值      Video → JP → J2
  ↓       交給執行層
授權      這個組只給出 J2，沒有 J1
```

注意第二步：補預設只為了這次讀取，不能把補好的值寫回手選表。換配置時，要帶走的是**補之前**的紀錄。

---

## 一、形式化部分（IRM-1 · 靜態單選）

本節對應 [Selectors.lean](Selectors.lean) 的 `Interconn.Selectors`，為 IRM-1 正式審查基準。定義與定理不依賴特定的深度常數；32 層預算僅作為 Windows 實作護欄（見實現部分）。

### 1. 直接成員與良基圖（SEL-D1）

假設 JP 暫時只有 J1 一個節點。如果 Video 直接保存 J1，等 JP 新增 J2 並切過去，Video 甚至不知道自己曾經跟 JP 有關。解法是把「去讀 JP」本身存成一個選項。

**SEL-D1 · 直接成員** · [`Member`、`Graph`](Selectors.lean#L7)

固定一份已編譯配置 $G$。$K$ 是這份配置的有限組鍵集合，$N$ 是有限節點 ID 集合。成員的取值域是帶標籤的不交並 $N+K$，兩種注入寫作 $\mathrm{node}$ 和 $\mathrm{group}$，因此即使字串相同，節點與組仍嚴格區分。

組 $k$ 有一列有序成員 $M_k$，去重後得到可選值集合 $S_k$，並指定其中一個預設 $d_k$（帶基點集合）：

$$
\begin{gathered}
G=(K,N,(M_k,d_k)_{k\in K}),\\
d_k\in S_k=\operatorname{set}(M_k)\subseteq N+K .
\end{gathered}
$$

只要能給出 $d_k\in S_k$，該組就不可能為空。順序決定介面排列與預設首項；實際選擇按帶標籤的成員身份記錄，不按顯示名或行號。

為排除循環引用（例如 A 可選 B 且 B 可選 A，即使預設都指節點，兩次合法手選仍會繞圈），對**所有**直接引用要求存在一個自然數下降標號 $\rho$：

$$
\mathrm{group}(j)\in S_k \quad\Longrightarrow\quad \rho(j)<\rho(k).
$$

在有限圖上，這恰好等價於無環。$\rho$ 是證明遞迴能終止的見證，不是配置欄位。

### 2. 使用者意圖與默認消去（SEL-D2、SEL-T1）

試著用普通函數 $K\to N+K$ 存選擇：把 Video 填成 J2 沒有型別錯誤，但 Video 的選單裡根本只有 JP 和 S1。**能經過 JP 到 J2，不代表能在 Video 直接點 J2。** 因此改用依賴積，讓每一欄只能填本組的可選集合 $S_k$；再給每欄多加一個單點 $1=\{\star\}$ 表示「沒點過」，與「手選預設」區分開。

**SEL-D2 · 兩個選擇空間** · [`Choice`、`Eff`、`eps`](Selectors.lean#L26)

$$
\begin{aligned}
\mathcal C(G) &= \prod_{k\in K}(1+S_k),\\
\mathcal E(G) &= \prod_{k\in K} S_k .
\end{aligned}
$$

第一行收集所有可能的手選意圖 $c$，第二行收集補好預設後的生效直接選擇 $e$。只要約定「點了什麼就讀什麼」，讀取函數 $1+S_k\to S_k$ 剩下的唯一自由度就是把空白 $\star$ 映到哪個元素——這正好等價於指定預設 $d_k$（見 [`fill_unique`、`eps_fill`](Selectors.lean#L500)）。把空白欄補上預設，即得消去映射 $\varepsilon_G:\mathcal C(G)\to\mathcal E(G)$：

$$
\varepsilon_G(c)_k =
\begin{cases}
d_k & c_k=\star,\\
m & c_k=\mathrm{some}(m).
\end{cases}
$$

**SEL-T1 · 資訊在讀取預設時已經丟失** · [`split_epi`、`lossy`](Selectors.lean#L35)

令 $\eta(e)_k=\mathrm{some}(e_k)$（把每欄都標成手選），則 $\varepsilon_G\circ\eta=\mathrm{id}_{\mathcal E(G)}$；但對全空白的 $c$，只要至少有一個組，就有 $\eta(\varepsilon_G(c))\ne c$ 而兩者讀出同一份有效選擇。$\varepsilon_G$ 是分裂滿射而非同構：即使保存每一組的直接讀值，也已不足以還原使用者是否點過。

### 3. 良基求值與局部傳播（SEL-D3、SEL-T2、SEL-T3）

**SEL-D3 · 良基求值** · [`step`、`fold`、`eval`、`trail`](Selectors.lean#L44)

把生效選擇看成 $e:K\to N+K$，答案表寫成 $r_e:K\to N$。每欄遵守兩條自洽規則：直指節點就抄該節點，指子組就抄子組的答案：

$$
r_e(k)=
\begin{cases}
n & e_k=\mathrm{node}(n),\\
r_e(j) & e_k=\mathrm{group}(j),
\end{cases}
\qquad
r_e=[\mathrm{id}_N,r_e]\circ e .
$$

把同一條遞迴鏈改為收集經過的組鍵，即得有序軌跡 $T_e(k)$：直指節點時為 $[k]$，指向子組 $j$ 時為 $k::T_e(j)$。

**SEL-T2 · 存在唯一解** · [`equation`、`unique`](Selectors.lean#L71)

按下降標號 $\rho$ 由小到大歸納：標號為 0 的組無子組可選，答案唯一；對更高組，子組標號嚴格更低，因此每份有效選擇恰有一份滿足求值方程的答案表，且每次讀取必定在有限步內走到葉節點。

**SEL-T3 · 局部性（D1 的一般形式）** · [`trail_eq`、`local_path`](Selectors.lean#L86)

固定配置下，若另一份有效選擇 $u$ 在原軌跡 $T_e(k)$ 的每一站都與 $e$ 相同，則整條軌跡與出口都不變：

$$
\bigl(\forall j\in T_e(k),\ e_j=u_j\bigr)
\;\Longrightarrow\;
(T_e(k),r_e(k))=(T_u(k),r_u(k)).
$$

回到 D1：Music 的軌跡只有 `[Music]`，改 JP 不影響它；若 Video 改選 S1，即使清單仍含 JP，切 JP 也不再影響 Video。

### 4. 結構可達出口（SEL-D4、SEL-T4）

**SEL-D4 · 結構可達** · [`Reaches`](Selectors.lean#L114)

不看手選，若 $S_k$ 含 $\mathrm{node}(n)$ 則 $k\leadsto n$；若 $S_k$ 含 $\mathrm{group}(j)$ 且 $j\leadsto n$ 則 $k\leadsto n$。

**SEL-T4 · 結構可達等於單組求值的像** · [`origin`、`possible`](Selectors.lean#L119)

$$
L_G(k)=\{n\mid k\leadsto n\}=\{r_e(k)\mid e\in\mathcal E(G)\}.
$$

關鍵在量詞：每個可達葉都能由**某份**選擇實現，但不代表多個共用同一子組的父組能**同時**走到不同葉。執行時對組的授權只能取當前的單一葉 $r_e(k)$，不能把整個 $L_G(k)$ 交給撥號器。

### 5. 跨配置重放與不可恢復性（SEL-D5、SEL-T5）

回到開頭切換 JP 後的時刻（JP 手選 J2、Music 手選 J1、Video 沒手選）。若新配置維持 JP 含 J2、把 Video 預設改為 S1、並從 Music 移除 J1：把舊手選逐筆對照新清單，`JP → J2` 仍合法而保留，`Music → J1` 已失效而刪除，Video 依新預設走 S1，Music 依新預設走 J2（且不再記為手選）。

**SEL-D5 · 跨圖重放** · [`Raw`、`Sub`、`embed`、`replay`](Selectors.lean#L173)

跨配置共用組鍵與節點 ID 空間，把圖內意圖省略空白後嵌入偏函數空間 $\mathcal I=\mathcal K\rightharpoonup(\mathcal N+\mathcal K)$，記作 $i_G:\mathcal C(G)\hookrightarrow\mathcal I$。以有序對集合包含定義資訊序 $I\sqsubseteq J \iff I\subseteq J$（多留紀錄是增加，把 J1 改寫成 J2 不是保留）。

**SEL-T5 · 最大合法子意圖（右伴隨）** · [`trim_iff`、`adjunction`、`retract`、`idem`](Selectors.lean#L185)

令 $A_G=\{(k,m)\mid k\in K,\ m\in S_k\}$ 為新圖允許的直接選項。重放算子 $R_G(I)$ 滿足：

$$
i_G(R_G(I)) = I\cap A_G,
\qquad
i_G(D)\sqsubseteq I \iff D\sqsubseteq R_G(I).
$$

這說明 $R_G$ 是 $i_G$ 的右伴隨：在「只留新圖合法成員、不替使用者改選或新增」的前提下，它是**唯一保留最多紀錄**的方案。由此直接推出：
- **冪等**：重複套用同一配置結果不變。
- **無歷史復活**：中間版本刪除某選項後，再加回也不會自行恢復舊手選。
- **按鍵不按顯示名**：只改顯示名手選不掉；換鍵即使同名也不自動重定向。
- **手選子組留子組鍵**：保留的是子組鍵，而非該子組上次求出的葉。

**D2 · 單靠所有組的畫面無法恢復意圖** · [`no_predictor`、`Example.d2_loss`](Selectors.lean#L309)

若兩台機器在舊圖 $G$ 上僅差別在「Music 未手選（預設 J1）」與「Music 手選 J1」，兩者有效選擇與全部組的葉完全相同；新圖 $H$ 把 Music 預設改為 J2 後，重放結果分別是 J2 和 J1。故不存在任何只依賴舊圖所有組出口的恢復函數能還原重放結果。

### 6. 與 IRM-1 執行層銜接（SEL-D6、SEL-T6）

**SEL-D6 · 組的授權清單與字串橋接** · [`leaves`、`Codec`、`tagged`、`bindPolicy`](Selectors.lean#L264)

當規則勝出且動作指向組 $k$，在合法意圖 $c$ 與足夠讀取預算 $b$ 下，授權清單只包含該組當前求出的唯一葉：

$$
\mathrm{leaves}(G,c,k)=[\mathrm{Path.node}(r_{\varepsilon_G(c)}(k))].
$$

查無組鍵或超出預算則回空清單。為維持 IRM-1 `Execution.Intent`（`String → Option String`）相容，隨附的 `Codec` 橋接（`tagged` 使用 `n:` / `g:` 字首，見 [`decode_encode`](Selectors.lean#L286)）保留節點與組的區分；非法外部字串須在進入 `Frame` 前拒絕。

**SEL-T6 · 空清單無授權與完整授權** · [`group_paths`、`no_grants`、`authorized`](Selectors.lean#L297)

空路徑清單無法授權任何撥號或 DNS 查詢（`no_grants`）。當動作指向組 $k$、意圖合法編碼且預算足夠時，執行層 `Execution.paths` 所得授權列表恰為該單一葉（`authorized`）。授權必須先由配置與手選算出，不得拿實際撥號成功的節點回填。

### 7. 有界讀取與精確高度（SEL-T7）

**SEL-T7 · 精確預算與最大高度** · [`walk`、`budget`、`height`、`fits_height`、`height_iff`](Selectors.lean#L232)

定義 $W_e(b,k)$ 為最多讀取 $b$ 個組的求值結果（0 步必敗，直指節點佔 1 步）。組 $k$ 的最大引用邊數（高度）記為 $h(k)$（無子組時為 0，否則為 $\max_{k\to j}(1+h(j))$）。Lean 已直接證明：

$$
\bigl(\forall e\in\mathcal E(G),\ W_e(b,k)\ne\bot\bigr)
\;\Longleftrightarrow\;
\mathrm{fits}(b,k)
\;\Longleftrightarrow\;
h(k)<b .
$$

這對任意正整數預算 $b$ 皆成立。**是否設定具體上限 $b$ 以及 $b$ 取多少，由各端實作護欄決定，不是跨端 IRM-1 公理。**

---

## 二、實現部分 · 服務端與 Windows Forward

### 服務端編譯與投影

- `ref jp` 產生 `group("jp")`；父組**選中該引用**時才沿 JP 的選擇走。
- `expand jp` 在編譯期展開可達葉節點，可套用名稱篩選並依連線身份去重，不複製 JP 的當前手選。**去重鍵與手選重放鍵須分開核對。**
- 服務端 [validate_selectors](../../server/selector_graph.py#L12) 檢查無環與非空引用，不強制跨端 32 層深度限制。

### Windows 預選（實作，不增加公理）

SEL-D1 從已編譯圖開始，未要求刪除或公開未引用的來源組。Windows v1 把可用的具名組加進[預選選單](../v1-profiles.md#preselection-windows-forward)，不新增規則、Final、父組成員或撥號憑據。未引用且無合法預設、空引用或超出 32 層的組不提供預選；必要組仍嚴格檢查。以此設定檔的所有規則動作與 Final 為根，沿所有直接組邊可達即算引用，不看目前手選；僅被 expand 展開不算。選擇仍按原有交集重放，預選組獲正式引用後才可能影響流量。

### Windows Forward 實作護欄（32 層讀取預算）

- **32 層讀取預算僅作為 Windows 客戶端的實作護欄**（[`MAX_GROUP_READS = 32`](../../client/src/v1/policy.rs#L203)），用來保護運行時求值迴圈 [`for _ in 0..MAX_GROUP_READS`](../../client/src/v1/policy.rs#L509) 不因極端配置耗盡步數。
- **按高度檢查（與組名排序無關）**：[`Policy::validate_group`](../../client/src/v1/policy.rs#L333) 記錄訪問中集合 `visiting`（即時攔環）與已計算高度表 `heights`（即 $h(k)$）。每次從深度 $d$ 進入組 $k$，若 $d\ge 32$、成環或 $d+h(k)\ge 32$ 即回傳 `Err("group depth or cycle")`；同時以 `!group.members.contains(&group.default)` 確保非空且預設合法。
- **不經過組的動作**：[`Policy::route`](../../client/src/v1/policy.rs#L495) 直接處理 `Direct`、`Reject`、`Node(n)` 與 `PrivateNetwork(name)`（需介面可用且目的 IP 落於該網路，否則拒絕）。組動作若讀完預算仍無葉（理論上已被載入期高度檢查攔下）回 `Reject`，且因普通規則已命中不改走 Final。
- **寫讀與重放**：[`Policy::select`](../../client/src/v1/policy.rs#L455) 檢查直接成員後寫入稀疏 `BTreeMap`（即使等於預設也寫入）；[`selector_view`](../../client/src/v1/policy.rs#L391) 以 `unwrap_or(&group.default)` 產出壓扁後的視圖。[`retain_selection`](../../client/src/v1/policy.rs#L450) 在空表的新策略上逐筆呼叫 `select` 實現 $I\cap A_G$；[`Selection::replace` / `refresh`](../../client/src/v1/selection.rs#L58) 在寫鎖內完成重放再發布。

### 符號速查

| 符號 | 含義 |
| --- | --- |
| $G, K, N$ | 已編譯組圖、有限組鍵集合、有限節點 ID 集合 |
| $M_k, S_k, d_k$ | 組 $k$ 的有序成員、去重成員集合、預設成員 |
| $\rho(k), h(k)$ | 任意嚴降終止標號、精確最大引用邊數（高度） |
| $\mathcal C(G), \mathcal E(G), \varepsilon_G, \eta$ | 顯式手選空間、生效選擇空間、補預設消去映射、全標為手選 |
| $r_e(k), T_e(k), L_G(k)$ | 當前求值葉節點、經過的組軌跡、結構可達葉集合 |
| $\mathcal I, i_G, A_G, R_G$ | 跨圖偏函數空間、嵌入、新圖合法對集合、最大合法重放（右伴隨） |
| $W_e(b,k), \mathrm{fits}(b,k)$ | 有界讀取結果、全分支在預算 $b$ 內通過的判定 |

核對：[成員展開](../../server/selector_graph.py#L66) · [Windows 投影](../../server/v1_projection.py#L75) · [載入高度檢查](../../client/src/v1/policy.rs#L333) · [UI 視圖](../../client/src/v1/policy.rs#L391) · [重放](../../client/src/v1/policy.rs#L450) · [手選](../../client/src/v1/policy.rs#L455) · [葉節點求值](../../client/src/v1/policy.rs#L495) · [熱更新](../../client/src/v1/selection.rs#L58) · [跨元件契約回歸](../../tests/formal/README.md)
