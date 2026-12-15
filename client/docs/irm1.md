# Windows Forward 怎麼選出口？對照 IRM-1 與 Rust

**兩個域名共用一個 IP。最後查過哪一個，會不會改變下一條連線的出口？** 不會。Windows Forward 不再保存「真 IP 上次對應的域名」。只有本次流量提供的名稱才能作為真 IP 的提示。這項改動不影響正向 DNS 快取，也不取消 Fake-IP 還原。

**配置者**可以先看下面兩個例子。**審查者**請從「程式碼與規格對照」開始。Windows v1 Forward 的普通規則按順序選擇第一條命中項，但換核心後，舊連線仍可能重新讀到過期配置。

## 給配置者：什麼時候會洩漏域名？

### 同一個 IP，為什麼有時拒絕、有時直連？

假設第一條規則拒絕 `private.example`，第二條允許某個 IP 網段直連。三種輸入的結果不同：

| Forward 實際拿到什麼 | 會發生什麼 |
|---|---|
| 代理請求直接指定 `private.example` | 第一條拒絕，不為這次連線查 DNS 或撥號。 |
| 真 IP，且本次 TLS SNI 顯示 `private.example` | 仍由第一條拒絕。即使 IP 在允許的網段內也一樣。 |
| 同一真 IP，讀不到名稱 | 第一條不匹配。若 IP 在允許網段內，第二條就會直連。過去的 DNS 回答不能補出名稱。 |

**如果不想讓解析器收到某個域名，必須在查 DNS 之前就讓 Forward 認得出這筆請求，並把能攔住它的規則排在前面。** 別靠共用 IP 猜名稱，也別等查到 IP 才拒絕。

- **按程式攔截**：對經 TUN 接管的連線，可以先按進程名或路徑拒絕。本機 HTTP/SOCKS 代理（Mixed）沒有原程式資訊，TUN 有時也拿不到。
- **按域名攔截**：盡量讓代理請求直接提供域名。可以先列允許項，再用[域名兜底拒絕](../../docs/modules/Configuration.md)攔住其他名稱。若只交付 IP，遇到加密的 TLS 握手名稱（ECH），嗅探可能看不到目標域名。
- **資訊不足也不能放行**：檢查前面的 IP 放行規則，再把預設動作（Final）設成拒絕。只改 Final 擋不住前面已經允許的流量。
- **應用自己查 DNS**：這是另一筆請求，不帶業務連線的進程名。必須另查 DNS 規則，事後拒絕連線也無法撤回先前的查詢。

### 同樣透過日本節點查 DNS，為什麼最後可能直連？

依序設定「網段 K → 直連、商店域名 → 日本節點」，預設也走日本節點。請求只提供商店域名，沒有本地答案。假設兩次都透過日本節點查到地址 X，X 在 K 內。

- **保留商店規則**：已決定走日本節點，查 DNS 只是為了取得連線地址。收到 X 後，仍透過日本節點連 X。
- **只刪商店規則**：現在沒有規則命中。因為還有網段規則，Forward 先經預設出口查 DNS，拿到 X 後再判一次。這次命中 K，於是直連 X，不會改用直連再查一次。

即使把第二例的網段動作改成拒絕，解析器也已收到商店域名。**選代理、阻止分類查詢、完全不查 DNS，是三種不同要求。**

## 給審查者：程式碼與規格對照

核對版本：`0c9879c`。以下編號來自 [IRM-1 模組索引](../../docs/modules/README.md)。Lean 檢查的是規格內的推論；下文說明如何用 Rust 程式碼和測試核對前提。

| 編號 | 需要回答的問題 |
|---|---|
| CFG-A1 / A2 | 發布的策略與原始配置相符嗎？更新後讀到哪一份？ |
| RR-A / RT-A | 哪些規則命中？最後採用了哪一條？ |
| EX-A | 送出請求之前，哪條規則已經允許向這個目標走這條路？ |

### 1. 哪一份配置？哪一條規則？

以 `rules: ["login", "guard"]` 為例。即使配置檔先宣告 guard，該裝置仍要先判斷 login。

1. [Configuration.lean](../../docs/modules/Configuration.lean) 的 `File` 指**服務端原始配置**。[綁定器](../../server/configuration.py#L385)依裝置和版本選項（variant）找到列表，按引用順序取回規則並補齊預設值，這就是 `Bound` 要求的對應關係。`Valid` 另要求至多 256 個引用、不重複、mandatory 在 normal 之前。
2. `Config.rows` 依次記錄規則鍵和內容（`Body`）：匹配條件、指定動作、DNS 模式、是否強制。這裡記的是配置指定的組，不是最後選到的節點。位置（`Slot`）從 0 起算：login 是 0，guard 是 1，Final 是 2。
3. [Windows 投影](../../server/v1_projection.py#L116)把這份列表轉成客戶端 JSON，規則集展開後仍在原規則的 `match.any` 內。顯示標籤可能覆蓋輸出 id，客戶端也不保留強制標記。要檢查 CFG-A1，必須對照原始列表、規則集內容和生成結果，不能只讀客戶端 JSON。

### 2. 這一輪知道什麼？

[Rules.lean](../../docs/modules/Rules.lean) 的 `Observation` 對應 [plan_resolved](../src/v1/flow.rs#L158) 交給求值器的 `Context`。

| Lean | Windows 來源 |
|---|---|
| process、path | 經驗證的 TUN 通道交付的進程名、路徑。可以只有名稱。 |
| domain | 明示或還原的域名；對真 IP，只接受本次 HTTP Host、TLS 或 QUIC SNI。UDP 同一關聯中已知目的地可以沿用首次提示。 |
| ip | 原真 IP，或域名在 Hosts 的首地址；需要再判時才加入新解析出的 IP。 |

[Fake-IP 還原](../src/v1/dns.rs#L80)會把假地址換回域名。池內無映射則失敗。相反，嗅探名只影響匹配和顯示，**不替換原真 IP**。名稱能讀到不等於已驗明對方身份。假地址、私網介面不可用等前置拒絕不算普通規則勝出。

### 3. 哪一條勝出？

[Compiled::matches](../src/v1/policy.rs#L465) 對應 `Predicate` 和 `test`。同欄多個值任一符合即可；不同欄位要同時符合。缺少必要欄位或條件本身為空，直接不匹配，設定 `invert` 也不會反轉。例如不知道進程時，「進程不是 P」並不成立。域名去尾點並轉 ASCII 小寫；進程名和路徑按 ASCII 忽略大小寫。同一規則的多個條件只要一個成立，就算命中（`hit`）。

**命中可以有多條，採用的只有一條。** [Policy::decide](../src/v1/policy.rs#L419) 依序掃描，第一條命中就返回，全部落空才選 Final。這符合 RR-A 的 `prefix_iff`：被採用的位置合資格，前面沒有真命中。Rust 返回動作，不另存位置。兩條規則都可能指向 Direct 卻指定不同 DNS 模式，所以要核對迴圈從哪裡返回，不能靠出口反推。

[Routing.lean](../../docs/modules/Routing.lean) 用 `prior` 表示來源列表先後，用 `win` 表示哪個位置能被採用。`standard_laws` 證明「取候選中最小的下標」滿足五條要求：

- V：選出的位置必須在候選中。
- T：候選非空時一定選得出來。實際求值時 Final 永遠在最後候選位置。
- P：兩項競爭時，後者不能贏過前者。
- H：保留原本選中的項，刪去其他候選，結果不變。
- C：先後依據是來源列表，不是編譯器展開後的行號。

### 4. 誰允許了這次 DNS 或連線？

商店例子裡，兩次 DNS 都走日本節點，但原因不同。[規劃器](../src/v1/flow.rs#L186)第一次走 Route，為已選定的規則取得地址（`Origin.action`）；第二次走 Resolve，所有普通規則落空，依 Final 解析以便再分類（`fallthrough`）。重新分類另起一輪。[應用 DNS](../src/v1/dns.rs#L193) 不做第二輪；Hosts 可直接回答，節點路由的 A/AAAA 可在本地分配 Fake-IP。

核對 [Execution.lean](../../docs/modules/Execution.lean) 的 `Contracts` 時，從本輪還沒選中任何規則開始，按實際順序問四個問題：

1. **當時已選中哪條規則？** 固定本輪的觀測和使用者手選（`Frame`）。先確定結果（`commit`），才可為這個分支發起操作（`Owns`）。較後規則可先算完，不能先發 DNS。Reject 不允許本輪查 DNS 或連線。
2. **目標對嗎？** 用請求和當時已有的合法答案（`Subject`）核對查詢名稱與類型、或目的 IP 和埠（`SameSubject`）。事後得到的答案不能解釋先前的連線。
3. **路徑對嗎？** 從同版本的組和使用者選擇推導合法節點（`Policy / Grants`）。核對[解析器與傳輸](../src/v1/dns.rs#L38)：Direct 直連 Bootstrap；節點預設經該節點用 Upstream，指定 bootstrap 則直連 Bootstrap。失敗不代表可以自行改走其他出口。
4. **真的送出了什麼？** 在 [DoH](../src/v1/dns/doh.rs#L20)、[TCP](../src/v1/forward.rs#L159) 和 [UDP](../src/v1/udp.rs#L314) 檢查何時發起操作（`issue / Effect`）。命中本地快取不算外發，逾時仍算一次嘗試。Direct 也可能由本機核心代為連線。

### 5. 已知問題：換核心後，舊連線仍能重新讀到過期策略

CFG-A2 要求所有取得配置的操作能排成同一個順序，保留已知的先後，每次讀到最近生效的整份配置。取得後沿用多久是另一個問題。

原地更新由同一把 [Selection 讀寫鎖](../src/v1/selection.rs#L20)保護。但[替換核心](../src/v1/forward.rs#L1099)會換一個 Selection。[已接入的工作](../src/v1/forward.rs#L1267)仍握有舊物件。例如舊 UDP 關聯收到下一筆資料時，[deliver](../src/v1/udp.rs#L314) 會再次呼叫 [plan](../src/v1/flow.rs#L98) 讀策略。

1. 舊策略 A 讓 old.example 直連。工作執行緒保留指向舊 Selection 的引用。
2. 核心切換完成，從新的 Selection 讀到 B，這個域名改走代理。
3. 此時才透過舊引用重新讀取，結果仍是 A。期間沒有回滾。

這違反 CFG-A2。對照 [after_applied 的過期讀取案例](../../docs/modules/Configuration.lean#L523)和 [Rust 重現測試](../src/v1/forward.rs#L2523)。問題不在於先前已經取得 A 的工作繼續使用它，而在於**更新完成後才開始的新讀取仍拿到 A**。

## 如何重現

在 `client/` 執行：

```sh
cargo test --locked shared_cdn_answers
cargo test --locked --test v1_windows irm1_first_match_matrix
cargo test --locked --lib irm1_retired -- --ignored
```

前兩項通過。[第一項](../src/v1/flow.rs#L394)交換兩個域名的回答順序，比較路由、撥號地址和顯示。[第二項](../tests/v1_windows.rs)將四個欄位各分缺失、符合、不符合，逐一測試三條規則的六種排列，共 486 例，連 DNS 模式一起比對。第三項是單獨啟用的合規測試，當前會失敗。測試使用 Linux 上的共用 Rust 程式碼，不是 Windows TUN 實機測試。

## 驗證範圍

| 項目 | 核對結果 |
|---|---|
| CFG-A1 | 以配置警告中的 guard 做三種排列，核對服務端綁定、Windows 生成順序和 12 組決策；未逐份驗證全部規則資產、離線來源。 |
| CFG-A2 | 原地更新有鎖保護；換核心的重新讀取測試不通過。測試證明讀到了舊策略，沒有證明封包已經直連出去。 |
| RR-A、RT-A | 普通決策的掃描順序和上述匹配子集相符。測試直接提供 Rust 可接受的欄位組合，不代表服務端開放所有組合。 |
| EX-A | 已核對普通分支到發起點的控制流程。Lean 的動作類型 `Target` 沒有獨立的指定節點或私網動作。節點選擇、地址來源、核心實際出口與完整事件順序仍缺端到端驗證。 |
