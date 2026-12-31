# Windows Forward 怎麼選出口？對照 IRM-1 與 Rust

**兩個域名共用一個 IP。最後查過哪一個，會不會改變下一條連線的出口？** 不會。Windows Forward 不再保存「真 IP 上次對應的域名」。只有本次流量提供的名稱才能作為真 IP 的提示。這項改動不影響正向 DNS 快取，也不取消 Fake-IP 還原。

**配置者**可以先看下面兩個例子。**審查者**請從「程式碼與規格對照」開始。Windows v1 Forward 的普通規則按順序選擇第一條命中項。換核心後，舊連線下一次讀配置時，也會拿到新策略。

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

核對基線：`356c226`（V4/W2），含 `0c9879c` 移除真 IP 歷史反查、`a1df09d` 的回歸案例與 `e41dc58` 的跨核心讀取修復。以下編號來自 [IRM-1 模組索引](../../docs/modules/README.md)。Lean 檢查的是規格內的推論；下文說明如何用 Rust 程式碼和測試核對前提。

| 編號 | 需要回答的問題 |
|---|---|
| CFG-A1 / A2 | 發布的策略與原始配置相符嗎？更新後讀到哪一份？ |
| RR-A / RT-A | 哪些規則命中？最後採用了哪一條？ |
| EX-A | 送出請求之前，哪條規則已經允許向這個目標走這條路？ |

### 1. 哪一份配置？哪一條規則？

以 `rules: ["login", "guard"]` 為例。即使配置檔先宣告 guard，該裝置仍要先判斷 login。

1. [Configuration.lean](../../docs/modules/Configuration.lean) 的 `File` 指**服務端原始配置**。[綁定器](../../server/configuration.py#L385)依裝置和版本選項（variant）找到列表，按引用順序取回規則並補齊預設值，這就是 `Bound` 要求的對應關係。`Valid` 另要求至多 256 個引用、不重複、mandatory 在 normal 之前。
2. `Config.rows` 依次記錄規則鍵和內容（`Body`）：匹配條件、指定動作、DNS 模式、是否強制。這裡記的是配置指定的組，不是最後選到的節點。位置（`Slot`）從 0 起算：login 是 0，guard 是 1，Final 是 2。
3. [Windows 投影](../../server/v1_projection.py#L119)把這份列表轉成客戶端 JSON，規則集展開後仍在原規則的 `match.any` 內。顯示標籤可能覆蓋輸出 id，客戶端也不保留強制標記。要檢查 CFG-A1，必須對照原始列表、規則集內容和生成結果，不能只讀客戶端 JSON。

### 2. 這一輪知道什麼？

[Rules.lean](../../docs/modules/Rules.lean) 的 `Observation` 對應 [plan_resolved](../src/v1/flow.rs#L181) 交給求值器的 `Context`。

| Lean | Windows 來源 |
|---|---|
| process、path | 經驗證的 TUN 通道交付的進程名、路徑。可以只有名稱。 |
| domain | 明示或還原的域名；對真 IP，只接受本次 HTTP Host、TLS 或 QUIC SNI。UDP 同一關聯中已知目的地可以沿用首次提示。 |
| ip | 原真 IP，或域名在 Hosts 的首地址；需要再判時才加入新解析出的 IP。 |

[Fake-IP 還原](../src/v1/dns.rs#L83)會把假地址換回域名。池內無映射則失敗。相反，嗅探名只影響匹配和顯示，**不替換原真 IP**。名稱能讀到不等於已驗明對方身份。假地址、私網介面不可用等前置拒絕不算普通規則勝出。

### 3. 哪一條勝出？

[Compiled::matches](../src/v1/policy.rs#L575) 對應 `Predicate` 和 `test`。同欄多個值任一符合即可；不同欄位要同時符合。缺少必要欄位或條件本身為空，直接不匹配，設定 `invert` 也不會反轉。例如不知道進程時，「進程不是 P」並不成立。域名去尾點並轉 ASCII 小寫；進程名和路徑按 ASCII 忽略大小寫。同一規則的多個條件只要一個成立，就算命中（`hit`）。

**命中可以有多條，採用的只有一條。** [Policy::decide](../src/v1/policy.rs#L523) 依序掃描，第一條命中就返回，全部落空才選 Final。這符合 RR-A 的 `prefix_iff`：被採用的位置合資格，前面沒有真命中。Rust 返回動作，不另存位置。兩條規則都可能指向 Direct 卻指定不同 DNS 模式，所以要核對迴圈從哪裡返回，不能靠出口反推。

[Routing.lean](../../docs/modules/Routing.lean) 用 `prior` 表示來源列表先後，用 `win` 表示哪個位置能被採用。`standard_laws` 證明「取候選中最小的下標」滿足五條要求：

- V：選出的位置必須在候選中。
- T：候選非空時一定選得出來。實際求值時 Final 永遠在最後候選位置。
- P：兩項競爭時，後者不能贏過前者。
- H：保留原本選中的項，刪去其他候選，結果不變。
- C：先後依據是來源列表，不是編譯器展開後的行號。

### 4. 誰允許了這次 DNS 或連線？

商店例子裡，兩次 DNS 都走日本節點，但原因不同。[規劃器](../src/v1/flow.rs#L207)第一次走 Route，為已選定的規則取得地址（`Origin.action`）；第二次走 Resolve，所有普通規則落空，依 Final 解析以便再分類（`fallthrough`）。重新分類另起一輪。[應用 DNS](../src/v1/dns.rs#L223) 不做第二輪；Hosts 可直接回答，節點路由的 A/AAAA 可在本地分配 Fake-IP。

核對 [Execution.lean](../../docs/modules/Execution.lean) 的 `Contracts` 時，從本輪還沒選中任何規則開始，按實際順序問四個問題：

1. **當時已選中哪條規則？** 固定本輪的觀測和使用者手選（`Frame`）。先確定結果（`commit`），才可為這個分支發起操作（`Owns`）。較後規則可先算完，不能先發 DNS。Reject 不允許本輪查 DNS 或連線。
2. **目標對嗎？** 用請求和當時已有的合法答案（`Subject`）核對查詢名稱與類型、或目的 IP 和埠（`SameSubject`）。事後得到的答案不能解釋先前的連線。
3. **路徑對嗎？** 從同版本的組和使用者選擇推導合法節點（`Policy / Grants`）。核對[解析器與傳輸](../src/v1/dns.rs#L41)：Direct 直連 Bootstrap；節點預設經該節點用 Upstream，指定 bootstrap 則直連 Bootstrap。失敗不代表可以自行改走其他出口。
4. **真的送出了什麼？** 在 [DoH](../src/v1/dns/doh.rs#L21)、[TCP](../src/v1/forward.rs#L159) 和 [UDP](../src/v1/udp.rs#L313) 檢查何時發起操作（`issue / Effect`）。命中本地快取不算外發，逾時仍算一次嘗試。Direct 也可能由本機核心代為連線。

### 5. 換核心後，舊連線用哪份配置？

看它**何時讀取配置**，不是何時接入。假設 A 讓 `old.example` 直連，B 改為走代理，之後沒有再切換：

- 工作在切換前已取得 A。沿用這份結果不違反 CFG-A2；舊核心退出也可能讓這次操作失敗。
- 工作在切換完成後才開始讀。即使連線早已存在，這次也必須讀到 B，不能因為握著舊引用又讀到 A。
- 讀取與切換重疊，可以讀到 A 或 B。但所有讀者要能排進同一個生效順序，不能先完整讀到 B，下一次才開始的讀取又退回 A。

舊版的問題出在第二種情況。換核心時它新建一個 `Selection`，舊工作卻仍從另一個物件讀 A。這正是 [CFG-A2 排除的過期讀取](../../docs/modules/Configuration.lean#L529)。

現在每次啟動 Forward 只建[一個共用的 Selection](../src/v1/forward.rs#L1018)。[原地更新與換核心](../src/v1/selection.rs#L58)都在寫鎖內替換當前值，這一刻就是新策略生效的時間。`Applied` 是稍後的確認。[規劃和 DNS 回答](../src/v1/flow.rs#L109)各自在同一把鎖下取得配套的策略和撥號器，放開鎖才做網路操作。不能拿到 B 的策略卻用 A 的核心去連線。

[舊 UDP 關聯](../src/v1/udp.rs#L313)不用重建。下一次規劃發現核心已換，就先清掉舊的轉發 socket。即使節點名稱、目的 IP 和埠都沒變，也不能把新的資料報送進舊核心。這不表示已建立的 TCP 會自動遷移。

## 如何重現

在 `client/` 執行：

```sh
cargo test --locked shared_cdn_answers
cargo test --locked --test v1_windows irm1_first_match_matrix
cargo test --locked --lib irm1_retired
```

[第一項](../src/v1/flow.rs#L423)交換兩個域名的回答順序，比較路由、撥號地址和顯示。[第二項](../tests/v1_windows.rs#L212)將四個欄位各分缺失、符合、不符合，逐一測試三條規則的六種排列，共 486 例，連 DNS 模式一起比對。[第三項](../src/v1/forward.rs#L2603)保留切換前的引用，要求切換後讀取成功，策略和撥號器都屬於 B；切換前已取得的快照仍屬於 A。三項都在預設測試中。

另有[本機整合測試](../src/v1/integration.rs#L213)。準備 `V1_SING_BOX` 可執行檔、`V1_PUBLISHER_FIXTURES` 目錄（directory、policy、dial 三份 JSON）和 `V1_TEST_TLS` 目錄（本機測試用的 ca.der、server.der、server-key.der），執行：

```sh
cargo test --locked --lib https_dns_udp_selection_refresh_stop_lifecycle -- --ignored
```

[測試](../src/v1/integration.rs#L521)讓同一條 UDP 關聯跨越兩個 sing-box 核心。更新後，關聯內和獨立 DNS 入口的 Hosts 回答都從 `127.0.0.1` 變成 `127.0.0.2`。同一目的地的 UDP 資料報，以及先接入、更新後才送出 CONNECT 的 TCP，都要經過第二個本機代理。這些是 Linux 上共用 Rust 程式碼的測試，不是 Windows TUN 實機測試。

## 驗證範圍

| 項目 | 核對結果 |
|---|---|
| CFG-A1 | 以配置警告中的 guard 做三種排列，核對服務端綁定、Windows 生成順序和 12 組決策；未逐份驗證全部規則資產、離線來源。 |
| CFG-A2 | 原地更新、換核心後的重新讀取及本機跨核心流量測試通過。這些案例不涵蓋所有並發歷史，也不是對整個客戶端的形式化證明。 |
| OBS-A/C/D | [觀測規格](../../docs/modules/Observation.md)對照 [還原與規劃](../src/v1/flow.rs#L181) 及 [decide 入口](../src/v1/policy.rs#L523)。[測試探針](../../tests/formal/observation/Probe.rs)只在臨時副本記錄每輪四欄及最終業務地址。兩條流同 IP、異名，交換結果必須被拒絕；同值異源仍需干預才可辨識。交付邊來自合成案例，不是 Windows 驅動實測。 |
| RR-A、RT-A | 普通決策的掃描順序和上述匹配子集相符。測試直接提供 Rust 可接受的欄位組合，不代表服務端開放所有組合。 |
| EX-A | 已核對普通分支到發起點的控制流程。Lean 的動作類型 `Target` 沒有獨立的指定節點或私網動作。節點選擇、地址來源、核心實際出口與完整事件順序仍缺端到端驗證。 |

## 現行驗收入口

在倉庫根目錄執行 `bash start.sh verify`，一次執行 IRM-1、F1 固定種子檢查與重放、F2 即時取樣、一般和具備本機夾具的 Rust 測試。詳見[工程驗收](../../docs/engineering.md)。以上實作行號按所標基線保留。

### Mixed HTTP/1 實作審查

- [入口](../src/v1/forward/http.rs)由 Hyper 解析邊界，每個請求從未授權開始，通過 Basic（如啟用）和目標檢查才產出 Checked。未授權 407；格式錯誤不交給規劃器。上游只使用已連接的 socket，沒有 HTTP 客戶端自選 DNS、重試、重定向或連接池。去除代理憑據、逐跳欄位與 trailers；每方向只接受未編碼或單一 chunked 傳輸編碼。
- OBS-A/C/D：單位是請求或已升級的隧道，不是整條 keep-alive 連線；一般 HTTP 的明示 authority 是目標，IP 不額外拾取被替換的 Host，Mixed 沒有進程證據。CONNECT 的升級緩衝屬於該隧道，僅在原嗅探範圍內使用。
- CFG-A2、RR-A、RT-A、EX-A：每次重新 restore 和 plan；由原 Planner 取得成對的規則與撥號器，原順序、權限與拒絕不變。未增加跨端公理。[反例測試](../src/v1/forward/http/tests.rs)在同一 socket 更換目標、撤回 WG 狀態或省略第二次憑據，核對實際出站或拒絕；不能把第一次的允許當作後續授權。這是實作對照，不是 Windows 驅動或真實站點的可達性證明。

### 可攜版共用介面審查

- CFG-A2：撥號器身分納入本次執行的介面別名及私網前綴；[租約](../src/v1/network.rs)區分角色和程序世代。舊租約不能停止替代程序。前綴不一致時，[檢查](../capture/shared/plan.go)先於更改 peer。
- OBS-A/C/D、RR-A、RT-A：WG 原始 IP 封包由[分流器](../capture/shared/fabric.go)在 gVisor 前交給 WG，不產生新的程序、域名或 DNS 來源。Mixed 請求仍逐次走原來的還原、規劃及拒絕流程。
- EX-A：私網代理須匹配活動角色、上行和前綴，再綁定共用介面；WG 關閉時不能改走一般出口。這是 Windows 實作的限制，不是新增的 Lean 定理；其他網卡不受此處約束。[故障注入](../capture/shared/fabric_test.go)、[兩個真實 WG 端點的合成網路測試](../capture/shared/peer_test.go)及[程序協定測試](../src/v1/network/tests.rs)不替代 Windows 驅動實測。
