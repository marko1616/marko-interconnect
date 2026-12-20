# F0–F2｜讓 Lean 檢查 Rust 的答案

切換配置時，兩個讀者都拿到舊值、都拿到新值，或各拿到一份，都可能合法。
但如果只有一次從 A 到 B 的切換，第一個讀者已經拿到 B 並返回，第二個讀者才開始讀，卻拿到 A，就找不到共同的先後順序了。

這裡固定**問題**，不固定排程或某次成功執行的答案。Rust 交出觀測值，Lean 嘗試為它建立契約要求的證據。
例如 [Answers](Contracts.lean) 的值就是 Rust 的整張表。每組直接指向節點時，該欄須填那個節點；指向子組時，兩欄須一致。只查這些局部等式，[unique](../../docs/modules/Selectors.lean) 就能推出整張表正確。

## 執行

[完整工程入口](../../docs/engineering.md)的 `bash start.sh verify` 會跑下列固定種子測試、重放、深度探針及 F2 觀測檢查。8 組深度探針均須通過。

在倉庫根目錄，使用專案 Python 環境（含 jsonschema）、Rust 1.85.1、系統 C 編譯器與 Lean 4.19.0（PATH 或 LEAN）。首次 Cargo 建置要能取得鎖定依賴。測試資料為合成值，不需核心、帳戶、Windows 服務或實際網路。保留既有測試入口：

```sh
cargo test --locked --manifest-path client/Cargo.toml --lib
python3 tests/formal/run.py --seed 1616 --count 128
python3 tests/formal/observation/run.py
```

**F2 是獨立的[即時驗收](observation/run.py)。** 從目前檢出的源碼建立臨時測試副本，使用獨立 Cargo target，不切換 Git 版本。[輸入](observation/cases.py)在 Rust 運行前建立；[探針](observation/Probe.rs)只記合成流，不從選中的出口推測規則看見的值。[檢查器](observation/Verify.lean)依[觀測契約](../../docs/modules/Observation.md)檢查每輪原件、合法變體、負對照、16 對雙流與刻意錯讀。僅在臨時副本變異，既有回歸必須在原版通過、在錯讀版因預期斷言失敗。看到 `PASS F2 (live)` 才算通過。下列保存、重放與深度選項屬於 F0/F1。

單獨執行 Rust 的 ignored 測試只會產生觀測，**以 Python 命令退出碼為準**。它每次重編 IRM-1 全部模組和檢查器，重用 [CheckIRM](../../scripts/CheckIRM.lean) 審計公理依賴。正常案例全被接受，且錯誤對照都在指定檢查被拒絕，才返回 0。缺資料、建置失敗與未找到見證也會讓命令失敗；這些不自動構成產品違規的證明。

```sh
# 保留實際事件。目錄須尚未存在；不指定 --save 時只用臨時目錄。
python3 tests/formal/run.py --seed 1616 --start 20 --count 1 --save /tmp/irm-case-20
# 重驗同一份證據，而不是重新排程
python3 tests/formal/run.py --replay /tmp/irm-case-20/samples.jsonl
# 另測 Windows 32 層載入護欄（31、32 組兩種排序皆求得葉；33+ 組兩種排序皆載入拒絕，應返回 0）。
python3 tests/formal/run.py --depth --seed 1616 --count 4
```

種子和從 0 起算的 index 共同決定輸入；跨工具版本重現請保留檔案。每行依序對應 inputs.jsonl（投影及輸入）、outputs.jsonl（Rust 觀測）、samples.jsonl（含來源的 Lean 輸入）。重放只核對最後一份，不重新認證檔案來源。失敗時如需精確排程證據，**首次執行就加 --save**。不將資料集或建置目錄提交進倉庫。

## 一筆案例經過哪些檢查？

1. **配置交付。** [cases.py](cases.py) 保存獨立的來源定義與引用順序，調用服務端 bind_devices、project_forward。輸入是合成的已規範化配置切片和 selector 產物。v1 不保留 strength，Rust 不保留規則鍵；分別從綁定計畫和投影取回，逐項比對 Rust 實際保存的條件、動作、DNS 和 Final。Lean 對兩份交付檢查 [Bound、Valid](../../docs/modules/Configuration.lean)。這不是從勝者逆推出來源。
2. **並行讀取。** [測試探針](../../client/src/v1/policy/formal.rs) 初始化一個 [Selection](../../client/src/v1/selection.rs)，以屏障同時釋放兩次 acquire 和一次 refresh 或 replace。共用原子計數器記呼叫與返回；兩個讀者結束後再取得供本次決策使用的快照。兩份候選交付在初始化前備妥，初始生效在所有競爭前。對路由切片先排除混合快照，[raceCheck](Inputs.lean) 再枚舉中間三項的六種順序，構造同一個 Linearizable 見證。測的是實際 RwLock 發布點，不啟動核心。
3. **選擇子。** 先在 A 手選，更新到 B，再讀顯式表及每組 route。檢查 B 的圖、預設、下降秩、整張重放表與答案方程。@ 開頭表示子組，節點是 64 位十六進位 ID；產生器的組名與保留動作分離。直接對照已納入 IRM-1 的 [Selectors.lean](../../docs/modules/Selectors.lean)。
4. **規則與排序。** [Inputs](Inputs.lean) 從完整來源原子建構 Language，使用 [Rules.test](../../docs/modules/Rules.lean) 逐條核對另行觀測的 Compiled::matches，首輪包含未被實際掃描的後續規則。實際決策的提交位置另在 [Policy::decide](../../client/src/v1/policy.rs) 返回分支觀測，含 Final；逐輪驗證 Correct 和 [Minimum](../../docs/modules/Routing.lean)。standard 是已證滿足 Laws 的語義見證；沒有要求實現使用排序，也沒有把有限觀測當作對所有候選集的證明。
5. **執行。** [plan_resolved](../../client/src/v1/flow.rs) 運行真正的決策與 DNS 查找；記錄該同步路徑當前選中的來源，分類查詢在 Resolve 呼叫點另標。只在測試執行緒啟用替身：[DoH](../../client/src/v1/dns/doh.rs) 在傳輸前記問題、路徑及端點並回答固定的 TEST-NET 地址；測試驅動器將實際計畫交給 [TCP connect](../../client/src/v1/forward.rs)，記錄撥號嘗試後回傳連線失敗。拒絕路徑不算發起。入口目的地、預設解析器、回答和端口由測試環境獨立給定。[Verify](Verify.lean) 從無決策開始檢查每輪 [Execution.Contracts](../../docs/modules/Execution.lean)，解析後再判時另起一輪。

## 如何知道檢查器真的會拒絕？

[錯誤對照](run.py) 只改候選證據：倒轉交付、切換後讀舊值、兩次讀取無共同解釋、翻轉命中、換勝者、換出口、改手選、先外發後提交、改目標或偷換發起規則。原始輸入和通過判準保持不變。這些是檢查器的反例，不計入 Rust 隨機案例數。

深度模式另產生 31、32、33 和 34–49 組的同構鏈（正序與反序組名）。這是檢驗 **Windows 32 層實作護欄**（非跨端 IRM-1 公理）：對載入成功者驗證有界路徑與 [height_iff](../../docs/modules/Selectors.lean)（`height < 32`），對超過 32 組的鏈確認兩種組名排序皆在載入期拒絕。見 [選擇子規格](../../docs/modules/Selectors.md)。

## 覆蓋界線

- 隨機字母表：域名精確與後綴、IPv4 /32、ASCII 進程與路徑、缺欄、反轉、合取與析取；動作為 Direct、Reject、Group；DNS 為 bootstrap 或 follow-route。一般案例用 2–10 組的 DAG，不覆蓋所有配置語法、原始訂閱編譯、regex、私網、UDP、真實 TLS 或 Windows 驅動。
- EX 的 commit 是這個同步分支已選定的位置，不是對全部線程的推測。觀測只涵蓋本次調用鏈，沒有證明其他線程不會外發。快取、背景併發、多次交付與丟事件後的通用 F7 重放仍需擴充。
- Lean 核對定義及可執行判定程序，運行時靠 Lean 執行器檢查具體資料。生成器、觀測點及跨語言解碼仍要人審；不為每行輸出獨立內核證書，也不宣稱所有 Rust 輸入和排程均已證明。
