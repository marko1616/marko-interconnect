# Interconn 工程交付：從提交到第一次連通

只想用？先看[首次設定](../README_zh.md)和[Windows 操作](windows-desktop.md)。要驗證某個提交，先選這兩條路之一：

- **不用裝編譯器**：工作流進入主線且已開啟 Actions 後，在 GitHub 的 **Actions → Interconn** 點開該提交成功的執行。維護者可按 **Run workflow**，選 `main`，保留草稿選項未勾選。到 **Artifacts → windows-x64** 下載，解開外層後才是客戶端 ZIP。若無權執行或產物已過期，向維護者索取核准的 Release。
- **本機驗證及打包**：在乾淨的 Linux x86-64 checkout 根目錄執行下列命令。最後應看到 `Verified 15 entries from` 和自己的提交號；成品是 `dist/interconn-client-windows-x64.zip`。

```bash
bash scripts/engineering.sh
```

[腳本](../scripts/engineering.sh)使用 Git、Python 3.11+（含 venv）、rustup、Go 1.25、C 編譯器、OpenSSL、curl、tar、zstd、可用的非迴環 IPv4 介面及上網下載能力。缺少整套環境就用上面的 Actions，不要逐個猜依賴。腳本準備 Rust 1.85.1 與 Windows GNU 目標、Lean 4.19.0、Zig 0.14.1，然後執行測試、原生建置、Windows 打包及驗包。首次建置會使用本機 rustup 安裝工具鏈，缺少的 Lean、Zig 會安裝在 `client/target/engineering`。從來源封包建置須使用帶 `.source-revision` 的 git archive；無版本或工作樹未清理時請回到乾淨的提交。

### 可選：用鎖定的 Nix 環境

在 Linux x86-64 專案根目錄使用支援 Flake 的 Nix。只把 [環境配方](../scripts/build-env/flake.nix) 所在的小目錄交給 Nix，不把整個 checkout 或使用者資料送進 Store。兩種入口使用[同一份鎖](../scripts/build-env/flake.lock)和[同一份套件定義](../scripts/build-env/environment.nix)，進入時不更新鎖：

```bash
nix develop --no-update-lock-file "path:$PWD/scripts/build-env" -c bash scripts/build-env/probe.sh
# 傳統入口（無需 channel），與上面二選一
nix-shell -I nixpkgs=./scripts/build-env/nixpkgs.nix scripts/windows-build-shell.nix --run 'bash scripts/build-env/probe.sh'
```

探針在專案實例內準備 Rust 1.85.1（原生、Windows GNU、Linux musl），執行 Python CLI、Lean 公理審計、Go 封包轉送與 Rust 型別契約測試。應看到 `Interconn toolchain probe passed.`。這不是完整驗收。完整驗證和 Windows 交叉打包請把上面的 `scripts/build-env/probe.sh` 換成 `scripts/engineering.sh`；另測靜態 Linux 客戶端，在同一 shell 執行 `bash start.sh build-clients --platform linux --backend zig`。Windows 驅動、桌面和 Docker 執行環境不在此 shell 內。

進入前可將 `INTERCONN_ENV` 指向專案專用的可寫絕對路徑（預設為 XDG 資料目錄下的 `interconn`）。兩種入口使用這裡的 rustup、Cargo、Go 和 Python 快取；Python venv 依解譯器和 `requirements-cli.lock` 分開。一般非 Nix 流程不變。產物及連結器仍由原建置流程在各 checkout 的 `target` 和 `dist` 中生成，勿同時建置同一份輸出。用乾淨的匯出目錄可避免使用舊建置結果。

Go 1.25.0、Zig、Lean 原包和 [Rust 發行清單及組件](../scripts/build-env/rust-dist.nix) 均按 SHA-256 固定。仍使用原有的 Cargo 鎖、Go 模組校驗、[字型、winit 補丁和 GeoIP](../management/assets.py)、[Linux 夾具](../management/verify.py)與 [Windows 執行檔](../management/windows_release.py)來源。首次準備需要可達的上游及可信 CA，完整驗證還需可用的非迴環 IPv4 介面。下載失敗時核對來源和代理設定；校驗失敗不要略過或重解鎖。切換配方時先用空實例試跑，保留原實例和對應的 Nix profile，回退時配對使用。

### 發佈檔的本機路徑

請用專案的 build-clients 或 windows-release 入口建置。它們會在編譯時將
Rust 的 checkout、Cargo 及 rustup 來源目錄映射成穩定的相對名稱，保留 crate
名稱、版本及檔案位置；Go 助手使用 -trimpath。Linux 原生建置不保留
Nix 開發殼的暫用輸出搜尋路徑，仍可依賴 Nix Store 的執行庫。

發佈前檢查自建執行檔，若發現本機建置目錄或未映射的 Cargo 來源路徑就停止，
不替換既有 ZIP。[驗包腳本](../scripts/verify_package.py)也檢查 ZIP 內的自建
執行檔。這項檢查不改寫第三方二進位檔，也不保證不同建置的檔案逐位元相同。

## 三個一致性

每次交付都要回答三個問題。未跑到的環節寫明「未驗證」、原因與重現步驟，不能用上一層通過代替下一層。

1. **測試一致性。** 需求改了，哪些傳統測試與形式化檢查真的在預設入口執行？確認測試被發現且執行非零案例，外部條件測試具備夾具，負對照能拒絕錯誤。新套件接入同一入口，禁止靠跳過或整套改成單執行緒取得綠燈。
2. **文檔一致性。** 從變更的命令、型別、狀態碼、範例與檔名回查全倉引用，不只檢查改過的 Markdown。對照雙語首頁、模組、API、測試、路線圖、工作流和包內指南。對每條引用核實目標仍是所說的行為；歷史資料標清時間與基線。機器查路徑和行號，人再查行義、外部引用和實際輸出。
3. **Happy Path 一致性 ♿。** 找一個沒看過原始碼的人，從乾淨環境只靠複製貼上、點擊與提供自己的值，走到看得見的成功結果。從開發、建置、CI、CD、取件、設定、連通到升級和回退都要演練。若必須先理解實作、手造金鑰、改 JSON、找隱藏腳本、猜下一步或翻日誌才知道如何恢復，就還沒通過。

## 哪些測試真的會跑

已備妥上述工具，只需驗證時：

```bash
bash start.sh verify
```

[驗證入口](../management/verify.py)使用合成資料，不讀真實訂閱。日常測試保留預設並行。只有共用本機端點的額外夾具按順序跑。

| 範圍 | 驗收點 |
| --- | --- |
| 文檔與資產 | [全倉 Markdown 檢查](../scripts/check_docs.py)；校驗 Linux 兩個核心工具、GeoIP、字型與 patched winit。可用 `SING_BOX`、`SING_BOX_SUB` 指定已備好的 1.14.12、1.0.4。 |
| Python | [服務端單元與整合](../server/tests/README.md)、[管理端](../management/tests/)，含操作輸入、v2 生成、既有設定、狀態及配對。 |
| Lean 4 與 Rust | `bash start.sh check-lean --audit` 檢查 [IRM-1](modules/README.md) 所有模組（含[契約邊界](modules/Boundaries.md)）。完整入口另跑[跨元件契約回歸](../tests/formal/README.md)，固定種子 1616、128 筆、負對照、原觀測重放，以及 8 組深度護欄探針。另跑 [F2](modules/Observation.md) 的 128 條合成流、雙流和錯讀對照。給定輸入 x，檢查實際輸出 y 是否附得上契約 P(x,y) 的證據；允許多個合法結果，不比對某條執行軌跡。 |
| 原生與桌面 | Go capture、Windows selector pipe、Rust 核心與[型別契約](../client/tests/type_contracts.rs)、iced 主機測試。主套件列出的 ignored 項必須由觀測器或專用夾具逐一接手。 |
| 額外夾具 | 匯出合成 HTTP 發佈、建立臨時 TLS、[VM 資料](../client/tests/vm_fixture.py)、[回環預檢](../client/tests/vm_fixture_smoke.py)、[VM 契約](../client/tests/vm_fixture_contract.rs)、[WG 本機測試](../client/tests/wg_binding_loopback.py)。這些不是 Windows 驅動實測。 |

**Windows 實作護欄**：依[選擇子規格](modules/Selectors.md)，32 層讀取預算僅作為 Windows 客戶端的實作護欄，不是跨端 IRM-1 公理。載入器按子組最大高度檢查，與組名排序無關；8 組 `--depth` 探針全數要求通過（31、32 組兩種排序均載入並求得葉節點，33、44 組兩種排序均於載入階段拒絕）。

## 發佈與驗收

[工作流](../.github/workflows/interconn.yml)在 PR、推送 main 與手動觸發時執行同一工程命令，再建 Docker 映像並離線驗證入口可匯入。通過才上傳 [Actions 產物](https://docs.github.com/en/actions/tutorials/store-and-share-data)。[驗包](../scripts/verify_package.py)核對提交號、精確檔案清單、逐檔 SHA-256、執行時清單和包內指南。

1. 維護者獲准建立草稿後，在 **Run workflow** 選 `main` 並勾選 **Stage a draft release**。發佈工作下載同一次建置的 ZIP，重新驗證，附加 `SHA256SUMS`，只[建立草稿](https://cli.github.com/manual/gh_release_create)。不要重打包。若同一提交已有草稿，回到 Releases 檢查該草稿。
2. 在獲准的目標環境依[服務端](server-v2.md)啟動。核對 `Ready`、來源狀態及公開 HTTPS 的 `/healthz`；新設備能配對、設定取消後不覆寫、失敗時有可操作提示。
3. 按[隨包說明](windows-desktop.md)驗證下載、首次連通、停止、更新與回退。記錄系統、提交、ZIP 雜湊、通過和未測項。另測實際使用的 Android、TUN、UAC、WireGuard 與受影響的[Windows 契約](../client/docs/irm1.md)。不要把配對字串或私有網址附進紀錄。
4. 維護者核對證據並取得發佈批准後，才在 GitHub **Releases → Edit → Publish release** 公開。服務端部署也須單獨確認。建置成功不代表已發佈或真機可用。
