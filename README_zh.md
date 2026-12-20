# marko-interconnect

[English](README.md) | 中文

**Interconn** 是 marko-interconnect 的簡稱，包含基於 **sing-box 1.14.2** 的個人配置發布服務與 Windows 綠色桌面客戶端。新檢出使用 [marko1616/marko-interconnect](https://github.com/marko1616/marko-interconnect)，舊本機目錄可能仍叫 `singbox-config-service`。

- **配置發布服務端（`server/` + `cli.py`）**：以 Docker Compose 跑在 Linux 主機上，由現有 HTTPS 反向代理對外轉發。負責拉取多份 HTTPS 節點訂閱、做健康探測與節點重命名，並按設備下發 Android（SFA）與 Windows 配置。
- **Windows 綠色桌面客戶端（`client/` + `client/interconn-iced-ui/`）**：解壓即用（`interconn-client.exe`），採用 GPU 加速的 `iced` 介面，所有配置、日誌與憑證都放在目錄內的 `data/`。支援同時開啟本地 HTTP/SOCKS5 代理（預設 `127.0.0.1:10808`）、可選的 TUN 系統接管（Wintun，連線面板顯示 TCP/UDP 程序名）以及可獨立啟停的 WireGuard 內網。

## 目錄結構

```text
start.sh / cli.py            隔離的 CLI 與互動選單
scripts/                     建置、文件檢查、證明審計及驗包
tests/formal/                固定種子、由 Lean 檢驗 Rust 觀測
management/                  Docker 維運、私有配置渲染、Windows 打包腳本
server/                      Python 配置發布服務（python -m server）
client/                      Rust 轉發核心、portable broker 與啟動器
  capture/                   Go Wintun 封包接管與 Windows 進程查詢
  interconn-iced-ui/         桌面圖形介面（iced + wgpu）
docs/                        使用與開發文件
```

## 快速開始

### 1. 服務端（Docker Compose）

準備 Linux x86-64 主機、Git、Python 3.11+（含 venv）、Docker Compose v2、HTTPS 訂閱網址和自己的域名。[將 HTTPS 轉發至主機的 127.0.0.1:8787](docs/server-v2.md)，不要記錄帶金鑰的網址。在新目錄貼上：

```bash
git clone https://github.com/marko1616/marko-interconnect.git && cd marko-interconnect && bash start.sh setup
```

已有倉庫？在根目錄執行 `bash start.sh setup` 即可。先貼域名，再貼 HTTPS 訂閱網址（輸入隱藏）。確認產生 v2 設定，再確認建置並啟動 Docker。無需寫 JSON 或手造金鑰。已有設定會沿用。看到 **Ready** 後再配對；若仍是 Pending，執行 `bash start.sh status`；若是 Stale，執行 `bash start.sh diagnose`。

在私密終端選 **Pair → windows**，確認後複製整行 `interconn://`。下次可用 `bash start.sh pair` 重新顯示。Android 選 **phone**，將取得的網址貼到 SFA 的遠端設定。兩者都是可重複使用的憑證，別貼到聊天、日誌或截圖。

### 2. Windows 綠色客戶端

1. 從已核准的 GitHub Release 下載 `interconn-client-windows-x64.zip`。未發佈時可到 **Actions → Interconn → 成功的執行 → Artifacts → windows-x64**，先解開外層壓縮檔。沒有成品則見[啟動工作流或本機打包](docs/engineering.md)。
2. 完整解壓客戶端 ZIP，雙擊 **`interconn-client.exe`**。把連線字串貼到 **Server URL or Connection String**，**Device Token** 留空，確認上行網卡。
3. 按 **Connect & Verify → Start Interconn**。首次先關閉 System Capture，按[連通檢查](docs/windows-desktop.md)確認。
   - **本地 HTTP / SOCKS5 代理**：預設 `127.0.0.1:10808`（本機回環免驗證；開啟區域網共享時強制啟用驗證）。
   - **TUN 系統接管**：獨立開關（需 UAC），開啟時與本地代理並行運作，連線面板會即時顯示 TUN TCP / UDP 對應的程序名稱。
   - **WireGuard 內網**：與 Forward 獨立啟停，兩者共用一張 `Interconn-…` 網卡，不另建 `wg0`。停掉 Forward 會保留內網；只開本地代理則不建網卡。

## 相關文件

- [工程驗收、CI 和發佈](docs/engineering.md) — `bash start.sh verify` 跑主機測試；`bash scripts/engineering.sh` 另做建置與驗包。

- [IRM-1 模組規格與 Lean 證明](docs/modules/README.md) · [Windows 如何選出口、避免 DNS 洩漏與已知差異](client/docs/irm1.md)。
  - 以 Lean 4.19.0 檢查六個 IRM-1 模組，並審計公理依賴: `bash start.sh check-lean --audit`.

- [Windows 綠色客戶端說明（英文）](docs/windows-desktop.md) — 啟動、代理與 TUN、連線面板、日誌與異常恢復（同時隨 ZIP 打包為 `START-HERE.md`）。
- [服務端配置指南（v2）](docs/server-v2.md) — 多訂閱、重命名規則、國家／自訂選擇組、分流策略、DNS 與 WireGuard 網路。
- [配置 API 參考（`/v1/profiles`）](docs/v1-profiles.md) — Windows v1 策略／出站／WireGuard 接口與 Android SFA 地址。
- [架構與工程約定](docs/architecture.md) — 模組邊界、Rust 型別契約與測試命令。
- [已知未定義行為（UB）](docs/undefined-behavior.md) — 已歸檔的路由邊界案例與建議替代方案。
- [Interconn V4 TODO](docs/todo-v4.md) — Windows 實機驗收、產品取捨與尚未完成的形式化工作。
- [延後功能與 TODO 歸檔](docs/todo.md) — 已評估但暫不實作的項目記錄。
