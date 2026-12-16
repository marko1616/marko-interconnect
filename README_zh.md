# marko-interconnect

[English](README.md) | 中文

**Interconn** 是 marko-interconnect 的簡稱，包含基於 **sing-box 1.14.2** 的個人配置發布服務與 Windows 綠色桌面客戶端。倉庫路徑沿用 `singbox-config-service`。

- **配置發布服務端（`server/` + `cli.py`）**：以 Docker Compose 跑在 Linux 主機上，由現有 HTTPS 反向代理對外轉發。負責拉取多份 HTTPS 節點訂閱、做健康探測與節點重命名，並按設備下發 Android（SFA）與 Windows 配置。
- **Windows 綠色桌面客戶端（`client/` + `client/interconn-iced-ui/`）**：解壓即用（`interconn-client.exe`），採用 GPU 加速的 `iced` 介面，所有配置、日誌與憑證都放在目錄內的 `data/`。支援同時開啟本地 HTTP/SOCKS5 代理（預設 `127.0.0.1:10808`）、可選的 TUN 系統接管（Wintun，連線面板顯示 TCP/UDP 程序名）以及獨立的 WireGuard 內網介面。

## 目錄結構

```text
cli.py                       專案管理 CLI 與互動選單
management/                  Docker 維運、私有配置渲染、Windows 打包腳本
server/                      Python 配置發布服務（python -m server）
client/                      Rust 轉發核心、portable broker 與啟動器
  capture/                   Go Wintun 封包接管與 Windows 進程查詢
  interconn-iced-ui/         桌面圖形介面（iced + wgpu）
docs/                        使用與開發文件
```

## 快速開始

### 1. 服務端（Docker Compose）

服務只監聽 `127.0.0.1:8787`，需要由你現有的 HTTPS 反代將請求轉發進來。

```bash
# 在虛擬環境裝好 requirements-menu.txt 後，啟動互動選單
python3 cli.py
```

也可以直接執行子命令：

```bash
python3 cli.py init      # 產生 private-config/settings.json（已被 git 忽略）
# 編輯 private-config/settings.json 與私有密鑰檔
python3 cli.py render    # 校驗並渲染運行期配置
python3 cli.py build     # 建置 Docker 映像（固定 sing-box 1.14.2）
python3 cli.py up        # 啟動服務
```

啟動後檢查 `/healthz` 是否回傳 `"ready": true`。切勿將 `private-config/` 提交進 Git，反代也不應記錄或快取含 key 的 URL。

### 2. Windows 綠色客戶端

1. 將 Windows x64 發布包完整解壓到任意資料夾，直接雙擊 **`interconn-client.exe`**。
2. 貼上 `interconn://` 連線字串（或填寫 HTTPS API 網址與設備 Token），選擇上行網卡。
3. 點擊 **Start**：
   - **本地 HTTP / SOCKS5 代理**：預設 `127.0.0.1:10808`（本機回環免驗證；開啟區域網共享時強制啟用驗證）。
   - **TUN 系統接管**：獨立開關（需 UAC），開啟時與本地代理並行運作，連線面板會即時顯示 TUN TCP / UDP 對應的程序名稱。
   - **WireGuard 內網**：與 Forward 代理完全獨立啟停，停掉代理不會斷開內網。

## 相關文件

- [IRM-1 模組規格與 Lean 證明](docs/modules/README.md) · [Windows 如何選出口、避免 DNS 洩漏與已知差異](client/docs/irm1.md)。
  - 以 Lean 4.19.0 檢查四個 IRM-1 模組，並審計公理依賴: `python3 cli.py check-lean --audit`.

- [Windows 綠色客戶端說明（英文）](docs/windows-desktop.md) — 啟動、代理與 TUN、連線面板、日誌與異常恢復（同時隨 ZIP 打包為 `START-HERE.md`）。
- [服務端配置指南（v2）](docs/server-v2.md) — 多訂閱、重命名規則、國家／自訂選擇組、分流策略、DNS 與 WireGuard 網路。
- [配置 API 參考（`/v1/profiles`）](docs/v1-profiles.md) — Windows v1 策略／出站／WireGuard 接口與 Android SFA 地址。
- [架構與工程約定](docs/architecture.md) — 模組邊界、Rust 型別契約與測試命令。
- [已知未定義行為（UB）](docs/undefined-behavior.md) — 已歸檔的路由邊界案例與建議替代方案。
- [Interconn V4 TODO](docs/todo-v4.md) — Windows 實機驗收、產品取捨與尚未完成的形式化工作。
- [延後功能與 TODO 歸檔](docs/todo.md) — 已評估但暫不實作的項目記錄。
