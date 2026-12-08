# Marko Windows 桌面版

## 使用入口
解壓完整 ZIP 後雙擊 **Marko.exe**。不需要 Python、HTTPX、Rust、終端或手寫 JSON。
開窗先校驗隨包元件並檢查網路；只貼 HTTPS API 位址與設備 Token（或
`marko://connect?url=<URL百分比編碼>&token=<Token百分比編碼>`），按「下一步」。
就緒摘要預設全系統接管、blacklist-full（不可用時第一個 ready profile）、唯一合格出口；
已配置的 WG 由同一設備憑證自動取得。按「立即啟用」完成一次 UAC 安裝。

出廠檔案不寫入憑證。服務從系統 ProgramData/MarkoDesktop 的受保護副本運行，
不是從可寫的解壓目錄運行。保護區內使用機器 DPAPI 加密 Token/本機代理密碼，
另有 SYSTEM/Administrators 私密檔案 ACL。一般 GUI 不讀回 Token 或 WG 私鑰。
管理服務 MarkoManager 僅負責封閉控制協議，不是第三個代理／隧道；
MarkoV1Forward 與 MarkoV1WireGuard 仍是獨立的兩個資料服務。

## 日常操作
- 主窗直接啟動轉發、停止轉發、啟停 WG、全部停止、切 Profile/模式/出口、切節點。
- 停止轉發不停止 WG；停止 WG 或全部停止，先停止轉發，避免仍有接管依賴。
- 改 Profile/模式只重啟轉發；明確換共用出口才依序重啟兩個已運行服務。
- 新設定先驗證；啟動失敗會恢復先前設定並嘗試重啟，結果直接顯示。不承諾既有 TCP/UDP 無損。
- 日常控制無 UAC；更換憑證、同步出廠元件、移除安裝才提升。更新元件保留現有憑證。
- 重新檢查、重試及錯誤詳情都在同一視窗。匯出診斷採資料白名單，無配置原件或密鑰。
- 關閉視窗不停止服務。要停用請按停止；移除請用「移除服務」，再刪解壓目錄。

## 既有版本與恢復
舊服務若指向原解壓目錄，預設拒絕覆寫，且不停止它。確認要遷移時勾選
「接管先前註冊的 Marko 服務」，再啟用；此動作會停止這兩個舊服務、改用受保護版本。
不自動認領其他同名管理服務或刪除歷史路由。遇到無法證明所有權的殘留介面，
停止全系統啟用並保留它；可在視窗改用僅代理模式，不會冒稱已修復該介面。

## 網路邊界
支援實體 L3 出口，以及 Hyper-V External VMSwitch 的 ManagementOS vNIC：
從 VMNetworkAdapter/SwitchId、唯一 host MAC 和實體成員關係確認，不能只靠名字。
實體 WLAN 不持有 IP 時選有 IP/預設路由的 vEthernet (Bridge)，不把 tun0 當外網。
每個位址族另做 UDP 綁定檢查；未知／斷線承載或無法讀取關聯不會偽裝成健康候選。
Hyper-V PowerShell 模組／查詢權限不可用時，在憑證輸入前顯示具體原生錯誤並允許重試。
若首次普通權限讀取被拒，可按同窗「橋接權限檢查」授權一次唯讀提升，先確認拓撲再輸入憑證；安裝仍另有 UAC 確認。此檢查不註冊服務、不改路由。安裝後的日常預檢透過受限管理服務讀取；重開機後自動喚起管理服務，不啟動兩個資料服務。
普通使用者實機是否能讀取 Hyper-V 關聯尚未驗收，不能將模型成功當成此權限已確認。
目前不推斷傳統 MAC Bridge 的成員關係；未知拓撲不啟用接管。

沒有全機 kill switch、全域直連封鎖或按服務 SID 的出網授權。
程式／核心退出不代表整台電腦斷網。WG 外層、初始解析及 DDNS 重查沿各自確認的出口綁定。

## 依賴與驗證邊界
ZIP 內含 Windows AMD64 服務／GUI／capture、sing-box 1.14.2、libcronet.dll、
Wintun 0.14.1 與授權。Windows 需內建 Windows PowerShell 5.1、.NET Framework WinForms，
Hyper-V 橋接需已存在的 Hyper-V 管理模組；程式不代裝 Hyper-V。
本交付在宿主完成真實 TLS/核心資料面、模型故障及語法驗證，實際交叉鏈接 Windows PE。
沒有在 Windows 執行 GUI/UAC/SCM/ACL/Hyper-V/Wintun；這些是待測，不宣稱真機通過。

安裝中斷／更新失敗會留下受保護的還原記錄。先按「恢復中斷安裝」，再重試。
還原只接受本次記錄的精確服務命令；若服務被其他程式改成不同註冊，會在停止任何
服務之前拒絕還原，保留資料，不替你刪除新註冊。首次遷移/升級會短暫停止兩個資料服務。
顯式代理模式請用「複製本機代理」取得可直接貼入代理應用的 URI（含本機密碼）。
不要把這個 URI 分享出去；它不是 API Token。

## 首啟預檢等待與恢復（候選修復）

預檢顯示目前元件校驗／管理服務／拓撲／結果整理階段及秒數。
普通預檢整體上限 90 秒；拓撲 PowerShell 上限 30 秒，管道收尾最多
2 秒，Rust 拓撲監督上限 40 秒。冷啟慢不等於橋接錯誤；逾時不接納
不完整拓撲。網卡 IP/路由改為一次快照，不對每個隱藏介面重複 CIM 查詢。

普通預檢期間可按「取消預檢」，或關閉視窗；唯讀 worker 在收到工作輸入
前加入 kill-on-close Job Object，其 CreateProcess 後代一併回收。不停止
既有 Forward/WG 或管理服務，也不殺 WMI provider。Job 指派失敗則不開始
掃描並在同窗顯示原因。按「重新檢查」重新開始；不需 CLI 或改橋接。

GUI 不再等待 stderr EOF；stdout 在 worker 退出後仍未完成時最多再等
2 秒。逾時／錯誤保留在同窗，不被自動狀態輪詢蓋掉。「匯出診斷」只附
階段、秒數、PID、退出狀態和拓撲，不附憑證、原始配置或任意 stderr。
安裝／提升／服務控制不使用此取消機制；GUI 最多觀察 300 秒，超時只報
結果未明，不自動重送或殺服務。可重新檢查狀態，安裝中斷用既有恢復入口。

此修復證明舊版有無界等待及多餘的逐介面查詢，不代表已確定首台 Windows
的卡住根因。宿主實跑 async pipe/EOF/timeout/retry 和 mock topology；
Windows WinForms timer、Job Object、CIM 冷啟及真機根因尚未驗證。

若預檢快速失敗，上方會立即改為「預檢失敗」，不保留執行中秒數。
JSON 錯誤會指出 GUI→worker stdin、拓撲 helper stdout 或管理服務回覆等
邊界及編碼類別，不輸出請求／回覆內容。可直接按重新檢查，不需抓 log。

橋接權限檢查完成後，同窗列出採集程序是否實際具管理員權限、Hyper-V 查詢
是否執行、External switch／ManagementOS 數量，以及每個排除介面的 ifIndex
和原因。提升後仍無關聯不再叫你重複提升；查詢模組不可用也會直接說明。
