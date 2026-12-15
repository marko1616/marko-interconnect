# DNS｜應用回答、內部解析和快取

[模組索引與審查規則](README.md) · [Forward 規劃](Forward.md) · [單輪路由](Routing.md)

## 實現部分 · Windows Forward

本模組尚未獨立形式化。這裡記錄目前應用查詢與業務撥號的差異；節點主機自身的解析和上行探測不在此列。應用詢問若已進入普通競爭，仍引用 RT-A；快取生命週期不能由它推出。

**N1｜應用詢問 DNS。** 先看 Hosts，有條目就用該清單構造回答（A 只取 IPv4、AAAA 只取 IPv6，最多 64 條，TTL 30 秒），不走業務選路。否則只帶域名作一次 `decide`，不帶應用進程，取 Route 與 DNS 模式，忽略是 Route 還是 Resolve。拒絕或私網動作回拒絕；節點路由的 A/AAAA 回 Fake-IP，此刻不向業務 DoH 取真地址。其餘走 N2，直接交付回答。**回答一個 DNS 問題不等於已經規劃隨後的 TCP。**

**N2｜實際解析。** 模式省略預設 follow-route，Final 也用 follow-route。下表列出未命中快取、需要外部查詢時的路徑；查詢的是業務名稱，不是節點主機名。

| 已解讀出口 | 模式 | DoH 端點與傳輸 |
|---|---|---|
| Direct | 任一 | Bootstrap，直連 |
| Node(k) | follow-route | Upstream，經 k |
| Node(k) | bootstrap | Bootstrap，直連 |
| Reject / PrivateNetwork | 任一 | 不作普通業務解析 |

內部 `resolve` 先取 Hosts 首地址，否則先 A、再 AAAA。每輪只取通過 DNS 檢查的首個該類地址；A 有效但無可用地址才往下查，交換或校驗出錯直接返回。不因首次 TCP 失敗自動試第二地址或其他組。

**N3｜兩種不同的記錄。** 不要從「切組」直接推論「DNS 全部清空」。

| 對象 | 鍵與更新 | 失效邊界 |
|---|---|---|
| Fake-IP 映射 | 名稱＋地址族分配，反向由假地址還原。不記出口 | 同一 DnsRuntime 追加保存；重建 Runtime 後沒有舊表。回覆中的 30 秒 TTL 不是表項的刪除時刻 |
| 真實 DoH 回覆 | 端點 IP、路徑、實際傳輸（直連或節點 ID）、名稱、類型。應用與內部查詢可共用 | 正答按回答區最小 TTL，上限 3600 秒；無回答時依可用 SOA 記錄 TTL，上限 300 秒；無有效期限不存。命中時老化 TTL |

同一 Runtime、相同鍵、仍有效且未淘汰時，切出去再切回可重用舊答案。原地更新和換核心都沿用同一 DnsRuntime；重新啟動 Forward 則重建。假地址還原不是透過真實 IP 猜名稱。

### 為什麼不按真 IP 查過去的 DNS 回答？

假設 a 和 b 都指向 X，應用只交給 Forward 一個 X。查過 a 再查 b，或反過來，都不能說明這條連線要去哪個網站。Windows 不建立真 IP 到歷史域名的反查表。讀不到本次流量的名稱時，域名欄缺失。請按[配置警告](Configuration.md)處理未知流量，而不是依靠快取。

核對：[查詢與還原](../../client/src/v1/dns.rs#L80) · [回覆及剩餘 TTL](../../client/src/v1/dns/cache.rs) · [假地址](../../client/src/v1/dns/fake_ip.rs) · [DNS 回覆檢查](../../client/src/v1/dns_wire.rs#L205) · [共用 IP 回歸測試](../../client/src/v1/flow.rs#L394)
