# 国家选择子与固定路由

默认启用 249 个正式 ISO 3166-1 国家/地区条目的识别。离线数据表来自 Debian
iso-codes（来源、版本见 country-baseline.md）；不查询第三方 IP 地理服务。
支持 Alpha2、Alpha3、数字代码、英文名、简体中文译名、常见订阅简称、旗帜。
GB/T 2659.1-2022 是 ISO 3166-1:2020 的修改采用版；这里支持对应国家代码
与中文识别，不宣称收录了 GB/T 全部规范名称或提供其全文。

共享配置 shared.country_selectors = {"format": "alpha3"}，可选 alpha2、alpha3、numeric。
选择子分别名为 country-JP / country-JPN / country-392；未知一律 ukn。
路由引用始终使用 country:JP、country:JPN、country:392 或 country:ukn；
三种正式编码均可，显示格式变更不需要修改路由引用。

图中的科索沃没有正式 ISO Alpha2 **也没有正式 Alpha3**，XK/XKX 是非正式扩展，
默认 ukn；不是换成三字母就能补齐。依请求默认 Alpha3。流量/到期提示等无法识别
标签也归 ukn，但仍必须是转换器支持并通过现有健康检测的节点，不伪造元信息节点。

识别使用重命名前的原始订阅名；Alpha 代码须独立于 ASCII 字母数字，忽略大小写。
数字代码须显式标注 ISO:392 / GB:392 / GB/T:392，不能把节点序号 004 当阿富汗。
较长包含名称优先（赤道几内亚不是几内亚）；多个不同国家命中（HK-SG）归 ukn。
同一国家的中文/旗帜/代码重复命中不算冲突。旧 HK/SG 正则双命中也归 ukn。
不猜城市对应国家、不按国籍或行政从属吞并地区标签。所有健康节点恰好进入一个国家组。
只有有健康节点的国家组才下发；不生成 249 个空选择子。保留原 proxy/sg 和平铺节点，
并把国家选择子加入 proxy 可选项，兼容已有手动节点选择。国家组默认选健康评分第一名。

## 固定目的地

在某个 devices[] 项添加 destination_rules（有顺序，先命中优先）：

```json
{
  "destination_rules": [
    {
      "match": {
        "domain": ["example.org"],
        "domain_suffix": [],
        "domain_regex": [],
        "ip_cidr": ["203.0.113.0/24"]
      },
      "route": "country:JPN"
    }
  ]
}
```

各 match 字段是 OR，非 AND。目标可为 direct / reject / proxy / sg / country:代码。
应用级固定路由继续用 application_rules，把 route 设为 country:USA 即可；原有
平台、进程/包名要求不变。国家路由需要 proxy 服务，非 reject 路由需要 dns 服务。
优先级：hosts、DNS 劫持 → 强制代理链 → 普通应用规则 → destination_rules → 原模式规则。
因此新规则可覆盖既有 DIRECT/SG/国内白名单，**也可覆盖 WG overlay**：不要写过宽的
IP 匹配；如需保留 overlay 必须避免匹配它。目的地规则不能绕过强制应用代理链。
域名 DNS 随目标国家走 DoH；纯 IP 规则不能在未知解析结果时决定域名的 DNS 路径。
固定目标国家没有健康节点时拒绝新发布，保留旧快照，不偷偷改走 proxy/direct。
这不是断网式 kill-switch：旧快照仍可服务，客户端须重新拉取才能获得新策略。

## 迁移与回退

本增量以 178b76b4abde2e5e0d25dfeeef5331b34341e591 为基线（上次累计交付），
不是最初 61e551d 的旧服务。先应用本次补丁，再从项目根目录在 IPython 打开
scripts/migrate_countries.py。脚本先预览，只在输入 APPLY 后落盘。
新增 shared.country_selectors 默认值和每台设备的空 destination_rules；已有值保留，
不自动把业务改道。完整校验后创建原字节 0600 备份、检查预览摘要及源文件状态、
原子替换，重复运行无变化。拒绝软链接/不安全权限/重复 JSON key。停止其他设置写入者；
检查到替换之间不构成对不合作写入者的锁。不会写 runtime、启动服务或修改客户端。

再用现有管理入口 Render / Build / Start；保留旧可用客户端配置和恢复入口。
快照版本 4 → 5，升级后需成功发布新快照才能就绪，不迁移或伪造旧节点检测结果。
回退时恢复旧代码、迁移备份的私有配置以及升级前保存的 v4 state 快照。
没有修改真实配置、部署服务、push 或 PR。

## 数据许可

server/data/countries.json 是 iso-codes 国家数据及 zh_CN 翻译派生数据，
LGPL-2.1-or-later，许可证与原翻译（含作者声明）一起随代码交付。
上游：https://salsa.debian.org/iso-codes-team/iso-codes 。
标准说明：https://www.iso.org/iso-3166-country-codes.html 。
GB/T 题录：https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=FBCE39BE204B54F6F944092C209121F2 。
科索沃扩展说明：https://op.europa.eu/en/web/eu-vocabularies/countries-and-territories 。

## 验证边界

正常：真实 sing-box 1.14.2 check，三种命名 × 三种模式，回环 HTTP 业务固定到国家组。
切换：回环 proxy 默认选 country-JPN 后，既有 DIRECT/SG 路由保持独立。
失败：双命中/未知进入 ukn；失败节点不进入组；固定国家缺失拒绝编译，原发布失败保留机制不变。
恢复：沿用已有 publisher 缓存/恢复回归；真实机场下线再恢复和客户端重新拉取尚未实测。
没有生产故障注入；未运行真实订阅、Windows 原生网络、Docker 构建或外网端到端验收。
Rust 客户端源码未改，未重跑 Rust 编译；policy 保持 JSON 扩展兼容。
本次网络验收细则在实现后复核，未按其入口时点预先列矩阵；上述边界不冒充生产验收。
