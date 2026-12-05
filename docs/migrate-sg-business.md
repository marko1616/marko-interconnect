# 移除 sg-business，迁到每台设备

基线：accf79dbe59837a335c7c4588ea3d9a9cffd935d（2026-12-05 核对远端 main）。
本次是其后一个提交，不重放此前累计补丁，不修改实际私有配置或部署。

## 配置变化

新模板不再定义 services.sg-business，设备 services 数组也不再引用它。
迁移入口是 scripts/migrate_sg_business.py，需从更新后的项目根目录用 IPython 打开。
先预览计数，输入 APPLY 后才会写入。工具自动：

1. 完整验证原配置，读取 services.sg-business.rules。
2. 把非空规则复制到**每个 devices[] 项**的 destination_rules，目标 country:SGP，
   包括以前未订阅 sg-business 的设备。没有 destination_rules 就自动创建数组。
3. 已有设备规则仍在前面，不覆盖、不重排；相同匹配集合 + SG/SGP/702 目标不重复添加。
4. 现有 application_rules / destination_rules 中的 route=sg 改成 country:SGP。
5. 移除所有设备对 sg-business 的引用，再删除共享服务定义。
6. 验证完整结果、创建原字节 0600 备份、校验源文件未变后原子替换；重复运行不改文件。

原规则为空时不会添加无条件 SG 路由，只移除旧服务并补齐设备规则数组。
已经没有 sg-business 时不做变更，不猜测或凭空补造旧规则。订阅、重命名规则、密钥、
WG 地址与其他服务全部保留。legacy singapore 服务解析仍保留兼容，不通过加载器偷偷
改写旧文件；本次移除的是默认配置入口与迁移后的共享 sg-business 定义。

## 失败安全与行为变化

- 非空 SG 路由要求每台设备已经拥有 proxy 和 dns 服务。缺少任一能力，全次迁移拒绝，
  原文件不写、无部分迁移。不会擅自给纯直连/WG-only 设备增加代理能力。
- sg-business 被复用为其他 type、另有自定义 singapore 服务、配置非法、权限不安全、
  软链接或预览后文件被修改，均拒绝写入。
- 复制后的规则按 destination_rules 语义执行：强制链/应用规则与已有设备目的地规则
  优先，然后是迁入的规则，然后才是默认 DIRECT、WG overlay、模式规则。
  **不是旧 sg-business 优先级的无损复刻**。匹配 DIRECT/WG/国内白名单的条目可能改变
  出站，预览会提醒；如需保持旧行为，请先检查这些交集再确认 APPLY。
- 原先未启用 sg-business 的设备现在也获得规则，这是本次“每个设备”的明确范围。
- country-SGP 组使用全部健康新加坡节点，不再受旧 sg top_k 截断；手动默认选择状态
  可能因出站 tag 变化需要重新选择。国家格式 alpha2/alpha3/numeric 均支持。
- SG 没有健康节点时，引用该国家的配置拒绝新发布，不退回其他国家。
- 保留现有 snapshot v5，私有配置改变会触发原有 fingerprint 不匹配保护，需成功新发布。

迁移后使用原管理入口 Render / Build / Start，客户端重新拉取。程序不会代做这些动作。
回退时恢复迁移前私有配置备份，必要时恢复旧代码与原快照；不要删除唯一恢复入口。
停止其他配置写入者：源文件比较和替换之间不构成跨进程强锁。

## 验证矩阵

- 正常：原本启用和未启用服务的设备均获得规则；原有规则/凭据不变。
- 切换：SG/SGP/702 三种国家命名及 global/blacklist/whitelist 核心检查。
- 恢复：原字节备份、重复执行无变化；已有发布缓存回归保留。
- 失败：缺能力/类型冲突/多 SG 定义/源文件竞争/无健康 SG，拒绝且不部分写入。
- 不宣称生产订阅、真实网络切换、Docker 构建或 Windows 原生验收已完成。
