# IPython 配置脱敏导出（仅供设计讨论）

此工具独立运行，仅使用 Python 标准库，不导入 server，不需要先升级服务。
只读取指定的 JSON；不扫描 private-config 其他文件，不联网，不启动服务，
不修改原文件，也不生成原文映射表或原文摘要。

把 `export_redacted_settings.py` 保存到任意位置。在项目目录打开 IPython，执行：

```python
%run /保存位置/export_redacted_settings.py
```

默认读取 `private-config/settings.json`，新建同目录下的
`settings.redacted.json`。已有输出不会被覆盖，可显式选择另一个文件名：

```python
%run /保存位置/export_redacted_settings.py --output private-config/settings.redacted-2.json
```

也可用 `--source` 指定配置文件。相对路径以 IPython 当前目录为准，
与脚本保存位置无关；路径有空格时加双引号。POSIX 新输出权限为 0600；
Windows 继承所在目录 ACL，因此应放在私人目录中。本次验证环境为 Linux。

## 保留什么

- shared/devices/services 结构、列表顺序、规则数量与是否为空。
- 允许列表中的模式、协议、国家路由目标、布尔开关、合理范围的端口/探测参数。
- 设备/服务/来源/链/规则名称替换为编号；定义与引用使用同一编号。
- 同类重复内容使用相同编号，不保留原文长度，不使用可字典猜测的散列。
- ASCII 域名逐标签替换为 `.invalid` 名称；精确匹配与域名后缀关系保持。
- IP 仅保留 IPv4/IPv6、前缀长度和匿名编号。

## 隐藏什么

订阅完整 URL（包括路径、query、userinfo）、公共入口完整 URL、API key、
WG 私钥与对端公钥、代理密码/用户名/UUID、整条手动节点 URI（只留已知协议）、
节点地址、TLS 名称、进程/包名/路径、正则与替换文本、未知字段名及未知值。
未知对象递归遮蔽，不因字段名没写 password/token 就放行。

## 使用边界

输出外层有 `_export.deployable=false`，配置结构位于 `settings`。
**它不是可部署配置，绝不能覆盖 settings.json 或 Render/启动。**
正则含义、IP 子网包含关系、程序路径关系被刻意隐藏；域名大小写/尾点被归一化。
后续设计可以保留占位符，但不能凭此断言所有真实匹配规则等价。
该工具不验证完整业务配置，也不把“脱敏”当成“可以公开发布”：拓扑、数量、
协议、国家目标仍可见。发送前用编辑器检查，只发送 settings.redacted.json，
不要发送原文件、备份、整个目录或 IPython 会话内存。

源文件与输出路径的符号链接被拒绝；输出采用独占创建，已有文件/硬链接不覆盖。
错误只输出固定类别，不打印 JSON 原文或底层异常。脚本不是针对同机恶意进程的
文件系统沙箱；写入失败可能留下只含脱敏内容的不完整输出，应另选文件名重试。
