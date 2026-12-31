//! Local UI preferences. Never translate network data, credentials or diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Language {
    #[default]
    English,
    Chinese,
}
impl Language {
    pub const ALL: [Self; 2] = [Self::English, Self::Chinese];
    pub fn key(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Chinese => "zh-CN",
        }
    }
    pub fn parse(s: Option<&str>) -> Self {
        match s {
            Some("zh-CN") => Self::Chinese,
            _ => Self::English,
        }
    }
}
impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::English => "English",
            Self::Chinese => "简体中文",
        })
    }
}
pub fn pick(zh: bool, en: &'static str, cn: &'static str) -> &'static str {
    if zh {
        cn
    } else {
        en
    }
}
impl super::InterconnApp {
    pub fn zh(&self) -> bool {
        self.skins.language == Language::Chinese
    }
    pub fn tr(&self, en: &'static str, cn: &'static str) -> &'static str {
        pick(self.zh(), en, cn)
    }
}

// Banner text can outlive a language switch. Leave unrecognized diagnostics verbatim.
pub fn notice(zh: bool, source: &str) -> String {
    if !zh {
        return source.into();
    }
    match source {
        "Theme" => "主题",
        "Themes" => "主题",
        "Cannot save appearance" => "无法保存外观偏好",
        "Themes loaded" => "已加载主题",
        "Invalid theme skipped" => "主题无效，已使用内置样式",
        "Theme exported" => "已导出主题",
        "Missing Server Address" => "缺少服务器地址",
        "Paste an interconn:// connection string or HTTPS server base URL." => "请粘贴 interconn:// 连接字符串或 HTTPS 服务器地址。",
        "Setup required" => "需要完成初始设置",
        "Finish setup with Latest Config before using the cache." => "请先使用最新配置完成设置，再使用缓存。",
        "Invalid Configuration" => "配置无效",
        "Authentication Required" => "需要身份验证",
        "LAN sharing requires proxy authentication (username & password)." => "局域网共享需要启用代理认证（用户名和密码）。",
        "Local Defaults Loaded" => "已恢复本地默认值",
        "127.0.0.1:10808 (loopback, auth off). Click Apply Settings to activate." => "127.0.0.1:10808（仅本机，无认证）。点击「应用设置」生效。",
        "Unapplied Settings" => "设置尚未应用",
        "Apply settings before copying the active proxy URL." => "请先应用设置，再复制当前代理地址。",
        "Logs Copied" => "已复制日志",
        "Filtered log entries copied to clipboard." => "已将筛选出的日志复制到剪贴板。",
        "Log Line Copied" => "已复制日志行",
        "Connection Copied" => "已复制连接信息",
        "Diagnostics Exported (Credentials Excluded)" => "已导出诊断信息（不含凭据）",
        "Export Failed" => "导出失败",
        "Recovery Required" => "需要恢复",
        "Reload request failed · not confirmed" => "重载请求失败，结果未确认",
        "Reload failed" => "重载失败",
        "Stale Capture Adapter Detected" => "检测到残留的接管网卡",
        "Leftover Runtime State Detected" => "检测到上次运行的残留状态",
        "Previous session did not exit cleanly. Run Recover in Settings." => "上次未正常退出。请在设置中执行恢复。",
        "No Ready Profile" => "暂无可用配置",
        "Server accepted credentials, but profiles are still pending compilation. Retry shortly." => "已通过认证，服务器仍在编译配置。请稍后再试。",
        "Server accepted credentials, but no Windows v1 profile is configured for this device (check platform=\"windows\" in server settings)." => "已通过认证，服务器尚未为此设备配置 Windows v1 规则。请检查平台设置。",
        "Recovery Complete" => "恢复完成",
        "Partial Recovery" => "部分恢复",
        "Recovery finished." => "恢复操作已结束。",
        "Credentials Cleared" => "已清除凭据",
        "Enter a connection string or device token to reconnect." => "请输入连接字符串或设备令牌以重新连接。",
        "Runtime restarted" => "已重启运行环境",
        "Existing connections may need to reconnect." => "现有连接可能需要重新建立。",
        "Manual Debug" => "手动调试",
        "Confirmed process exit or device removal. A VPN may restart it; Windows may retain an interface record." => "已确认进程退出或设备移除。VPN 可能重新启动它，Windows 也可能保留接口记录。",
        "Canceled or expired. No action taken." => "操作已取消或超时，未执行任何更改。",
        "Windows requested a reboot to finish removal. No reboot was scheduled." => "Windows 需要重启才能完成移除。程序未安排重启。",
        "Request sent. Windows has not confirmed removal yet. Check the list before retrying." => "已发送请求，Windows 尚未确认移除。请先检查列表再重试。",
        "Unexpected result. Inspect again before acting." => "结果异常。请重新检查后再操作。",
        "Selection Verified" => "节点选择已确认",
        "Selection verified by read-back from Forward." => "已从 Forward 读取并确认节点选择。",
        "Proxy URLs Copied" => "已复制代理地址",
        "Command reply" => "命令回执",
        "WireGuard service unavailable" => "WireGuard 服务不可用",
        "Forward Runtime Stopped" => "Forward 已停止",
        "No exit reason reported; see diagnostics." => "未上报退出原因，请查看诊断信息。",
        "No reason reported" => "未上报原因",

        s if s.starts_with("HTTP & SOCKS5 URLs copied to clipboard")=>"HTTP 和 SOCKS5 代理地址已复制到剪贴板。",
        _=>source,
    }.into()
}
