//! A request is not a result. Only the matching operator snapshot can settle a manual role.
use super::{
    model::{Receipt, Record, Tunnel, Verdict as V},
    *,
};
use iced::widget::column;
impl Tunnel {
    pub fn observe(v: &Value) -> Self {
        if v["wg"] == "Running" {
            return Self::Running;
        }
        if v["wg_configured"] == false {
            return Self::NotApplicable;
        }
        if v["wg_configured"] != true {
            return Self::Unknown;
        }
        if v["adapter_release_error"]
            .as_str()
            .is_some_and(|x| !x.is_empty())
            || v["wg"] == "Unavailable"
        {
            return Self::Blocked;
        }
        if v["wg"] == "Stopped" {
            Self::Stopped
        } else {
            Self::Unknown
        }
    }
}
impl Record {
    fn pending() -> Self {
        Self {
            verdict: V::Pending,
            detail: String::new(),
            revision: String::new(),
        }
    }
    fn read(v: &Value) -> Self {
        let verdict = match v["outcome"].as_str() {
            Some("applied") => V::Applied,
            Some("unchanged") => V::Unchanged,
            Some("failed") => V::Failed,
            Some("restart_required") => V::Restart,
            _ => V::Unknown,
        };
        Self {
            verdict,
            detail: v["detail"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(512)
                .collect(),
            revision: v["revision"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(100)
                .collect(),
        }
    }
    fn summary(&self, zh: bool) -> &'static str {
        let tr = |en, cn| crate::i18n::pick(zh, en, cn);
        match self.verdict {
            V::Pending => tr("Awaiting result", "等待回执"),
            V::Applied => tr("Updated", "新配置已生效"),
            V::Unchanged => tr("Unchanged", "已是最新"),
            V::Failed => tr("Failed · not applied", "重载失败，未应用"),
            V::Restart => tr("Restart needed · previous config", "需重启，仍使用原配置"),
            _ => tr("Not confirmed", "尚未确认"),
        }
    }
}
impl Receipt {
    pub fn begin(route: Reload, time: u64, forward: bool, wg: bool) -> Self {
        Self {
            route: Some(route),
            time,
            since: Instant::now(),
            roles: [forward.then(Record::pending), wg.then(Record::pending)],
            collapsed: false,
            expanded: false,
        }
    }
    pub fn verdict(&self) -> V {
        let has = |v| self.roles.iter().flatten().any(|r| r.verdict == v);
        if has(V::Pending) {
            V::Pending
        } else if has(V::Failed) {
            if has(V::Applied) || has(V::Unchanged) {
                V::Partial
            } else {
                V::Failed
            }
        } else if has(V::Unknown) {
            V::Unknown
        } else if has(V::Restart) {
            V::Restart
        } else if has(V::Applied) {
            V::Applied
        } else {
            V::Unchanged
        }
    }
    pub fn expire(&mut self) {
        if self.since.elapsed() >= Duration::from_secs(60) {
            for r in self.roles.iter_mut().flatten() {
                if r.verdict == V::Pending {
                    r.verdict = V::Unknown;
                }
            }
        }
    }
    pub fn observe(&mut self, v: &Value) {
        let Some(route) = self.route else { return };
        let key = match route {
            Reload::Current => "current",
            Reload::Direct => "direct",
            Reload::Legacy => "manual",
        };
        for (slot, k) in self.roles.iter_mut().zip(["refresh", "wg_refresh"]) {
            let Some(item) = slot else { continue };
            if !matches!(item.verdict, V::Pending | V::Unknown) {
                continue;
            }
            let candidate = &v[k]["manual"];
            if candidate["trigger"] == key
                && candidate["last_attempt_ms"]
                    .as_u64()
                    .is_some_and(|at| at >= self.time)
            {
                *item = Record::read(candidate)
            }
        }
        self.expire()
    }
    #[cfg(test)]
    pub fn detail(&self) -> String {
        self.localized_detail(false)
    }
    pub fn localized_detail(&self, zh: bool) -> String {
        self.roles
            .iter()
            .zip(["Forward", "WireGuard"])
            .filter_map(|(r, n)| {
                r.as_ref()
                    .map(|r| format!("{n} · {}  {}\n{}", r.summary(zh), r.revision, r.detail))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}
impl InterconnApp {
    pub fn reload_busy(&self) -> bool {
        self.receipt
            .as_ref()
            .is_some_and(|r| r.verdict() == V::Pending)
            || self.forward_running && self.forward_refresh.as_ref().is_some_and(|s| s.in_progress)
            || self.wg_running && self.wg_refresh.as_ref().is_some_and(|s| s.in_progress)
    }
    pub fn track(&mut self, v: &Value) {
        self.tunnel = Tunnel::observe(v);
        if let Some(r) = &mut self.receipt {
            r.observe(v);
            if r.verdict() == V::Pending {
                return;
            }
        }
        let mut auto = [None, None];
        let mut at = 0;
        for (i, (name, on)) in [
            ("refresh", self.forward_running),
            ("wg_refresh", self.wg_running),
        ]
        .into_iter()
        .enumerate()
        {
            let sample = &v[name];
            let time = sample["last_attempt_ms"].as_u64().unwrap_or(0);
            if !on
                || time == 0
                || sample["in_progress"] != false
                || sample["manual"]["last_attempt_ms"] == time
            {
                continue;
            }
            let record = Record::read(sample);
            if matches!(record.verdict, V::Failed | V::Restart) {
                at = at.max(time);
                auto[i] = Some(record)
            }
        }
        if at > self.receipt.as_ref().map_or(0, |r| r.time) {
            self.receipt = Some(Receipt {
                route: None,
                time: at,
                since: Instant::now(),
                roles: auto,
                collapsed: false,
                expanded: false,
            });
        } else if self
            .receipt
            .as_ref()
            .is_some_and(|r| r.route.is_none() && at == 0)
            && !self.reload_busy()
        {
            self.receipt = None
        }
    }
    pub fn receipt_view(&self, p: Palette, r: &Receipt) -> Element<'_, Message> {
        let state = r.verdict();
        let (index, kind, title) = match state {
            V::Pending => (
                0,
                BannerKind::Info,
                self.tr("Reloading configuration", "正在重新加载配置"),
            ),
            V::Applied => (
                1,
                BannerKind::Success,
                self.tr("Configuration updated", "配置更新成功"),
            ),
            V::Unchanged => (
                2,
                BannerKind::Success,
                self.tr("Already up to date", "配置已是最新"),
            ),
            V::Partial => (
                3,
                BannerKind::Warning,
                self.tr("Partially updated", "仅部分组件更新成功"),
            ),
            V::Failed => (
                4,
                BannerKind::Danger,
                if r.route.is_some() {
                    self.tr("Reload failed", "配置重载失败")
                } else {
                    self.tr("Auto-refresh failed", "自动刷新失败")
                },
            ),
            V::Restart => (
                5,
                BannerKind::Warning,
                self.tr("Restart required", "需要重启组件"),
            ),
            V::Unknown => (
                6,
                BannerKind::Warning,
                self.tr(
                    "Result unknown · check status and logs",
                    "未确认结果，请检查状态和日志",
                ),
            ),
        };
        let color = p.skin.map_or(
            match kind {
                BannerKind::Danger => p.danger,
                BannerKind::Success => p.success,
                BannerKind::Info => p.info_log,
                _ => p.warning,
            },
            |s| s.accents[index],
        );
        if r.collapsed {
            return motion::control(
                p,
                text(format!(
                    "{}  /  {title}",
                    self.tr("Last reload", "上次重载")
                ))
                .size(12)
                .color(color),
            )
            .style(theme::secondary_btn(p))
            .on_press(Message::FoldReceipt)
            .into();
        }
        let summary = r
            .roles
            .iter()
            .zip(["Forward", "WireGuard"])
            .filter_map(|(r, n)| {
                r.as_ref()
                    .map(|r| format!("{n} · {}", r.summary(self.zh())))
            })
            .collect::<Vec<_>>()
            .join("     ");
        let ms = r.time / 1000;
        let path = match r.route {
            Some(Reload::Current) => self.tr("Current rules", "按当前规则"),
            Some(Reload::Direct) => self.tr("Direct uplink", "直连网卡"),
            Some(Reload::Legacy) => self.tr("WG default", "WireGuard 默认路径"),
            None => self.tr("Background", "后台刷新"),
        };
        let stamp = format!(
            "{:02}:{:02}:{:02} UTC · {path}",
            ms / 3600 % 24,
            ms / 60 % 60,
            ms % 60
        );
        let mut line = row![
            container(Space::new(p.skin.map_or(4., |s| s.strip), 55)).style(theme::solid(color)),
            column![
                text(title)
                    .size(18)
                    .font(font_ui(Weight::Bold))
                    .color(color),
                text(summary).size(14),
                text(stamp).size(12).color(p.text_secondary)
            ]
            .spacing(3)
            .width(Length::Fill)
        ]
        .spacing(11)
        .align_y(Alignment::Center);
        if state != V::Pending {
            line = line
                .push(
                    motion::control(
                        p,
                        text(if r.expanded {
                            self.tr("Less", "收起详情")
                        } else {
                            self.tr("Details", "查看详情")
                        })
                        .size(12),
                    )
                    .style(theme::secondary_btn(p))
                    .on_press(Message::ReceiptDetails),
                )
                .push(
                    motion::control(p, text(self.tr("Hide", "收起")).size(12))
                        .style(theme::secondary_btn(p))
                        .on_press(Message::FoldReceipt),
                )
        }
        let mut content = column![line].spacing(8);
        if r.expanded {
            content = content
                .push(
                    scrollable(text(r.localized_detail(self.zh())).size(12))
                        .height(Length::Fixed(78.))
                        .style(theme::overlay_scrollable(p)),
                )
                .push(
                    row![
                        motion::control(p, text(self.tr("Copy diagnostics", "复制诊断")).size(12))
                            .style(theme::secondary_btn(p))
                            .on_press(Message::CopyReceipt),
                        motion::control(p, text(self.tr("View logs", "查看日志")).size(12))
                            .style(theme::secondary_btn(p))
                            .on_press(Message::Navigate(NavPage::Logs))
                    ]
                    .spacing(8),
                );
        }
        motion::notice(
            p,
            r.time,
            state,
            r.expanded,
            color,
            container(content)
                .padding([13, 16])
                .width(Length::Fill)
                .style(move |t| {
                    let mut style = theme::banner_container(p, kind)(t);
                    style.border.color = Color { a: 0.32, ..color };
                    style
                })
                .into(),
        )
    }
}
#[test]
fn mixed_receipt_never_interprets_stale_ack_timer_or_missing_as_success() {
    let mut r = Receipt::begin(Reload::Current, 10, true, true);
    r.observe(&json!({"refresh":{"outcome":"applied","manual":{"trigger":"current","last_attempt_ms":9,"outcome":"applied"}},"wg_refresh":{"manual":{"trigger":"direct","last_attempt_ms":12,"outcome":"failed"}}}));
    assert_eq!(r.verdict(), V::Pending);
    r.observe(&json!({"refresh":{"manual":{"trigger":"current","last_attempt_ms":11,"outcome":"applied"}}}));
    assert_eq!(r.verdict(), V::Pending);
    r.since -= Duration::from_secs(61);
    r.expire();
    assert_eq!(r.verdict(), V::Unknown);
    r.observe(&json!({"wg_refresh":{"manual":{"trigger":"current","last_attempt_ms":12,"outcome":"failed"}}}));
    assert_eq!(r.verdict(), V::Partial);
}
#[test]
fn forward_only_results_and_tunnel_capabilities() {
    for (outcome, expected) in [
        ("applied", V::Applied),
        ("unchanged", V::Unchanged),
        ("failed", V::Failed),
        ("restart_required", V::Restart),
    ] {
        let mut r = Receipt::begin(Reload::Direct, 10, true, false);
        r.observe(&json!({"refresh":{"manual":{"trigger":"direct","last_attempt_ms":11,"outcome":outcome}}}));
        assert_eq!(r.verdict(), expected);
        assert!(!r.detail().contains("WireGuard"));
    }
    assert_eq!(
        Tunnel::observe(&json!({"wg":"Stopped","wg_configured":false})),
        Tunnel::NotApplicable
    );
    assert_eq!(
        Tunnel::observe(
            &json!({"wg":"Stopped","wg_configured":true,"adapter_release_error":"busy"})
        ),
        Tunnel::Blocked
    );
    assert_eq!(
        Tunnel::observe(&json!({"wg":"Stopped","wg_configured":true})),
        Tunnel::Stopped
    );
    assert_eq!(
        Tunnel::observe(&json!({"wg":"Running","wg_configured":false})),
        Tunnel::Running
    );
    assert_eq!(Tunnel::observe(&json!({})), Tunnel::Unknown);
}

#[test]
fn receipt_language_changes_labels_but_not_evidence() {
    let mut receipt = Receipt::begin(Reload::Current, 10, true, false);
    receipt.observe(&json!({"refresh":{"manual":{
        "trigger":"current", "last_attempt_ms":11, "outcome":"failed",
        "revision":"F-107", "detail":"adapter unavailable (31)"
    }}}));
    let en = receipt.localized_detail(false);
    let cn = receipt.localized_detail(true);
    assert!(en.contains("Failed · not applied"));
    assert!(cn.contains("重载失败，未应用"));
    for item in ["Forward", "F-107", "adapter unavailable (31)"] {
        assert!(en.contains(item) && cn.contains(item));
    }
    assert_eq!(receipt.verdict(), V::Failed);
}
