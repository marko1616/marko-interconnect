use super::model::{Tunnel, Verdict};
use super::*;
use iced::widget::column;

impl InterconnApp {
    pub fn save_appearance(&mut self) {
        if let Err(e) = self.skins.save(&self.exe, self.dark_mode) {
            self.banner = Some((BannerKind::Warning, "Cannot save appearance".into(), e))
        }
    }
    pub fn appearance(&self, p: Palette) -> Element<'_, Message> {
        let mut options =
            column![
            row![
                text(self.tr("Language", "语言")).size(14).width(120),
                container(self.language_picker(p)).width(180)
            ]
            .align_y(Alignment::Center),
            text(self.tr(
                "Uses HarmonyOS Sans Fonts · Copyright 2021 Huawei Device Co., Ltd.",
                "本软件使用鸿蒙黑体 HarmonyOS Sans Fonts · Copyright 2021 Huawei Device Co., Ltd."
            )).size(13).font(font_ui(Weight::Medium)),
            row![
                self.picker(p),
                motion::control(p, text(self.tr("Folder", "打开目录")).size(12))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::ThemeFolder),
                motion::control(p, text(self.tr("Rescan", "重新扫描")).size(12))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::RescanThemes),
                motion::control(p, text(self.tr("Export", "导出")).size(12))
                    .style(theme::secondary_btn(p))
                    .on_press_maybe(p.skin.map(|_| Message::ExportTheme))
            ]
            .align_y(Alignment::Center)
            .spacing(8),
            text(self.tr(
                "To customize Endfield, save a copy as data/themes/endfield.theme.json and rescan.",
                "自定义 Endfield：将副本另存为 data/themes/endfield.theme.json，然后重新扫描。"
            ))
            .size(12)
            .color(p.text_secondary)
        ]
            .spacing(6);
        if let Some(s) = p.skin {
            use skins::Adjust as A;
            let mut tints = row![text(self.tr("Accent", "强调色")).size(12)]
                .spacing(9)
                .align_y(Alignment::Center);
            for (i, (r, g, b)) in [
                (254, 236, 0),
                (82, 222, 255),
                (255, 152, 98),
                (162, 242, 170),
            ]
            .into_iter()
            .enumerate()
            {
                let c = Color::from_rgb8(r, g, b);
                tints = tints.push(
                    motion::control(p, Space::new(24, 14))
                        .padding(2)
                        .style(move |_, _| iced::widget::button::Style {
                            background: Some(c.into()),
                            border: iced::Border {
                                width: if s.signal == c { 2. } else { 0. },
                                color: p.text_primary,
                                radius: 3.0.into(),
                            },
                            ..Default::default()
                        })
                        .on_press(Message::AdjustTheme(A::Tint(i))),
                );
            }
            tints = tints.push(horizontal_space()).push(
                motion::control(p, text(self.tr("Reset theme", "重置主题")).size(12))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::AdjustTheme(A::Reset)),
            );
            let knob =
                |name: &'static str, lo, hi, val, ctor: fn(u8) -> A| -> Element<'_, Message> {
                    row![
                        text(name).size(12),
                        iced::widget::slider(lo..=hi, val, move |x| Message::AdjustTheme(ctor(x)))
                            .style(theme::slider(p))
                            .on_release(Message::SaveLook)
                            .width(Length::Fill),
                        text(val.to_string()).size(12).width(26)
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .width(Length::Fill)
                    .into()
                };
            let alpha = match s.map {
                skins::Pattern::Grid(a, _) | skins::Pattern::Contours(a, _, _) => a,
                _ => 0.,
            };
            options = options
                .push(tints)
                .push(
                    row![
                        knob(self.tr("Gap", "间距"), 6, 26, s.gap as u8, A::Gap),
                        knob(self.tr("Radius", "圆角"), 0, 32, s.radius as u8, A::Radius)
                    ]
                    .spacing(16),
                )
                .push(
                    row![
                        knob(self.tr("Stripe", "色条"), 0, 14, s.strip as u8, A::Strip),
                        knob(
                            self.tr("Texture", "纹理"),
                            0,
                            65,
                            (100. * alpha).round() as u8,
                            A::Texture
                        )
                    ]
                    .spacing(16),
                );
        }
        options = options.push(
            checkbox(self.tr("Reduce motion", "减少动态效果"), self.skins.reduced)
                .font(font_ui(Weight::Normal))
                .text_shaping(iced::widget::text::Shaping::Advanced)
                .style(theme::check(p))
                .size(16)
                .text_size(14)
                .on_toggle(Message::ReduceMotion),
        );
        if !self.skins.warning.is_empty() {
            options = options.push(text(&self.skins.warning).size(12).color(p.danger))
        }
        container(
            column![
                text(self.tr("Appearance", "外观"))
                    .size(16)
                    .font(font_ui(Weight::Bold)),
                options
            ]
            .spacing(10),
        )
        .width(Length::Fill)
        .padding(16)
        .style(theme::card_container(p))
        .into()
    }
    fn language_picker(&self, p: Palette) -> Element<'_, Message> {
        pick_list(
            i18n::Language::ALL,
            Some(self.skins.language),
            Message::Language,
        )
        .font(theme::chinese_font(Weight::Normal))
        .text_shaping(iced::widget::text::Shaping::Advanced)
        .text_size(12)
        .padding(8)
        .width(Length::Fill)
        .style(theme::pick_style(p))
        .into()
    }
    fn picker(&self, p: Palette) -> Element<'_, Message> {
        pick_list(
            self.skins.choices(),
            Some(self.skins.selected.clone()),
            Message::PickSkin,
        )
        .font(font_ui(Weight::Normal))
        .text_shaping(iced::widget::text::Shaping::Advanced)
        .text_size(12)
        .padding(8)
        .width(Length::Fill)
        .style(theme::pick_style(p))
        .into()
    }
    pub fn view_sidebar(&self, p: Palette) -> Element<'_, Message> {
        let s = p.skin;
        let ink = s.map_or(p.text_primary, |s| s.rail_text);
        let dim = s.map_or(p.text_secondary, |s| s.dim);
        let signal = s.map_or(p.primary, |s| s.signal);
        let header = column![
            row![
                container(Space::new(10, 10)).style(theme::status_dot(self.forward_label(p).1)),
                text("Interconn")
                    .font(theme::latin_display())
                    .size(20)
                    .color(ink)
            ]
            .align_y(Alignment::Center)
            .spacing(7),
            row![
                container(Space::new(22, 4)).style(theme::solid(signal)),
                text("N E T W O R K   C L I E N T").size(10).color(dim)
            ]
            .align_y(Alignment::Center)
            .spacing(8)
        ]
        .spacing(9)
        .padding([22, 15]);
        let item =
            |label: &'static str, page: NavPage, badge: Option<String>| -> Element<'_, Message> {
                let active = self.page == page;
                let icon = if active {
                    s.map_or(Color::WHITE, |s| s.current)
                } else {
                    dim
                };
                let (width, color) = s.map_or((0., Color::TRANSPARENT), |s| (s.bar, s.marker));
                let mut r = row![
                    container(Space::new(
                        width.max(2.),
                        s.map_or(0., |s| (42. - 2. * s.nav_radius).max(0.))
                    ))
                    .style(theme::solid(if active && width > 0. {
                        color
                    } else {
                        Color::TRANSPARENT
                    })),
                    text(label).size(14).font(font_ui(if active {
                        Weight::Bold
                    } else {
                        Weight::Medium
                    })),
                    horizontal_space()
                ]
                .height(42)
                .spacing(14)
                .align_y(Alignment::Center);
                if let Some(count) = badge {
                    r = r.push(
                        container(text(count).size(11).color(icon))
                            .padding([2, 5])
                            .style(theme::pill_badge(Color { a: 0.15, ..icon }, icon)),
                    )
                }
                motion::control(p, r)
                    .navigation(active)
                    .width(Length::Fill)
                    .padding(Padding {
                        right: 10.,
                        ..Padding::ZERO
                    })
                    .style(theme::sidebar_nav_btn(p, active))
                    .on_press(Message::Navigate(page))
                    .into()
            };
        let nav = column![
            item(self.tr("Overview", "网络概览"), NavPage::Dashboard, None),
            item(self.tr("Proxies", "代理节点"), NavPage::Proxies, None),
            item(
                self.tr("Connections", "实时连接"),
                NavPage::Traffic,
                (self.traffic.active_connections > 0)
                    .then(|| self.traffic.active_connections.to_string())
            ),
            item(
                self.tr("Activity logs", "活动日志"),
                NavPage::Logs,
                (self.error_count > 0).then(|| self.error_count.to_string())
            ),
            item(
                self.tr("Settings", "设置"),
                NavPage::Settings,
                self.dirty.then(|| "•".into())
            )
        ]
        .spacing(4)
        .padding([0, 10]);
        let footer = column![
            self.picker(p),
            self.language_picker(p),
            motion::control(
                p,
                text(if self.dark_mode {
                    self.tr("Light mode", "浅色模式")
                } else {
                    self.tr("Dark mode", "深色模式")
                })
                .size(12)
            )
            .style(theme::secondary_btn(p))
            .width(Length::Fill)
            .on_press(Message::ToggleDark),
            container(Space::new(Length::Fill, 1)).style(theme::divider_line(p)),
            text(if self.service_mode {
                self.tr("Windows Service", "Windows 服务")
            } else {
                self.tr("Portable mode", "便携模式")
            })
            .size(12)
            .color(ink),
            text(if self.device_name.is_empty() {
                self.tr("Not connected", "未连接").into()
            } else {
                truncate_display(&self.device_name, 22)
            })
            .size(11)
            .color(dim)
        ]
        .spacing(7)
        .padding([15, 13]);
        let pane = column![header, nav, Space::with_height(Length::Fill), footer]
            .width(Length::Fill)
            .height(Length::Fill);
        container(stack![art::ground(p, true), pane])
            .width(s.map_or(196., |s| s.rail))
            .height(Length::Fill)
            .style(theme::sidebar_container(p))
            .into()
    }
    pub fn header(&self, p: Palette) -> Element<'_, Message> {
        let label = match self.page {
            NavPage::Dashboard => self.tr("Overview", "网络概览"),
            NavPage::Proxies => self.tr("Proxies", "代理节点"),
            NavPage::Traffic => self.tr("Connections", "实时连接"),
            NavPage::Logs => self.tr("Activity logs", "活动日志"),
            NavPage::Settings => self.tr("Settings", "设置"),
        };
        let signal = p.skin.map_or(p.primary, |s| s.signal);
        let number = match self.page {
            NavPage::Dashboard => "01",
            NavPage::Proxies => "02",
            NavPage::Traffic => "03",
            NavPage::Logs => "04",
            NavPage::Settings => "05",
        };
        let mut r = row![
            column![
                row![
                    container(Space::new(7, 4)).style(theme::solid(Color::from_rgb8(228, 67, 42))),
                    container(Space::new(26, 4)).style(theme::solid(signal)),
                    text(number)
                        .size(11)
                        .font(theme::latin(Weight::Bold))
                        .color(p.text_secondary)
                ]
                .spacing(5)
                .align_y(Alignment::Center),
                text(label)
                    .font(theme::display())
                    .size(p.skin.map_or(24., |s| s.title))
            ]
            .spacing(1),
            horizontal_space()
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        if (self.forward_running || self.wg_running)
            && !matches!(
                self.forward_state,
                ForwardState::Checking | ForwardState::Unknown
            )
        {
            let route = if self.forward_running {
                self.once
            } else {
                Reload::Legacy
            };
            let label = if self.reload_busy() {
                self.tr("Reloading…", "正在重载…")
            } else if route == Reload::Legacy {
                self.tr("Reload WG", "重载 WireGuard")
            } else if self.service_mode {
                self.tr("Reload Forward", "重载 Forward")
            } else {
                self.tr("Reload config", "重新加载配置")
            };
            if self.forward_running {
                let paths = [
                    self.tr("Via current rules", "按当前规则"),
                    self.tr("Direct uplink", "直连上行网络"),
                ];
                let direct = paths[1];
                r = r.push(
                    pick_list(
                        paths,
                        Some(paths[usize::from(route == Reload::Direct)]),
                        move |v| {
                            Message::RouteOnce(if v == direct {
                                Reload::Direct
                            } else {
                                Reload::Current
                            })
                        },
                    )
                    .font(font_ui(Weight::Normal))
                    .padding([11, 14])
                    .text_size(14)
                    .text_shaping(iced::widget::text::Shaping::Advanced)
                    .style(theme::pick_style(p)),
                );
            }
            let mut b = motion::control(
                p,
                text(label)
                    .size(14)
                    .font(font_ui(Weight::Bold))
                    .center()
                    .width(Length::Fill),
            )
            .width(160)
            .marked()
            .style(theme::primary_btn(p))
            .padding([12, 16]);
            if !self.reload_busy() && self.busy_label.is_none() {
                b = b.on_press(Message::ReloadConfig(route))
            }
            r = if self.reload_busy() && !self.is_sending() {
                r.push(motion::notice(
                    p,
                    0,
                    Verdict::Pending,
                    false,
                    p.info_log,
                    b.into(),
                ))
            } else {
                r.push(b)
            };
        }
        r.into()
    }
    pub fn tunnel_line(&self, p: Palette) -> Element<'_, Message> {
        let state = if matches!(
            self.forward_state,
            ForwardState::Unknown | ForwardState::Checking
        ) && self.tunnel != Tunnel::NotApplicable
        {
            Tunnel::Unknown
        } else {
            self.tunnel
        };
        let (i, label, reason) = match state {
            Tunnel::NotApplicable => (
                0,
                self.tr("Not applicable", "不适用"),
                self.tr("No tunnel assigned to this device", "此设备未分配隧道")
                    .to_owned(),
            ),
            Tunnel::Blocked => (
                1,
                self.tr("Unavailable", "不可用"),
                self.tr(
                    "Adapter or service unavailable · check diagnostics",
                    "网卡或服务不可用，请查看诊断",
                )
                .into(),
            ),
            Tunnel::Stopped => (
                2,
                self.tr("Stopped", "已停止"),
                self.tr("Configured but not running", "已配置，但尚未启动")
                    .into(),
            ),
            Tunnel::Running => (
                3,
                self.tr("Running", "运行中"),
                self.tr("Waiting for configuration status", "等待配置状态")
                    .into(),
            ),
            Tunnel::Unknown => (
                4,
                self.tr("Unconfirmed", "未确认"),
                self.tr("Waiting for status", "正在获取状态").into(),
            ),
        };
        let color = p.skin.map_or(
            [
                p.text_muted,
                p.warning,
                p.text_secondary,
                p.success,
                p.primary,
            ][i],
            |s| s.status[i],
        );
        let mut r = row![
            text("WireGuard").size(13).font(theme::latin(Weight::Bold)),
            theme::badge(label, color),
            text(reason)
                .size(13)
                .color(p.text_secondary)
                .width(Length::Fill)
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        if state == Tunnel::Blocked {
            r = r.push(
                motion::control(p, text(self.tr("Troubleshoot", "排查问题")).size(12))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::Navigate(NavPage::Settings)),
            );
        }
        r.into()
    }
    pub fn conflict(&self, p: Palette, notice: &str) -> Element<'_, Message> {
        let confirmed = notice.contains("Recorded running broker:");
        let title = if confirmed {
            self.tr("Interconn is already running", "Interconn 已在运行")
        } else {
            self.tr("Portable folder unavailable", "便携目录不可用")
        };
        let copy = if confirmed {
            self.tr("Use the original Interconn window. This copy has not started another service. To switch, exit the original and check again.","请使用原窗口。当前副本没有启动第二个服务。如需切换，请先退出原程序，再重新检查。")
        } else {
            self.tr("The folder lock is unavailable. Check for another running window and verify write access. Do not delete the lock file.","无法取得目录锁。请检查是否有其他窗口正在运行，并确认目录可写。请勿删除锁文件。")
        };
        let mut check = motion::control(p, text(self.tr("Check again", "重新检查")))
            .primary()
            .style(theme::primary_btn(p));
        if self.status_started.is_none() && self.busy_label.is_none() {
            check = check.on_press(Message::CheckLock)
        }
        let mut content = column![
            text(title).size(23).font(font_ui(Weight::Bold)),
            text(copy).size(15),
            row![
                motion::control(p, text(self.tr("Switch to original", "切回原窗口")))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::FocusOther),
                check,
                motion::control(p, text(self.tr("Details", "查看详情")))
                    .style(theme::secondary_btn(p))
                    .on_press(Message::ToggleDetails)
            ]
            .spacing(9)
        ]
        .spacing(16);
        if self.details_open {
            content = content.push(text(notice.to_owned()).size(12).color(p.text_secondary))
        }
        if let Some(t) = &self.lock_hint {
            content = content.push(text(t).size(13).color(p.warning))
        }
        let panel = container(content)
            .padding(28)
            .max_width(580)
            .style(theme::card_container(p));
        container(stack![
            art::ground(p, false),
            container(panel)
                .center_x(Length::Fill)
                .center_y(Length::Fill)
        ])
        .style(theme::canvas_container(p))
        .into()
    }
    pub fn expire_receipt(&mut self) {
        if let Some(r) = &mut self.receipt {
            r.expire()
        }
    }
    pub fn can_send(&self) -> bool {
        !self.reload_busy()
            && self.busy_label.is_none()
            && self.lock_notice.is_none()
            && (self.forward_running || self.wg_running)
            && !matches!(
                self.forward_state,
                ForwardState::Unknown | ForwardState::Checking
            )
    }
    pub fn is_sending(&self) -> bool {
        self.receipt
            .as_ref()
            .is_some_and(|r| r.verdict() == Verdict::Pending)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Forward,
    WireGuard,
}

fn recent_result(receipt: Option<&model::Receipt>, role: Role, latest: u64) -> Option<Verdict> {
    let receipt = receipt.filter(|r| r.route.is_some() && r.time >= latest)?;
    let slot = match role {
        Role::Forward => 0,
        Role::WireGuard => 1,
    };
    receipt.roles[slot].as_ref().map(|r| r.verdict)
}

pub(super) fn refresh_line(
    p: Palette,
    r: &RefreshState,
    receipt: Option<&model::Receipt>,
    role: Role,
) -> Element<'static, Message> {
    let color = match r.outcome.as_str() {
        _ if r.in_progress => p.info_log,
        "offline_fallback" | "restart_required" => p.warning,
        "failed" => p.danger,
        "applied" | "unchanged" => p.success,
        _ => p.text_secondary,
    };
    let (label, color) = match recent_result(receipt, role, r.last_attempt_ms) {
        Some(Verdict::Pending) => (i18n::pick(p.zh, "Reloading…", "正在重载…"), p.info_log),
        Some(Verdict::Failed) => (i18n::pick(p.zh, "Reload failed", "重载失败"), p.danger),
        Some(Verdict::Unknown) => (i18n::pick(p.zh, "Not confirmed", "未确认"), p.warning),
        Some(Verdict::Restart) => (i18n::pick(p.zh, "Restart needed", "需要重启"), p.warning),
        Some(Verdict::Applied) => (i18n::pick(p.zh, "Updated", "已更新"), p.success),
        Some(Verdict::Unchanged) => (i18n::pick(p.zh, "Unchanged", "无变化"), p.success),
        _ => (
            if p.zh {
                outcome_zh(r)
            } else {
                r.outcome_label()
            },
            color,
        ),
    };
    let revision = if r.revision.is_empty() {
        i18n::pick(p.zh, "Not reported", "未上报").to_owned()
    } else {
        truncate_display(&r.revision, 14)
    };
    let line = row![
        text(i18n::pick(p.zh, "Active", "生效版本"))
            .size(13)
            .color(p.text_secondary),
        text(revision).size(13).font(font_ui(Weight::Semibold)),
        horizontal_space(),
        text(label)
            .color(color)
            .size(13)
            .font(font_ui(Weight::Semibold))
    ]
    .align_y(Alignment::Center)
    .spacing(6);
    iced::widget::tooltip(
        line,
        text(if p.zh {
            localized_summary(r)
        } else {
            r.summary()
        })
        .size(13),
        iced::widget::tooltip::Position::Bottom,
    )
    .style(theme::card_container(p))
    .padding(9)
    .gap(5)
    .snap_within_viewport(true)
    .into()
}

fn localized_summary(r: &RefreshState) -> String {
    let route = |key: &str| match RefreshRouteChoice::from_key(key) {
        RefreshRouteChoice::Uplink => "直连上行网络",
        RefreshRouteChoice::System => "系统策略",
        RefreshRouteChoice::Current => "按当前规则",
        RefreshRouteChoice::CurrentThenDirect => "当前规则 → 直连",
    };
    let mut parts = Vec::new();
    if !r.revision.is_empty() {
        parts.push(format!("版本 {}", r.revision));
    }
    parts.push(outcome_zh(r).to_owned());
    if let Some(last) = r.last_route.as_deref().filter(|last| *last != r.route) {
        parts.push(format!("上次：{}", route(last)));
    }
    parts.push(route(&r.route).to_owned());
    parts.push(format_interval_short(r.interval_secs));
    let ts = if r.last_attempt_ms > 0 {
        r.last_attempt_ms
    } else {
        r.last_applied_ms
    };
    if ts > 0 {
        let time = model::format_utc_hms_from_ms(ts);
        parts.push(format!("{} UTC", time.split('.').next().unwrap_or(&time)));
    }
    parts.join(" · ")
}

#[test]
fn role_card_uses_current_result_not_previous_poll() {
    let mut receipt = model::Receipt::begin(Reload::Current, 200, true, true);
    receipt.observe(&json!({"wg_refresh":{"manual":{"trigger":"current","last_attempt_ms":210,"outcome":"failed"}}}));
    assert_eq!(
        recent_result(Some(&receipt), Role::WireGuard, 100),
        Some(Verdict::Failed)
    );
    assert_eq!(
        recent_result(Some(&receipt), Role::Forward, 100),
        Some(Verdict::Pending)
    );
    assert_eq!(recent_result(Some(&receipt), Role::WireGuard, 220), None);
}

fn outcome_zh(r: &RefreshState) -> &'static str {
    match r.outcome_label() {
        "Reloading…" => "正在重载…",
        "Updated" => "已更新",
        "Up to date" => "已是最新",
        "Offline cache" => "离线缓存",
        "Restart needed" => "需要重启",
        "Refresh failed" => "刷新失败",
        _ => "就绪",
    }
}
