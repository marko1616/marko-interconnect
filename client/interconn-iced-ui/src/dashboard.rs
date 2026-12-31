//! Dashboard only presents a source; profile authorization and cache validation
//! stay in the broker. The menu never performs I/O or writes network settings.
use super::*;
use iced::widget::column;
use model::Tunnel;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Sources {
    LatestOnly,
    Selectable(Launch),
}
impl Sources {
    fn for_target(cached: bool, draft: bool, choice: Option<Launch>) -> Self {
        if cached || draft {
            Self::Selectable(choice.unwrap_or(if cached {
                Launch::Cached
            } else {
                Launch::Latest
            }))
        } else {
            Self::LatestOnly
        }
    }
    fn selected(self) -> Launch {
        match self {
            Self::LatestOnly => Launch::Latest,
            Self::Selectable(value) => value,
        }
    }
}

#[derive(Clone, Copy)]
struct Metrics {
    pad: f32,
    action: f32,
    title: f32,
    top: f32,
    bottom: f32,
    gap: f32,
}
impl Metrics {
    fn for_width(width: f32) -> Self {
        if width < 368. {
            Self {
                pad: 14.,
                action: 75.,
                title: 18.,
                top: 82.,
                bottom: 49.,
                gap: 6.,
            }
        } else {
            Self {
                pad: 21.,
                action: 94.,
                title: 21.,
                top: 86.,
                bottom: 54.,
                gap: 10.,
            }
        }
    }
}

struct Component<'a> {
    name: &'static str,
    status: &'static str,
    color: Color,
    subtitle: &'static str,
    action: Element<'a, Message>,
    footer: Element<'a, Message>,
}

impl<'a> Component<'a> {
    fn card(self, p: Palette, m: Metrics) -> Element<'a, Message> {
        let title = row![
            text(self.name)
                .size(m.title)
                .font(theme::latin(Weight::Bold)),
            theme::badge(self.status, self.color)
        ]
        .spacing(m.gap)
        .align_y(Alignment::Center)
        .wrap();
        let heading = column![title, text(self.subtitle).size(14).color(p.text_secondary)]
            .spacing(4)
            .width(Length::Fill);
        let top = row![heading, self.action]
            .spacing(6)
            .align_y(Alignment::Center);
        container(column![
            container(top).center_y(m.top).width(Length::Fill),
            container(Space::new(Length::Fill, 1)).style(theme::divider_line(p)),
            container(self.footer)
                .center_y(m.bottom)
                .width(Length::Fill)
        ])
        .padding([1., m.pad])
        .width(Length::Fill)
        .style(theme::card_container(p))
        .into()
    }
}

impl InterconnApp {
    fn sources(&self) -> Sources {
        let different_profile = self.dirty && self.selected_profile != self.reported_profile;
        Sources::for_target(
            self.cache_saved_ms.is_some() && !different_profile,
            different_profile,
            self.launch_choice,
        )
    }

    fn can_choose_start(&self) -> bool {
        self.installed
            && !self.connected_preview
            && !self.editing_credentials
            && !self.forward_running
            && self.busy_label.is_none()
            && self.lock_notice.is_none()
            && !matches!(
                self.forward_state,
                ForwardState::Unknown | ForwardState::Checking
            )
    }

    pub(super) fn choose_source(&mut self, source: Launch) {
        if self.can_choose_start() && matches!(self.sources(), Sources::Selectable(_)) {
            self.launch_choice = Some(source);
        }
    }

    pub(super) fn start_selected(&mut self, selected: Launch) -> Task<Message> {
        // Reject a stale click if a new status invalidated the user's source.
        if !self.can_choose_start() {
            return Task::none();
        }
        if self.sources().selected() != selected {
            self.banner = Some((
                BannerKind::Warning,
                self.tr("Source changed", "启动来源已变化").into(),
                self.tr(
                    "Check the source and start again.",
                    "请确认配置来源后重新启动。",
                )
                .into(),
            ));
            return Task::none();
        }
        self.update(Message::StartPrimary(selected))
    }

    fn cache_summary(&self) -> String {
        if self.dirty && self.selected_profile != self.reported_profile {
            return self.tr("Check at start", "启动时检查缓存").into();
        }
        let Some(saved) = self.cache_saved_ms else {
            return self.tr("No cache", "暂无缓存").into();
        };
        let now = now_epoch_ms();
        if !self.zh() {
            return cache_age(Some(saved), now);
        }
        match now.saturating_sub(saved) / 60_000 {
            0 => "刚刚缓存".into(),
            n if n < 60 => format!("缓存于 {n} 分钟前"),
            n if n < 1440 => format!("缓存于 {} 小时前", n / 60),
            n => format!("缓存于 {} 天前", n / 1440),
        }
    }

    fn source_footer(&self, p: Palette, m: Metrics) -> Element<'_, Message> {
        let sources = self.sources();
        let source: Element<'_, Message> =
            if matches!(sources, Sources::Selectable(_)) && self.can_choose_start() {
                source_menu::picker(
                    p,
                    sources.selected(),
                    if m.action < 90. { 82. } else { 92. },
                )
            } else {
                text(match sources.selected() {
                    Launch::Latest => self.tr("Latest", "最新"),
                    Launch::Cached => self.tr("Cached", "缓存"),
                })
                .size(13)
                .font(font_ui(Weight::Bold))
                .into()
            };
        row![
            text(self.cache_summary())
                .size(13)
                .color(p.text_secondary)
                .width(Length::Fill),
            text(self.tr("Source", "来源"))
                .size(13)
                .color(p.text_secondary),
            source
        ]
        .align_y(Alignment::Center)
        .spacing(m.gap)
        .into()
    }

    fn action(
        &self,
        p: Palette,
        m: Metrics,
        label: &'static str,
        primary: bool,
        msg: Message,
    ) -> Element<'static, Message> {
        let b = motion::control(
            p,
            text(label)
                .font(font_ui(Weight::Bold))
                .size(15)
                .center()
                .width(Length::Fill)
                .height(Length::Fill),
        )
        .padding(0)
        .width(m.action)
        .height(38)
        .on_press_maybe(self.busy_label.is_none().then_some(msg));
        if primary {
            b.primary().style(theme::primary_btn(p)).into()
        } else {
            b.style(theme::secondary_btn(p)).into()
        }
    }

    fn forward_card(&self, p: Palette, m: Metrics, uncertain: bool) -> Element<'_, Message> {
        let (subtitle, color) = self.forward_label(p);
        let (status, action): (_, Element<'_, Message>) = if uncertain {
            (
                self.tr("Unconfirmed", "待确认"),
                motion::control(
                    p,
                    text(self.tr("Stop all", "全部停止"))
                        .font(font_ui(Weight::Bold))
                        .size(14)
                        .width(Length::Fill)
                        .height(Length::Fill)
                        .center(),
                )
                .width(m.action)
                .height(38)
                .padding(0)
                .style(theme::danger_btn(p, false))
                .on_press_maybe(self.busy_label.is_none().then_some(Message::StopAll))
                .into(),
            )
        } else if self.forward_running {
            (
                self.tr("Running", "运行中"),
                self.action(
                    p,
                    m,
                    self.tr("Stop", "停止"),
                    false,
                    Message::StopForwardKeepWg,
                ),
            )
        } else {
            (
                self.tr("Stopped", "已停止"),
                self.action(
                    p,
                    m,
                    self.tr("Start", "启动"),
                    true,
                    Message::StartSelected(self.sources().selected()),
                ),
            )
        };
        let footer = if uncertain {
            text(self.tr("Waiting for status", "正在获取状态"))
                .size(13)
                .color(p.text_secondary)
                .into()
        } else if self.forward_running {
            self.config_line(p, self.forward_refresh.as_ref(), shell::Role::Forward)
        } else {
            self.source_footer(p, m)
        };
        Component {
            name: "Forward",
            status,
            color: if self.forward_state == ForwardState::Stopped {
                p.text_secondary
            } else {
                color
            },
            subtitle: if self.forward_state == ForwardState::Stopped {
                self.tr("Local proxy + TUN", "本地代理与系统接管")
            } else {
                subtitle
            },
            action,
            footer,
        }
        .card(p, m)
    }

    fn config_line<'a>(
        &'a self,
        p: Palette,
        refresh: Option<&'a RefreshState>,
        role: shell::Role,
    ) -> Element<'a, Message> {
        match refresh {
            Some(r) => shell::refresh_line(p, r, self.receipt.as_ref(), role),
            None => text(self.tr("Waiting for configuration status", "等待配置状态"))
                .size(13)
                .color(p.text_secondary)
                .into(),
        }
    }

    fn tunnel_card(&self, p: Palette, m: Metrics) -> Element<'_, Message> {
        let running = self.tunnel == Tunnel::Running;
        let (status, color, footer): (_, _, Element<'_, Message>) = if running {
            (
                self.tr("Running", "运行中"),
                p.skin.map_or(p.success, |s| s.status[3]),
                self.config_line(p, self.wg_refresh.as_ref(), shell::Role::WireGuard),
            )
        } else {
            (
                self.tr("Stopped", "已停止"),
                p.text_secondary,
                row![
                    text(self.tr("Tunnel profile", "隧道配置"))
                        .size(13)
                        .color(p.text_secondary),
                    horizontal_space(),
                    text(self.tr("Configured", "已配置"))
                        .size(13)
                        .font(font_ui(Weight::Semibold))
                ]
                .align_y(Alignment::Center)
                .into(),
            )
        };
        let label = if running {
            self.tr("Stop", "停止")
        } else {
            self.tr("Start", "启动")
        };
        Component {
            name: "WireGuard",
            status,
            color,
            subtitle: self.tr("Private tunnel", "内网隧道"),
            action: self.action(p, m, label, false, Message::ToggleWg),
            footer,
        }
        .card(p, m)
    }

    pub(super) fn component_cards(
        &self,
        p: Palette,
        gap: f32,
        dual: bool,
        uncertain: bool,
        width: f32,
    ) -> Element<'_, Message> {
        let m = Metrics::for_width(if dual { (width - gap) * 0.5 } else { width });
        let forward = self.forward_card(p, m, uncertain);
        if dual {
            row![forward, self.tunnel_card(p, m)].spacing(gap).into()
        } else {
            forward
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stopped() -> InterconnApp {
        let root = std::env::temp_dir().join("interconn-source-test");
        let (mut app, _) = InterconnApp::boot(root.join("test.exe"));
        app.busy_label = None;
        app.apply_status(&sample());
        app
    }
    fn sample() -> Value {
        json!({"forward":"Stopped","wg":"Stopped","wg_configured":true,
               "preferences":{"profile":"blacklist-full"},"cache_saved_ms":10})
    }

    #[test]
    fn default_source_follows_evidence_without_making_edits() {
        let mut app = stopped();
        assert_eq!(app.sources(), Sources::Selectable(Launch::Cached));
        let _ = app.update(Message::ChooseSource(Launch::Latest));
        app.skins.set_language(i18n::Language::Chinese);
        app.apply_status(&sample());
        assert_eq!(app.sources().selected(), Launch::Latest);
        assert!(!app.dirty && app.busy_label.is_none() && app.resume_after_configure.is_none());
        let mut running = sample();
        running["forward"] = json!("Running");
        app.apply_status(&running);
        assert!(!app.can_choose_start());
        app.apply_status(&sample());
        assert_eq!(app.sources().selected(), Launch::Cached);
    }

    #[test]
    fn no_cache_cannot_dispatch_a_stale_cached_click() {
        let mut app = stopped();
        let mut empty = sample();
        empty["cache_saved_ms"] = Value::Null;
        app.apply_status(&empty);
        app.choose_source(Launch::Cached);
        assert_eq!(app.sources(), Sources::LatestOnly);
        let _ = app.start_selected(Launch::Cached);
        assert!(app.busy_label.is_none());
        assert!(matches!(app.banner, Some((BannerKind::Warning, _, _))));
    }

    #[test]
    fn draft_does_not_borrow_another_profiles_cache() {
        let mut app = stopped();
        app.selected_profile = "global-full".into();
        app.dirty = true;
        assert_eq!(app.cache_summary(), "Check at start");
        assert_eq!(app.sources().selected(), Launch::Latest);
        app.choose_source(Launch::Cached);
        app.apply_status(&sample());
        assert_eq!(app.sources().selected(), Launch::Cached);
        assert_eq!(app.cache_summary(), "Check at start");
    }

    #[test]
    fn busy_and_unknown_states_reject_start_and_source_changes() {
        let mut app = stopped();
        app.busy_label = Some("Starting".into());
        app.choose_source(Launch::Latest);
        let _ = app.start_selected(Launch::Cached);
        assert_eq!(app.busy_label.as_deref(), Some("Starting"));
        assert_eq!(app.launch_choice, None);
        app.busy_label = None;
        app.forward_state = ForwardState::Unknown;
        app.choose_source(Launch::Latest);
        let _ = app.start_selected(Launch::Cached);
        assert!(app.busy_label.is_none() && app.launch_choice.is_none());
    }
}
