use super::*;
use iced::widget::column;
use iced::widget::text::Shaping;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Tab {
    #[default]
    Network,
    Proxy,
    Runtime,
    Debug,
}

impl Tab {
    const ALL: [Self; 4] = [Self::Network, Self::Proxy, Self::Runtime, Self::Debug];

    fn visible(self, service: bool) -> bool {
        self != Self::Debug || !service
    }
}

// Carry the actual value through the picker: labels need not be unique and
// switching language must never change an adapter, route or renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Choice<T>(T, String);

impl<T> std::fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}

fn select<T: Clone + Eq + 'static>(
    p: Palette,
    options: impl IntoIterator<Item = T>,
    selected: Option<T>,
    label: impl Fn(&T) -> String,
    choose: fn(T) -> Message,
    placeholder: &'static str,
) -> Element<'static, Message> {
    let option = |value| {
        let description = label(&value);
        Choice(value, description)
    };
    pick_list(
        options.into_iter().map(&option).collect::<Vec<_>>(),
        selected.map(option),
        move |Choice(value, _)| choose(value),
    )
    .placeholder(placeholder)
    .font(font_ui(Weight::Normal))
    .text_shaping(Shaping::Advanced)
    .text_size(14)
    .width(Length::Fill)
    .padding(8)
    .style(theme::pick_style(p))
    .into()
}

fn field<'a>(
    p: Palette,
    label: &'static str,
    control: impl Into<Element<'a, Message>>,
) -> Column<'a, Message> {
    let control: Element<'a, Message> = control.into();
    column![
        text(label)
            .size(13)
            .font(font_ui(Weight::Medium))
            .color(p.text_secondary),
        control
    ]
    .spacing(5)
    .width(Length::Fill)
}

fn card<'a>(
    p: Palette,
    title: &'static str,
    body: impl Into<Element<'a, Message>>,
) -> Element<'a, Message> {
    let body: Element<'a, Message> = body.into();
    container(column![text(title).size(16).font(font_ui(Weight::Bold)), body].spacing(12))
        .width(Length::Fill)
        .padding(16)
        .style(theme::card_container(p))
        .into()
}

fn action(p: Palette, label: &'static str, message: Message) -> motion::Control<'static> {
    motion::control(p, text(label).size(13).font(font_ui(Weight::Semibold)))
        .padding([7, 12])
        .style(theme::secondary_btn(p))
        .on_press(message)
}

impl InterconnApp {
    fn can_change_tab(&self) -> bool {
        self.page == NavPage::Settings
            && self.pending_confirm.is_none()
            && self.lock_notice.is_none()
            && !self.closing
            && !self.switching_mode
    }

    pub(super) fn settings_shortcuts(&self) -> Subscription<Message> {
        if !self.can_change_tab() {
            return Subscription::none();
        }
        iced::keyboard::on_key_press(|key, mods| {
            if mods != iced::keyboard::Modifiers::ALT {
                return None;
            }
            let iced::keyboard::Key::Character(ch) = key else {
                return None;
            };
            match ch.as_str() {
                "1" => Some(Message::SettingsTab(Tab::Network)),
                "2" => Some(Message::SettingsTab(Tab::Proxy)),
                "3" => Some(Message::SettingsTab(Tab::Runtime)),
                "4" => Some(Message::SettingsTab(Tab::Debug)),
                _ => None,
            }
        })
    }

    pub(super) fn open_settings_tab(&mut self, tab: Tab) -> Task<Message> {
        if !self.can_change_tab() || !tab.visible(self.service_mode) || self.settings_tab == tab {
            return Task::none();
        }
        // Only the scroll position is reset. The form draft lives in the app.
        self.settings_tab = tab;
        scrollable::snap_to(
            scrollable::Id::new("settings-body"),
            scrollable::RelativeOffset::START,
        )
    }

    pub(super) fn view_settings(&self, p: Palette) -> Element<'_, Message> {
        let current = if self.settings_tab.visible(self.service_mode) {
            self.settings_tab
        } else {
            Tab::Network
        };
        let mut tabs = Row::new().spacing(2).width(Length::Fill);
        for tab in Tab::ALL
            .into_iter()
            .filter(|tab| tab.visible(self.service_mode))
        {
            let label = match tab {
                Tab::Network => self.tr("Network & reload", "路由与刷新"),
                Tab::Proxy => self.tr("Local proxy", "本地代理"),
                Tab::Runtime => self.tr("Runtime & theme", "运行与外观"),
                Tab::Debug => self.tr("Debug & recovery", "调试与恢复"),
            };
            let active = tab == current;
            let caption = text(label)
                .size(13)
                .font(font_ui(if active { Weight::Bold } else { Weight::Medium }))
                .align_x(iced::alignment::Horizontal::Center)
                .width(Length::Fill);
            tabs = tabs.push(
                motion::control(p, caption)
                    .navigation(active)
                    .width(Length::FillPortion(if tab == Tab::Proxy { 3 } else { 4 }))
                    .padding([9, 4])
                    .style(move |theme, status| {
                        let mut style = theme::filter_pill_btn(p, active)(theme, status);
                        style.border.width = 0.;
                        style.border.radius = p.skin.map_or(6., |s| s.radius).into();
                        if active && p.skin.is_some() {
                            style.background = Some(p.text_primary.into());
                            style.text_color = p.card_bg;
                        }
                        style
                    })
                    .on_press(Message::SettingsTab(tab)),
            );
        }
        let content = match current {
            Tab::Network => self.network_settings(p),
            Tab::Proxy => self.proxy_settings(p),
            Tab::Runtime => self.runtime_settings(p),
            Tab::Debug => self.debug_settings(p),
        };
        column![
            container(tabs)
                .padding(4)
                .width(Length::Fill)
                .style(theme::card_container(p)),
            scrollable(
                content
                    .spacing(p.skin.map_or(14., |s| s.gap))
                    .width(Length::Fill)
                    .padding(Padding {
                        bottom: 16.,
                        ..Padding::ZERO
                    })
            )
            .id(scrollable::Id::new("settings-body"))
            .height(Length::Fill)
            .direction(theme::overlay_v_direction())
            .style(theme::overlay_scrollable(p))
        ]
        .spacing(12)
        .height(Length::Fill)
        .into()
    }

    fn network_settings(&self, p: Palette) -> Column<'_, Message> {
        let adapter = select(
            p,
            self.candidates.iter().cloned(),
            self.selected_uplink.clone(),
            |u| {
                if !self.zh() {
                    return u.display_label();
                }
                let family = match (u.ipv4, u.ipv6) {
                    (true, true) => "IPv4 + IPv6",
                    (true, false) => "IPv4",
                    (false, true) => "IPv6",
                    _ => "无路由",
                };
                if !u.carriers.is_empty() {
                    format!("{}（{} · 经由 {}）", u.name, family, u.carriers.join("、"))
                } else if u.manual {
                    format!("{}（{} · 手动）", u.name, family)
                } else {
                    format!("{}（{}）", u.name, family)
                }
            },
            Message::UplinkSelected,
            self.tr("Select uplink…", "选择上行网卡…"),
        );
        let routing = card(p, self.tr("Routing and uplink", "路由与上行网卡"), column![
            row![
                field(p, self.tr("Profile", "规则配置"),
                    pick_list(self.available_profiles.clone(), Some(self.selected_profile.clone()), Message::ProfileSelected)
                    .text_shaping(Shaping::Advanced).text_size(14).width(Length::Fill).padding(8).style(theme::pick_style(p))
                ).width(Length::FillPortion(2)),
                field(p, self.tr("Uplink adapter", "上行网卡"), adapter).width(Length::FillPortion(3))
            ].spacing(14),
            checkbox(self.tr("Enable TUN system capture", "启用 TUN 系统接管"), self.tun_capture)
                .style(theme::check(p)).text_shaping(Shaping::Advanced).on_toggle(Message::TunToggled).size(16).text_size(14),
            text(self.tr("Wintun requires administrator approval. Local HTTP / SOCKS5 remains available with TUN on or off.", "Wintun 需要管理员确认。无论是否开启 TUN，本地 HTTP / SOCKS5 代理都可使用。"))
                .size(13).color(p.text_secondary),
            row![
                action(p, self.tr("Rescan", "重新扫描"), Message::RescanUplinks),
                action(p, self.tr("Elevated check", "管理员检查"), Message::ElevatedCheck)
            ].spacing(8)
        ].spacing(10));

        use RefreshRouteChoice as Route;
        let route = select(
            p,
            Route::ALL,
            Some(self.refresh_route),
            |r| {
                match r {
                    Route::Current => self.tr("Current rules", "按当前规则"),
                    Route::CurrentThenDirect => {
                        self.tr("Current → Direct on node failure", "节点连接失败后直连")
                    }
                    Route::Uplink => self.tr("Direct uplink", "直连上行网卡"),
                    Route::System => self.tr("Windows routing", "Windows 系统路由"),
                }
                .to_owned()
            },
            Message::RefreshRouteSelected,
            "",
        );
        let hint = match self.refresh_route {
            Route::Uplink => self.tr(
                "Use Forward’s direct outbound on the selected adapter, bypassing TUN and FakeIP.",
                "通过 Forward 绑定的上行网卡直连，绕过 TUN 和 FakeIP。",
            ),
            Route::System => self.tr(
                "Let Windows route the request. This may bypass your policy when TUN is off.",
                "由 Windows 决定路由。关闭 TUN 时，可能不经过当前规则。",
            ),
            Route::Current => self.tr(
                "Follow Forward rules even when TUN is off. Reject stays blocked.",
                "即使关闭 TUN，也沿用 Forward 的当前规则，拒绝策略仍会生效。",
            ),
            Route::CurrentThenDirect => self.tr(
                "Retry directly only on node connection failure. Never overrides Reject.",
                "仅在所选节点连接失败时直连重试，不绕过拒绝规则。",
            ),
        };
        let parsed = validate_refresh_interval_input(&self.refresh_interval).ok();
        let mut presets = Row::new().spacing(6);
        for (secs, en) in REFRESH_INTERVAL_PRESETS {
            let zh = match secs {
                0 => "关闭",
                30 => "30 秒",
                60 => "60 秒",
                300 => "5 分钟",
                900 => "15 分钟",
                3600 => "1 小时",
                _ => en,
            };
            let active = parsed == Some(secs);
            presets = presets.push(
                motion::control(p, text(self.tr(en, zh)).size(12))
                    .navigation(active)
                    .padding([5, 10])
                    .style(theme::filter_pill_btn(p, active))
                    .on_press(Message::RefreshIntervalPreset(secs)),
            );
        }
        let refresh = card(p, self.tr("Automatic refresh", "自动刷新"), column![
            text(self.tr("Independent of the one-time download route in the header.", "与顶部单次重载的下载方式互不影响。")).size(13).color(p.text_secondary),
            field(p, self.tr("Automatic route", "自动下载方式"), route),
            text(hint).size(13).color(p.text_secondary),
            row![
                field(p, self.tr("Interval (seconds)", "刷新间隔（秒）"), text_input("60", &self.refresh_interval)
                    .on_input(Message::RefreshIntervalChanged).padding(8).size(14).style(theme::input_style(p))),
                field(p, self.tr("Retry delay (seconds)", "失败重试（秒）"), text_input("0", &self.refresh_retry)
                    .on_input(Message::RefreshRetryChanged).padding(8).size(14).style(theme::input_style(p)))
            ].spacing(14),
            presets,
            checkbox(self.tr("Check after a cached start", "从缓存启动后在后台刷新"), self.refresh_after_cached)
                .style(theme::check(p)).text_shaping(Shaping::Advanced).on_toggle(Message::RefreshAfterCached).size(16).text_size(14),
            text(self.tr("Interval 0 disables all automatic checks. Retry 0 uses the normal interval. Otherwise use 10–86400 seconds.", "刷新间隔为 0 时关闭全部自动检查；失败重试为 0 时使用常规刷新间隔。非零范围为 10–86400 秒。"))
                .size(13).color(p.text_secondary),
        ].spacing(10));
        column![routing, refresh]
    }

    fn proxy_settings(&self, p: Palette) -> Column<'_, Message> {
        let mut auth = checkbox(
            self.tr("Require authentication", "要求代理认证"),
            self.auth_required,
        )
        .style(theme::check(p))
        .text_shaping(Shaping::Advanced)
        .size(16)
        .text_size(14);
        if !self.allow_lan || !self.auth_required {
            auth = auth.on_toggle(Message::AuthReqToggled);
        }
        let proxy = card(p, self.tr("Local HTTP / SOCKS5 proxy", "本地 HTTP / SOCKS5 代理"), column![
            text(self.tr("Available while Forward runs, including with TUN active. LAN sharing requires authentication.", "Forward 运行时始终可用，可同时启用 TUN。共享到局域网必须开启认证。")).size(13).color(p.text_secondary),
            row![
                field(p, self.tr("Listen IPv4", "监听 IPv4"), text_input("127.0.0.1", &self.listen_addr)
                    .on_input(Message::ListenIpChanged).padding(8).size(14).style(theme::input_style(p))),
                field(p, self.tr("Port (0 = auto)", "端口（0 自动）"), text_input("10808", &self.listen_port)
                    .on_input(Message::ListenPortChanged).padding(8).size(14).style(theme::input_style(p)))
            ].spacing(14),
            row![
                checkbox(self.tr("Allow LAN sharing", "允许局域网共享"), self.allow_lan).style(theme::check(p))
                    .text_shaping(Shaping::Advanced).on_toggle(Message::AllowLanToggled).size(16).text_size(14).width(Length::Fill),
                auth.width(Length::Fill)
            ].spacing(14),
            row![
                field(p, self.tr("Username", "用户名"), text_input("interconn", &self.proxy_user)
                    .on_input(Message::ProxyUserChanged).padding(8).size(14).style(theme::input_style(p))),
                field(p, self.tr("Password", "密码"), text_input(self.tr("Blank: keep or generate", "留空保留或生成"), &self.proxy_pass)
                    .secure(true).on_input(Message::ProxyPassChanged).padding(8).size(14).style(theme::input_style(p)))
            ].spacing(14),
            container(row![
                text(self.tr("Current address", "当前地址")).size(13).color(p.text_secondary),
                text(format!("{}:{}", self.active_listen_addr, self.active_port)).size(13).font(self.mono_font.font()),
                horizontal_space(),
                text(if self.mixed_running { self.tr("Running", "运行中") } else { self.tr("Not active", "未运行") }).size(13).color(if self.mixed_running { p.success } else { p.text_secondary })
            ].spacing(10).align_y(Alignment::Center)).padding(10).width(Length::Fill).style(theme::canvas_container(p)),
            row![
                action(p, self.tr("Local defaults", "恢复本地默认值"), Message::ResetLocalDefaults),
                motion::control(p, text(self.tr("Copy proxy URLs", "复制代理地址")).size(13).font(font_ui(Weight::Semibold)))
                    .padding([7, 12]).style(theme::secondary_btn(p))
                    .on_press_maybe((!self.dirty && self.forward_running && self.mixed_running).then_some(Message::CopyProxyUrl))
            ].spacing(8)
        ].spacing(14));
        column![proxy]
    }

    fn recover_button(&self, p: Palette) -> motion::Control<'static> {
        let recover = action(
            p,
            self.tr("Recover leftover state", "恢复残留状态"),
            Message::RecoverClicked,
        );
        if self.recovery_needed {
            recover.style(theme::danger_btn(p, false))
        } else {
            recover
        }
    }

    fn runtime_settings(&self, p: Palette) -> Column<'_, Message> {
        let mono = select(
            p,
            MonoFontChoice::ALL,
            Some(self.mono_font),
            |font| {
                self.tr(
                    font.label(),
                    match font {
                        MonoFontChoice::JetBrainsMono => "JetBrains Mono（内置）",
                        MonoFontChoice::TerminessNerd => "Terminess Nerd Font Mono（系统）",
                        MonoFontChoice::CascadiaMono => "Cascadia Mono（系统）",
                    },
                )
                .to_owned()
            },
            Message::MonoFontSelected,
            "",
        );
        let renderer = select(
            p,
            RendererChoice::ALL,
            Some(self.renderer_choice),
            |renderer| {
                match renderer {
                    RendererChoice::Auto => self.tr("Auto (recommended)", "自动（推荐）"),
                    RendererChoice::Dx12 => self.tr("DirectX 12 (GPU)", "DirectX 12（GPU）"),
                    RendererChoice::Vulkan => self.tr("Vulkan (GPU)", "Vulkan（GPU）"),
                }
                .to_owned()
            },
            Message::RendererChoiceSelected,
            "",
        );
        let active = ACTIVE_RENDERER
            .get()
            .map(|(b, a)| format!("{b} · {a}"))
            .unwrap_or_else(|| self.tr("Detecting…", "检测中…").to_owned());
        let restart = self.renderer_choice != self.boot_renderer_choice;
        let status = if self.zh() {
            if restart {
                format!("当前：{active}（重启应用后生效）")
            } else {
                format!("当前：{active}")
            }
        } else if restart {
            format!("Active: {active} (restart to apply)")
        } else {
            format!("Active: {active}")
        };
        let rendering = card(
            p,
            self.tr("Typography and rendering", "字体与渲染"),
            column![
                row![
                    field(p, self.tr("Monospace font", "等宽字体"), mono)
                        .width(Length::FillPortion(3)),
                    field(p, self.tr("Graphics renderer", "图形渲染器"), renderer)
                        .width(Length::FillPortion(2))
                ]
                .spacing(14),
                text(status)
                    .size(13)
                    .color(if restart { p.warning } else { p.text_secondary }),
                text(self.tr("Logs, IPs and connections", "日志、IP 与连接"))
                    .size(12)
                    .color(p.text_secondary),
                container(
                    text("Interconn · 127.0.0.1:10808 · 0123456789")
                        .size(13)
                        .font(self.mono_font.font())
                )
                .padding(10)
                .width(Length::Fill)
                .style(theme::canvas_container(p))
            ]
            .spacing(9),
        );
        let mut tools = column![
            checkbox(self.tr("Use Windows services", "使用 Windows 服务模式"), self.service_mode)
                .style(theme::check(p)).text_shaping(Shaping::Advanced)
                .on_toggle(Message::ToggleServiceMode).size(16).text_size(14),
            text(self.tr(
                "Portable mode runs from this folder without Windows services. Entering service mode stops the current portable session.",
                "便携模式从此目录运行，不依赖 Windows 服务。切换到服务模式会停止当前便携会话。"
            )).size(13).color(p.text_secondary),
            row![
                action(p, self.tr("Change credentials", "更换连接凭据"), Message::ChangeCredentialsClicked),
                action(p, self.tr("Verify files", "校验文件"), Message::VerifyFiles),
                action(p, self.tr("Export diagnostics", "导出诊断"), Message::ExportDiagnostics),
            ].spacing(8)
        ].spacing(10);
        tools = tools.push(if self.service_mode {
            // The service backend restores the protected install transaction,
            // not the portable broker's folder-local record.
            action(
                p,
                self.tr("Recover service installation", "恢复服务安装"),
                Message::RecoverClicked,
            )
        } else {
            self.recover_button(p)
        });
        let runtime = card(
            p,
            self.tr("Runtime and credentials", "运行模式与凭据"),
            tools,
        );
        let (title, note, label) = if self.service_mode {
            (
                self.tr("Remove Windows services and credentials", "移除 Windows 服务和凭据"),
                self.tr("Stops the services and removes their protected credentials. Other folders are unchanged.", "停止并移除服务和受保护凭据，不会更改其他目录。"),
                self.tr("Remove services", "移除服务"),
            )
        } else {
            (
                self.tr("Clear saved credentials", "清除已保存的凭据"),
                self.tr(
                    "Clearing credentials stops this instance but keeps your preferences.",
                    "清除当前凭据会停止此实例，偏好设置保留。",
                ),
                self.tr("Clear credentials", "清除凭据"),
            )
        };
        let danger = container(
            row![
                column![
                    text(title)
                        .size(14)
                        .color(p.danger)
                        .font(font_ui(Weight::Semibold)),
                    text(note).size(13).color(p.text_secondary),
                ]
                .spacing(5)
                .width(Length::Fill),
                action(p, label, Message::ClearCredentialsClicked)
                    .style(theme::danger_btn(p, false)),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding(16)
        .style(theme::danger_card_container(p));
        column![self.appearance(p), rendering, runtime, danger]
    }

    fn debug_settings(&self, p: Palette) -> Column<'_, Message> {
        let mut debug = column![
            text(self.tr(
                "Inspect is read-only. Recovery only handles verified leftovers in this folder.",
                "检查是只读操作。恢复仅处理本目录已核实的残留。"
            ))
            .size(13)
            .color(p.text_secondary),
            row![
                action(
                    p,
                    self.tr("Inspect processes & adapters", "检查进程与网卡"),
                    Message::DebugInspectClicked
                ),
                self.recover_button(p),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(10);
        if let Some(report) = &self.debug_report {
            if report.processes.is_empty() && report.targets.is_empty() && report.notes.is_empty() {
                debug = debug.push(
                    text(self.tr(
                        "No matching processes or adapters found.",
                        "未发现匹配的进程或网卡。",
                    ))
                    .size(13)
                    .color(p.success),
                );
            } else {
                let mut list = column![].spacing(8);
                for proc_item in &report.processes {
                    let mut tags = Vec::new();
                    if proc_item.active_broker {
                        tags.push(self.tr("active broker", "活动代理进程"));
                    } else if proc_item.tracked {
                        tags.push(self.tr("tracked", "已跟踪"));
                    }
                    tags.push(if proc_item.path_unknown {
                        self.tr("path unavailable", "无法获取路径")
                    } else if proc_item.owned_folder {
                        self.tr("this folder", "本目录")
                    } else {
                        self.tr("other folder", "其他目录")
                    });
                    let labels = tags.join(self.tr(", ", "、"));
                    list = list.push(
                        text(format!(
                            "PID {}  {}  [{labels}]",
                            proc_item.pid, proc_item.name
                        ))
                        .size(13)
                        .font(self.mono_font.font())
                        .color(p.text_primary),
                    );
                }
                // Keep diagnostics and target labels exactly as received from the backend.
                for note in &report.notes {
                    list = list.push(text(note).size(13).color(p.warning));
                }
                if !report.targets.is_empty() {
                    list = list.push(
                        text(self.tr(
                            "Manual actions can disconnect other VPNs. One target at a time.",
                            "手动操作可能断开其他 VPN。一次只处理一个目标。",
                        ))
                        .font(font_ui(Weight::Semibold))
                        .size(13)
                        .color(p.warning),
                    );
                }
                for target in &report.targets {
                    let enabled = self.busy_label.is_none()
                        && self.pending_confirm.is_none()
                        && !self.service_mode
                        && !self.closing
                        && report.contains(target);
                    let label = self.tr(
                        target.action.verb(),
                        match target.action {
                            model::ManualAction::Kill => "强制终止",
                            model::ManualAction::Remove => "强制移除",
                        },
                    );
                    list = list.push(
                        row![
                            text(&target.label).size(13).width(Length::Fill),
                            motion::control(p, text(label).size(13))
                                .padding([7, 12])
                                .style(theme::danger_btn(p, enabled))
                                .on_press_maybe(
                                    enabled.then(|| Message::ManualClicked(target.clone()))
                                ),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    );
                }
                debug = debug.push(
                    container(list)
                        .width(Length::Fill)
                        .padding(10)
                        .style(theme::canvas_container(p)),
                );
            }
        }
        let mut content = column![card(
            p,
            self.tr("Processes and adapters", "进程与网卡"),
            debug
        )];
        if self.installed {
            let state: &str = match self.capture_phase.as_str() {
                "" | "idle" => self.tr("Idle", "空闲"),
                "running" => self.tr("Running", "运行中"),
                "waiting" => self.tr("Waiting", "等待中"),
                "stopped" => self.tr("Stopped", "已停止"),
                other => other,
            };
            let attempts = if self.zh() {
                format!("已重试：{}", self.capture_attempts)
            } else {
                format!("Attempts: {}", self.capture_attempts)
            };
            let mut capture = column![
                row![
                    column![
                        text(self.tr("Retries per 10 min", "每 10 分钟自动重启上限"))
                            .size(14)
                            .font(font_ui(Weight::Medium)),
                        text(self.tr(
                            "0 disables retries. Applies to this session only.",
                            "0 表示不重试，仅本次会话有效。"
                        ))
                        .size(13)
                        .color(p.text_secondary),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    pick_list(
                        RETRY_OPTIONS.to_vec(),
                        Some(self.capture_retries),
                        Message::SetCaptureRetries
                    )
                    .text_size(14)
                    .padding(8)
                    .width(84)
                    .style(theme::pick_style(p))
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                iced::widget::horizontal_rule(1),
                row![
                    text(self.tr("Capture state", "捕获状态")).size(14),
                    text(state.to_owned())
                        .size(14)
                        .font(font_ui(Weight::Semibold)),
                    horizontal_space(),
                    text(attempts).size(13).color(p.text_secondary)
                ]
                .spacing(10)
                .align_y(Alignment::Center)
            ]
            .spacing(10);
            if matches!(self.capture_phase.as_str(), "stopped" | "waiting") && self.forward_running
            {
                capture = capture.push(action(
                    p,
                    self.tr("Restart TUN only", "仅重启 TUN"),
                    Message::RestartCapture,
                ));
            }
            content = content.push(card(
                p,
                self.tr("TUN capture and retries", "TUN 捕获与重试"),
                capture,
            ));
        }
        content
    }
}

#[test]
fn tabs_preserve_drafts_and_guard_unavailable_actions() {
    let dir = std::env::temp_dir().join(format!(
        "interconn-tabs-{}-{}",
        std::process::id(),
        now_epoch_ms()
    ));
    let (mut app, _) = InterconnApp::boot(dir.join("client.exe"));
    app.page = NavPage::Settings;
    app.dirty = true;
    app.selected_profile = "global-full".into();
    let _ = app.update(Message::SettingsTab(Tab::Proxy));
    assert_eq!(app.settings_tab, Tab::Proxy);
    let _ = app.update(Message::SettingsTab(Tab::Runtime));
    assert!(app.dirty && app.selected_profile == "global-full");
    app.service_mode = true;
    let _ = app.update(Message::SettingsTab(Tab::Debug));
    assert_eq!(app.settings_tab, Tab::Runtime);
    let _ = app.update(Message::RecoverClicked);
    assert!(
        matches!(&app.pending_confirm,Some((ConfirmAction::Recover,title,_)) if title.contains("service"))
    );
    let _ = app.update(Message::SettingsTab(Tab::Network));
    assert_eq!(app.settings_tab, Tab::Runtime);
    let _ = app.update(Message::ConfirmCancel);
    let _ = app.update(Message::Navigate(NavPage::Settings));
    assert_eq!(app.settings_tab, Tab::Network);
    assert!(app.dirty);
    std::fs::remove_dir_all(dir).unwrap();
}
