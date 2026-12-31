//! One bounded, session-local history for both screens. Wall-clock changes never move samples.
use super::*;
use iced::widget::{button, column};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Range {
    #[default]
    Minute,
    FiveMinutes,
    Hour,
}
impl Range {
    fn seconds(self) -> u32 {
        match self {
            Self::Minute => 60,
            Self::FiveMinutes => 300,
            Self::Hour => 3600,
        }
    }
}
#[derive(Clone, Copy)]
struct Sample {
    time: Instant,
    up: f64,
    down: f64,
}
#[derive(Default)]
pub struct History {
    samples: VecDeque<Sample>,
    pub range: Range,
}
impl History {
    pub fn clear(&mut self) {
        self.samples.clear()
    }
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }
    pub fn push(&mut self, time: Instant, up: f64, down: f64) {
        while self
            .samples
            .front()
            .is_some_and(|s| time.duration_since(s.time) > Duration::from_secs(3600))
            || self.samples.len() >= 7200
        {
            self.samples.pop_front();
        }
        self.samples.push_back(Sample { time, up, down });
    }
    fn plot(&self, now: Instant, palette: Palette) -> ThroughputChart {
        let seconds = self.range.seconds();
        let mut ages = Vec::new();
        let mut down_history = Vec::new();
        let mut up_history = Vec::new();
        let mut peak = 0f64;
        let mut bucket = None;
        let mut best = 0.;
        // Keep the strongest sample pair per time bucket. Do not invent simultaneous peaks.
        for s in self.samples.iter().rev() {
            let age = now.duration_since(s.time).as_secs_f64();
            if age > seconds as f64 {
                break;
            }
            let index = (age * 180. / seconds as f64).min(179.) as usize;
            let rate = s.down.max(s.up);
            if bucket == Some(index) {
                if rate <= best {
                    continue;
                }
                ages.pop();
                down_history.pop();
                up_history.pop();
            }
            bucket = Some(index);
            best = rate;
            peak = peak.max(rate);
            ages.push(age);
            down_history.push(s.down);
            up_history.push(s.up);
        }
        ages.reverse();
        down_history.reverse();
        up_history.reverse();
        ThroughputChart {
            seconds,
            ages,
            down_history,
            up_history,
            y_scale: update_chart_scale(0., peak),
            palette,
        }
    }
}

impl InterconnApp {
    pub fn traffic_card(&self, p: Palette, overview: bool) -> Element<'_, Message> {
        let p = if let Some(s) = p.skin {
            Palette {
                card_alt_bg: s.chart,
                card_bg: s.chart,
                text_primary: s.chart_text,
                text_secondary: s.chart_hint,
                primary: s.down,
                success: s.up,
                border: s.chart,
                ..p
            }
        } else {
            p
        };
        let mut tabs = row![];
        for (range, label) in [
            (Range::Minute, self.tr("1 min", "1 分钟")),
            (Range::FiveMinutes, self.tr("5 min", "5 分钟")),
            (Range::Hour, self.tr("1 hour", "1 小时")),
        ] {
            let active = range == self.history.range;
            let stripe = if active {
                p.primary
            } else {
                Color::TRANSPARENT
            };
            tabs = tabs.push(
                motion::control(
                    p,
                    column![
                        text(label)
                            .size(12)
                            .font(font_ui(Weight::Semibold))
                            .center()
                            .width(56),
                        container(Space::new(56, 2)).style(theme::solid(stripe))
                    ]
                    .spacing(4),
                )
                .navigation(active)
                .padding(Padding {
                    top: 5.,
                    ..Padding::ZERO
                })
                .style(move |_, status| button::Style {
                    background: Some(
                        Color {
                            a: if active {
                                0.11
                            } else if status == button::Status::Hovered {
                                0.15
                            } else {
                                0.045
                            },
                            ..p.text_primary
                        }
                        .into(),
                    ),
                    text_color: if active {
                        p.text_primary
                    } else {
                        p.text_secondary
                    },
                    ..Default::default()
                })
                .on_press(Message::ChartRange(range)),
            )
        }
        let metric = |name: &'static str, value: f64, ink: Color| {
            let rate = self.displayed_rate(value);
            let (number, unit) = rate.split_once(' ').unwrap_or((&rate, ""));
            row![
                container(Space::new(4, 16)).style(theme::solid(ink)),
                text(name)
                    .size(14)
                    .font(font_ui(Weight::Medium))
                    .color(p.text_secondary),
                text(number.to_owned())
                    .size(p.skin.map_or(22., |s| s.metric))
                    .font(theme::latin_display()),
                text(unit.to_owned()).size(12).color(p.text_secondary)
            ]
            .spacing(7)
            .align_y(Alignment::Center)
        };
        let height = if overview { 143. } else { 128. };
        let chart = self.history.plot(Instant::now(), p);
        let empty = chart.ages.is_empty();
        let mut graph = stack![canvas(chart).width(Length::Fill).height(height)];
        if empty {
            let label = if self.forward_running {
                self.tr("Waiting for traffic samples…", "正在等待流量样本…")
            } else {
                self.tr("No active traffic sample", "暂无流量样本")
            };
            graph = graph.push(
                container(text(label).size(14).color(p.text_secondary))
                    .center_x(Length::Fill)
                    .center_y(height),
            );
        }
        let mut body = column![
            row![
                container(Space::new(4, 17)).style(theme::solid(p.primary)),
                text(self.tr("Live traffic", "实时流量"))
                    .font(font_ui(Weight::Bold))
                    .size(17),
                horizontal_space(),
                tabs
            ]
            .spacing(9)
            .align_y(Alignment::Center),
            row![
                metric(self.tr("Down", "下载"), self.current_down_rate, p.primary),
                metric(self.tr("Up", "上传"), self.current_up_rate, p.success)
            ]
            .spacing(32)
            .align_y(Alignment::Center),
            graph
        ]
        .spacing(6);
        if overview {
            body = body.push(
                row![
                    text(format!(
                        "{}  ·  {} / {}",
                        self.tr("Active connections", "活跃连接"),
                        self.traffic.active_connections,
                        self.traffic.total_connections
                    ))
                    .size(12)
                    .color(p.text_secondary),
                    horizontal_space(),
                    text(format!(
                        "{}   {} {}   /   {} {}",
                        self.tr("Total", "累计"),
                        format_bytes(self.traffic.download_bytes),
                        self.tr("down", "下载"),
                        format_bytes(self.traffic.upload_bytes),
                        self.tr("up", "上传")
                    ))
                    .size(12)
                    .color(p.text_secondary),
                    horizontal_space(),
                    link(p, "View connections", NavPage::Traffic)
                ]
                .align_y(Alignment::Center)
                .spacing(5),
            );
        }
        container(body)
            .width(Length::Fill)
            .padding([13, 18])
            .style(theme::card_container(p))
            .into()
    }

    pub fn selectors_card(&self, p: Palette) -> Element<'_, Message> {
        let mut body = column![row![
            text(self.tr("Active selectors", "当前选择组"))
                .size(17)
                .font(font_ui(Weight::Bold)),
            horizontal_space(),
            link(p, "All proxies", NavPage::Proxies)
        ]
        .align_y(Alignment::Center)]
        .spacing(10);
        if let Some(ref nodes) = self.nodes {
            let mut cards = row![].spacing(10);
            for (key, group) in nodes.ordered().take(3) {
                let selected = nodes.resolve_label(&group.selected);
                cards = cards.push(
                    motion::control(
                        p,
                        row![
                            column![
                                text(if self.zh() && !group.referenced {
                                    format!("{key} · 未引用")
                                } else {
                                    group.label(key)
                                })
                                .size(14)
                                .font(font_ui(Weight::Semibold)),
                                text(selected).size(13).color(p.text_secondary)
                            ]
                            .spacing(3)
                            .width(Length::Fill),
                            text("›").size(19)
                        ]
                        .align_y(Alignment::Center)
                        .spacing(5),
                    )
                    .padding([10, 13])
                    .width(Length::Fill)
                    .style(theme::node_card_btn(p, false))
                    .on_press(Message::OpenProxyGroup(key.clone())),
                );
            }
            if nodes.groups.is_empty() {
                body = body.push(
                    text(self.tr(
                        "No selector groups in this configuration.",
                        "此配置没有选择组。",
                    ))
                    .size(13)
                    .color(p.text_secondary),
                )
            } else {
                body = body.push(cards)
            }
        } else {
            body = body.push(
                text(if self.forward_running {
                    self.tr("Loading selector groups…", "正在加载选择组…")
                } else {
                    self.tr(
                        "Start Forward to inspect proxy nodes.",
                        "启动 Forward 后可查看代理节点。",
                    )
                })
                .size(13)
                .color(p.text_muted),
            )
        }
        container(body)
            .width(Length::Fill)
            .padding([14, 18])
            .style(theme::card_container(p))
            .into()
    }
}
pub fn link(p: Palette, label: &'static str, page: NavPage) -> Element<'static, Message> {
    let label = match (p.zh, label) {
        (true, "View connections") => "查看连接",
        (true, "All proxies") => "全部节点",
        (true, "Network settings") => "网络设置",
        _ => label,
    };
    motion::control(
        p,
        text(format!("{label}  ›"))
            .font(font_ui(Weight::Semibold))
            .size(13),
    )
    .padding([3, 6])
    .style(move |_, status| button::Style {
        background: Some(
            Color {
                a: if status == button::Status::Hovered {
                    0.14
                } else {
                    0.
                },
                ..p.primary
            }
            .into(),
        ),
        text_color: p.primary,
        ..Default::default()
    })
    .on_press(Message::Navigate(page))
    .into()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges_preserve_real_time_and_clear_on_reset() {
        let mut h = History::default();
        let now = Instant::now();
        for i in (0..=3601).rev() {
            h.push(
                now - Duration::from_secs(i),
                if i == 1800 { 99. } else { 1. },
                i as f64 / 100.,
            );
        }
        let p = Palette::light();
        for (range, oldest) in [
            (Range::Minute, 60.),
            (Range::FiveMinutes, 300.),
            (Range::Hour, 3600.),
        ] {
            h.range = range;
            let data = h.plot(now, p);
            assert!(data.ages.len() <= 180);
            assert_eq!(data.ages[0], oldest);
            assert!(data.ages.windows(2).all(|w| w[0] > w[1]));
            assert_eq!(data.up_history.contains(&99.), range == Range::Hour);
        }
        h.clear();
        assert!(h.plot(now, p).ages.is_empty());
    }
}
