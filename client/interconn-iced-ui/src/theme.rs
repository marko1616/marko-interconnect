use crate::overlay_scrollable as scrollable;
use iced::font::{Family, Weight};
use iced::widget::{button, container, pick_list, text, text_input};
use iced::{Border, Color, Font, Shadow, Theme};

pub const FONT_INTER_REGULAR: &[u8] =
    include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Inter-Regular.ttf"));
pub const FONT_INTER_MEDIUM: &[u8] =
    include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Inter-Medium.ttf"));
pub const FONT_INTER_SEMIBOLD: &[u8] =
    include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Inter-SemiBold.ttf"));
pub const FONT_INTER_BOLD: &[u8] =
    include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/Inter-Bold.ttf"));
pub const FONT_JETBRAINS_MONO: &[u8] =
    include_bytes!(concat!(env!("INTERCONN_FONTS_DIR"), "/JetBrainsMono-Regular.ttf"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonoFontChoice {
    JetBrainsMono,
    TerminessNerd,
    CascadiaMono,
}

impl MonoFontChoice {
    pub const ALL: [MonoFontChoice; 3] = [
        MonoFontChoice::JetBrainsMono,
        MonoFontChoice::TerminessNerd,
        MonoFontChoice::CascadiaMono,
    ];
    pub fn key(self) -> &'static str {
        match self {
            Self::JetBrainsMono => "jetbrains",
            Self::TerminessNerd => "terminess",
            Self::CascadiaMono => "cascadia",
        }
    }
    pub fn from_key(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "terminess" => Self::TerminessNerd,
            "cascadia" => Self::CascadiaMono,
            _ => Self::JetBrainsMono,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::JetBrainsMono => "JetBrains Mono (Built-in)",
            Self::TerminessNerd => "Terminess Nerd Font Mono (System)",
            Self::CascadiaMono => "Cascadia Mono (System)",
        }
    }
    pub fn font(self) -> Font {
        match self {
            Self::JetBrainsMono => Font::with_name("JetBrains Mono NL"),
            Self::TerminessNerd => Font::with_name("Terminess Nerd Font Mono"),
            Self::CascadiaMono => Font::with_name("Cascadia Mono"),
        }
    }
}

impl std::fmt::Display for MonoFontChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

pub const fn font_ui(weight: Weight) -> Font {
    Font {
        family: Family::Name("Inter"),
        weight,
        ..Font::DEFAULT
    }
}

/// Uses `Shaping::Basic` for pure ASCII (fast path for timestamps, IPs, byte counters)
/// and `Shaping::Advanced` when non-ASCII characters are present so CJK and Emoji
/// fall back cleanly without tofu boxes.
pub fn ui_text<'a>(content: impl text::IntoFragment<'a>) -> text::Text<'a> {
    let fragment = content.into_fragment();
    let shaping = if fragment.is_ascii() {
        text::Shaping::Basic
    } else {
        text::Shaping::Advanced
    };
    text(fragment).shaping(shaping)
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub sidebar_bg: Color,
    pub canvas_bg: Color,
    pub card_bg: Color,
    pub card_alt_bg: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub primary: Color,
    pub primary_hover: Color,
    pub primary_soft: Color,
    pub success: Color,
    pub success_soft: Color,
    pub warning: Color,
    pub warning_soft: Color,
    pub danger: Color,
    pub danger_soft: Color,
    pub info_log: Color,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::from_rgb(r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0)
}

impl Palette {
    pub const fn light() -> Self {
        Self {
            dark: false,
            sidebar_bg: rgb(243, 244, 246),
            canvas_bg: rgb(248, 249, 251),
            card_bg: rgb(255, 255, 255),
            card_alt_bg: rgb(246, 248, 250),
            border: rgb(229, 231, 235),
            border_strong: rgb(203, 213, 225),
            text_primary: rgb(17, 24, 39),
            text_secondary: rgb(75, 85, 99),
            text_muted: rgb(148, 163, 184),
            primary: rgb(37, 99, 235),
            primary_hover: rgb(29, 78, 216),
            primary_soft: rgb(239, 246, 255),
            success: rgb(16, 185, 129),
            success_soft: rgb(236, 253, 245),
            warning: rgb(217, 119, 6),
            warning_soft: rgb(255, 251, 235),
            danger: rgb(220, 38, 38),
            danger_soft: rgb(254, 242, 242),
            info_log: rgb(14, 116, 144),
        }
    }

    pub const fn dark() -> Self {
        Self {
            dark: true,
            sidebar_bg: rgb(17, 24, 39),
            canvas_bg: rgb(15, 23, 42),
            card_bg: rgb(30, 41, 59),
            card_alt_bg: rgb(22, 31, 46),
            border: rgb(51, 65, 85),
            border_strong: rgb(71, 85, 105),
            text_primary: rgb(248, 250, 252),
            text_secondary: rgb(148, 163, 184),
            text_muted: rgb(100, 116, 139),
            primary: rgb(59, 130, 246),
            primary_hover: rgb(96, 165, 250),
            primary_soft: rgb(30, 58, 138),
            success: rgb(52, 211, 153),
            success_soft: rgb(6, 78, 59),
            warning: rgb(251, 191, 36),
            warning_soft: rgb(120, 53, 15),
            danger: rgb(248, 113, 113),
            danger_soft: rgb(127, 29, 29),
            info_log: rgb(56, 189, 248),
        }
    }

    pub fn iced_theme(self) -> Theme {
        if self.dark {
            Theme::Dark
        } else {
            Theme::Light
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum BannerKind {
    Info,
    Success,
    Warning,
    Danger,
}

pub fn sidebar_container(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.sidebar_bg.into()),
        border: Border {
            color: p.border,
            width: 0.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn canvas_container(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.canvas_bg.into()),
        text_color: Some(p.text_primary),
        ..Default::default()
    }
}

pub fn card_container(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.card_bg.into()),
        text_color: Some(p.text_primary),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: 10.0.into(),
        },
        shadow: Shadow::default(),
    }
}

pub fn danger_card_container(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.card_bg.into()),
        text_color: Some(p.text_primary),
        border: Border {
            color: p.danger,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

pub fn banner_container(p: Palette, kind: BannerKind) -> impl Fn(&Theme) -> container::Style {
    move |_| {
        let (bg, border, text) = match kind {
            BannerKind::Info => (p.primary_soft, p.primary, p.text_primary),
            BannerKind::Success => (p.success_soft, p.success, p.text_primary),
            BannerKind::Warning => (p.warning_soft, p.warning, p.text_primary),
            BannerKind::Danger => (p.danger_soft, p.danger, p.text_primary),
        };
        container::Style {
            background: Some(bg.into()),
            text_color: Some(text),
            border: Border {
                color: border,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn pill_badge(bg: Color, fg: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(bg.into()),
        text_color: Some(fg),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn status_dot(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(color.into()),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn divider_line(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.border.into()),
        ..Default::default()
    }
}

pub fn sidebar_nav_btn(
    p: Palette,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            if p.dark {
                p.card_bg
            } else {
                Color::from_rgb(0.89, 0.90, 0.92)
            }
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            if p.dark {
                Color::from_rgba(1.0, 1.0, 1.0, 0.06)
            } else {
                Color::from_rgba(0.0, 0.0, 0.0, 0.05)
            }
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if active {
                p.text_primary
            } else {
                p.text_secondary
            },
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn primary_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bg, fg) = match status {
            button::Status::Disabled => (
                p.border_strong,
                if p.dark { p.text_muted } else { Color::WHITE },
            ),
            button::Status::Hovered | button::Status::Pressed => (p.primary_hover, Color::WHITE),
            button::Status::Active => (p.primary, Color::WHITE),
        };
        button::Style {
            background: Some(bg.into()),
            text_color: fg,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn secondary_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bg, border, fg) = match status {
            button::Status::Disabled => (p.card_alt_bg, p.border, p.text_muted),
            button::Status::Hovered | button::Status::Pressed => {
                (p.card_alt_bg, p.border_strong, p.text_primary)
            }
            button::Status::Active => (p.card_bg, p.border_strong, p.text_primary),
        };
        button::Style {
            background: Some(bg.into()),
            text_color: fg,
            border: Border {
                color: border,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn danger_btn(p: Palette, filled: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bg, border, fg) = match status {
            button::Status::Disabled => (p.card_alt_bg, p.border, p.text_muted),
            button::Status::Hovered | button::Status::Pressed => {
                (p.danger, p.danger, Color::WHITE)
            }
            button::Status::Active => {
                if filled {
                    (p.danger, p.danger, Color::WHITE)
                } else {
                    (p.danger_soft, p.danger, p.danger)
                }
            }
        };
        button::Style {
            background: Some(bg.into()),
            text_color: fg,
            border: Border {
                color: border,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn filter_pill_btn(
    p: Palette,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bg, border, fg) = if active {
            (p.primary_soft, p.primary, p.primary)
        } else if matches!(status, button::Status::Hovered) {
            (p.card_alt_bg, p.border_strong, p.text_primary)
        } else {
            (p.card_bg, p.border, p.text_secondary)
        };
        button::Style {
            background: Some(bg.into()),
            text_color: fg,
            border: Border {
                color: border,
                width: 1.0,
                radius: 999.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn node_card_btn(
    p: Palette,
    selected: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bg, border) = if selected {
            (p.primary_soft, p.primary)
        } else if matches!(status, button::Status::Hovered) {
            (p.card_alt_bg, p.border_strong)
        } else {
            (p.card_bg, p.border)
        };
        button::Style {
            background: Some(bg.into()),
            text_color: p.text_primary,
            border: Border {
                color: border,
                width: if selected { 1.5 } else { 1.0 },
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn log_row_btn(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if matches!(status, button::Status::Hovered) {
            if p.dark {
                Color::from_rgba(1.0, 1.0, 1.0, 0.05)
            } else {
                Color::from_rgba(0.0, 0.0, 0.0, 0.03)
            }
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(bg.into()),
            text_color: p.text_primary,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 4.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, status| {
        let border_color = match status {
            text_input::Status::Focused => p.primary,
            text_input::Status::Hovered => p.border_strong,
            _ => p.border,
        };
        text_input::Style {
            background: p.card_bg.into(),
            border: Border {
                color: border_color,
                width: if matches!(status, text_input::Status::Focused) {
                    1.5
                } else {
                    1.0
                },
                radius: 8.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text_primary,
            selection: p.primary_soft,
        }
    }
}

pub fn pick_style(p: Palette) -> impl Fn(&Theme, pick_list::Status) -> pick_list::Style {
    move |_, status| {
        let border_color = match status {
            pick_list::Status::Opened => p.primary,
            pick_list::Status::Hovered => p.border_strong,
            _ => p.border,
        };
        pick_list::Style {
            text_color: p.text_primary,
            placeholder_color: p.text_muted,
            handle_color: p.text_secondary,
            background: p.card_bg.into(),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 8.0.into(),
            },
        }
    }
}

pub fn overlay_v_direction() -> scrollable::Direction {
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(5)
            .scroller_width(5)
            .margin(2),
    )
}

pub fn overlay_h_direction() -> scrollable::Direction {
    scrollable::Direction::Horizontal(
        scrollable::Scrollbar::new()
            .width(4)
            .scroller_width(4)
            .margin(2),
    )
}

pub fn overlay_scrollable(p: Palette) -> impl Fn(&Theme, scrollable::Status) -> scrollable::Style {
    move |_, status| {
        let base_scroller = if p.dark {
            Color::from_rgba(0.82, 0.86, 0.92, 0.36)
        } else {
            Color::from_rgba(0.28, 0.33, 0.40, 0.42)
        };
        let hover_scroller = if p.dark {
            Color::from_rgba(0.82, 0.86, 0.92, 0.64)
        } else {
            Color::from_rgba(0.28, 0.33, 0.40, 0.68)
        };
        let make_rail = |color: Color| scrollable::Rail {
            background: None,
            border: Border::default(),
            scroller: scrollable::Scroller {
                color,
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 0.0,
                    radius: 999.0.into(),
                },
            },
        };
        let (v_color, h_color) = match status {
            scrollable::Status::Active => (base_scroller, base_scroller),
            scrollable::Status::Hovered {
                is_horizontal_scrollbar_hovered,
                is_vertical_scrollbar_hovered,
            } => (
                if is_vertical_scrollbar_hovered {
                    hover_scroller
                } else {
                    base_scroller
                },
                if is_horizontal_scrollbar_hovered {
                    hover_scroller
                } else {
                    base_scroller
                },
            ),
            scrollable::Status::Dragged {
                is_horizontal_scrollbar_dragged,
                is_vertical_scrollbar_dragged,
            } => (
                if is_vertical_scrollbar_dragged {
                    p.primary
                } else {
                    base_scroller
                },
                if is_horizontal_scrollbar_dragged {
                    p.primary
                } else {
                    base_scroller
                },
            ),
        };
        scrollable::Style {
            container: container::Style::default(),
            vertical_rail: make_rail(v_color),
            horizontal_rail: make_rail(h_color),
            gap: None,
        }
    }
}

/// Programmatic 32x32 modern cobalt-indigo rounded emblem icon for the window/taskbar.
pub fn app_icon() -> Option<iced::window::Icon> {
    let size = 32u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let dx = (fx - 16.0).abs() - 9.0;
            let dy = (fy - 16.0).abs() - 9.0;
            let dist = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt()
                + dx.max(dy).min(0.0)
                - 6.0;
            let idx = ((y * size + x) * 4) as usize;
            if dist <= 0.5 {
                let alpha = ((0.5 - dist).clamp(0.0, 1.0) * 255.0) as u8;
                let t = (fx + fy) / 64.0;
                let mut r = (37.0 + t * 42.0) as u8;
                let mut g = (99.0 - t * 25.0) as u8;
                let mut b = (235.0 + t * 10.0).min(255.0) as u8;
                let in_stem = (fx - 16.0).abs() <= 2.3 && (fy - 16.0).abs() <= 7.5;
                let in_top_cap = (fx - 16.0).abs() <= 6.2 && (fy - 9.2).abs() <= 1.8;
                let in_bot_cap = (fx - 16.0).abs() <= 6.2 && (fy - 22.8).abs() <= 1.8;
                if in_stem || in_top_cap || in_bot_cap {
                    r = 255;
                    g = 255;
                    b = 255;
                }
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = alpha;
            }
        }
    }
    iced::window::icon::from_rgba(rgba, size, size).ok()
}
