use iced::widget::{button, container, pick_list, text_input};
use iced::{Border, Color, Shadow, Theme, Vector};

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
            sidebar_bg: rgb(243, 244, 246),     // #F3F4F6 (sing-box style neutral rail)
            canvas_bg: rgb(248, 249, 251),      // #F8F9FB
            card_bg: rgb(255, 255, 255),        // #FFFFFF
            card_alt_bg: rgb(249, 250, 251),    // #F9FAFB
            border: rgb(229, 231, 235),         // #E5E7EB
            border_strong: rgb(209, 213, 219),  // #D1D5DB
            text_primary: rgb(17, 24, 39),      // #111827
            text_secondary: rgb(75, 85, 99),    // #4B5563
            text_muted: rgb(148, 163, 184),     // #94A3B8
            primary: rgb(37, 99, 235),          // #2563EB
            primary_hover: rgb(29, 78, 216),    // #1D4ED8
            primary_soft: rgb(239, 246, 255),   // #EFF6FF
            success: rgb(16, 185, 129),         // #10B981
            success_soft: rgb(236, 253, 245),   // #ECFDF5
            warning: rgb(217, 119, 6),          // #D97706
            warning_soft: rgb(255, 251, 235),   // #FFFBEB
            danger: rgb(220, 38, 38),           // #DC2626
            danger_soft: rgb(254, 242, 242),    // #FEF2F2
            info_log: rgb(14, 116, 144),        // #0E7490
        }
    }

    pub const fn dark() -> Self {
        Self {
            dark: true,
            sidebar_bg: rgb(17, 24, 39),        // #111827
            canvas_bg: rgb(15, 23, 42),         // #0F172A
            card_bg: rgb(30, 41, 59),           // #1E293B
            card_alt_bg: rgb(23, 33, 49),       // #172131
            border: rgb(51, 65, 85),            // #334155
            border_strong: rgb(71, 85, 105),    // #475569
            text_primary: rgb(248, 250, 252),   // #F8FAFC
            text_secondary: rgb(148, 163, 184), // #94A3B8
            text_muted: rgb(100, 116, 139),     // #64748B
            primary: rgb(59, 130, 246),         // #3B82F6
            primary_hover: rgb(96, 165, 250),   // #60A5FA
            primary_soft: rgb(30, 58, 138),     // #1E3A8A
            success: rgb(52, 211, 153),         // #34D399
            success_soft: rgb(6, 78, 59),       // #064E3B
            warning: rgb(251, 191, 36),         // #FBBF24
            warning_soft: rgb(120, 53, 15),     // #78350F
            danger: rgb(248, 113, 113),         // #F87171
            danger_soft: rgb(127, 29, 29),      // #7F1D1D
            info_log: rgb(56, 189, 248),        // #38BDF8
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
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, if p.dark { 0.22 } else { 0.04 }),
            offset: Vector::new(0.0, 1.0),
            blur_radius: 4.0,
        },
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

/// Programmatic 32x32 modern cobalt-indigo rounded emblem icon for the window/taskbar.
pub fn app_icon() -> Option<iced::window::Icon> {
    let size = 32u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            // Rounded square SDF (radius 7)
            let dx = (fx - 16.0).abs() - 9.0;
            let dy = (fy - 16.0).abs() - 9.0;
            let dist = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt()
                + dx.max(dy).min(0.0)
                - 6.0;
            let idx = ((y * size + x) * 4) as usize;
            if dist <= 0.5 {
                let alpha = ((0.5 - dist).clamp(0.0, 1.0) * 255.0) as u8;
                let t = (fx + fy) / 64.0;
                // Sleek cobalt -> indigo gradient
                let mut r = (37.0 + t * 42.0) as u8;
                let mut g = (99.0 - t * 25.0) as u8;
                let mut b = (235.0 + t * 10.0).min(255.0) as u8;
                // Minimalist crisp white geometric "I" / interconnect nodes inside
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
