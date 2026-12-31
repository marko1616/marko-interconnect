use crate::model::{format_rate, format_rate_axis};
use crate::theme::{font_ui, Palette};
use iced::alignment::{Horizontal, Vertical};
use iced::font::Weight;
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke, Text};
use iced::{Color, Point, Rectangle, Size, Theme};
use std::time::Instant;

/// Clean human-friendly Y-axis ceilings (bytes/sec):
/// 4 KB/s, 10 KB/s, 25 KB/s, 50 KB/s, 100 KB/s, 250 KB/s, 500 KB/s,
/// 1 MB/s, 2.5 MB/s, 5 MB/s, 10 MB/s, 25 MB/s, 50 MB/s, 100 MB/s, 250 MB/s, 500 MB/s, 1 GB/s.
const KB: f64 = 1024.0;
const MB: f64 = 1024.0 * 1024.0;
const GB: f64 = 1024.0 * 1024.0 * 1024.0;

const NICE_CEILS: &[f64] = &[
    4.0 * KB,
    10.0 * KB,
    25.0 * KB,
    50.0 * KB,
    100.0 * KB,
    250.0 * KB,
    500.0 * KB,
    1.0 * MB,
    2.5 * MB,
    5.0 * MB,
    10.0 * MB,
    25.0 * MB,
    50.0 * MB,
    100.0 * MB,
    250.0 * MB,
    500.0 * MB,
    1.0 * GB,
];

pub fn nice_scale_ceil(peak_bps: f64) -> f64 {
    let target = (peak_bps * 1.15).max(4.0 * KB);
    for &step in NICE_CEILS {
        if step >= target {
            return step;
        }
    }
    target
}

/// Y-axis ceiling for the selected window: always one of the clean steps.
/// It changes only when the window peak crosses into another step, never
/// by per-sample interpolation, so old samples are not re-stretched.
pub fn update_chart_scale(_current: f64, window_peak: f64) -> f64 {
    nice_scale_ceil(window_peak)
}

pub fn sample_rates(
    (previous_time, previous_up, previous_down): (Instant, u64, u64),
    (time, up, down): (Instant, u64, u64),
) -> Option<(f64, f64)> {
    let seconds = time.checked_duration_since(previous_time)?.as_secs_f64();
    if seconds == 0.0 {
        return None;
    }
    Some((
        up.checked_sub(previous_up)? as f64 / seconds,
        down.checked_sub(previous_down)? as f64 / seconds,
    ))
}

#[derive(Debug, Clone)]
pub struct ThroughputChart {
    pub down_history: Vec<f64>,
    pub up_history: Vec<f64>,
    /// Seconds back from the right edge, paired with the rate vectors, oldest first.
    pub ages: Vec<f64>,
    pub seconds: u32,
    pub y_scale: f64,
    pub palette: Palette,
}

// Rates and timestamps travel together after projection. Hover reads a measured
// sample, never the visually interpolated value between two samples.
struct Sample {
    age: f64,
    rates: [f64; 2],
    points: [Point; 2],
}

impl ThroughputChart {
    fn project(&self, plot: Rectangle) -> Vec<Sample> {
        let span = f64::from(self.seconds.max(1));
        let max = self.y_scale.max(4.0 * KB);
        self.ages
            .iter()
            .zip(&self.down_history)
            .zip(&self.up_history)
            .filter_map(|((&age, &down), &up)| {
                if !(0.0..=span).contains(&age) || !down.is_finite() || !up.is_finite() {
                    return None;
                }
                let x = plot.x + plot.width * (1.0 - age / span) as f32;
                let rates = [down, up];
                let points = rates.map(|v| {
                    let ratio = (v / max).clamp(0.0, 1.0) as f32;
                    Point::new(x, plot.y + 2.0 + (1.0 - ratio) * (plot.height - 4.0))
                });
                Some(Sample { age, rates, points })
            })
            .collect()
    }
}

fn nearest(samples: &[Sample], x: f32) -> Option<&Sample> {
    let first = samples.first()?.points[0].x;
    let last = samples.last()?.points[0].x;
    // Small hit slop for the end markers; the rest of a partial window is empty.
    if x < first - 4.0 || x > last + 4.0 {
        return None;
    }
    samples.iter().min_by(|a, b| {
        (a.points[0].x - x)
            .abs()
            .total_cmp(&(b.points[0].x - x).abs())
    })
}

fn tick(seconds: u32, zh: bool) -> String {
    match seconds {
        0 => crate::i18n::pick(zh, "Now", "现在").into(),
        3600 => crate::i18n::pick(zh, "-1h", "-1 小时").into(),
        60 => crate::i18n::pick(zh, "-60s", "-60 秒").into(),
        s if s % 60 == 0 => format!("-{}{}", s / 60, crate::i18n::pick(zh, "m", " 分")),
        s => format!("-{s}{}", crate::i18n::pick(zh, "s", " 秒")),
    }
}

impl<Message, R> canvas::Program<Message, Theme, R> for ThroughputChart
where
    R: iced::advanced::graphics::geometry::Renderer,
{
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &R,
        _theme: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<Geometry<R>> {
        if bounds.width < 145.0 || bounds.height < 55.0 {
            return vec![];
        }
        let mut frame = Frame::new(renderer, bounds.size());
        let plot = Rectangle {
            x: 72.0,
            y: 9.0,
            width: (bounds.width - 78.0).floor(),
            height: (bounds.height - 33.0).floor(),
        };
        let right = plot.x + plot.width;
        let bottom = plot.y + plot.height;
        let p = self.palette;
        let colors = [p.primary, p.success];
        let grid = p.skin.map_or(
            Color {
                a: 0.22,
                ..p.text_secondary
            },
            |s| s.grid,
        );
        let guide = Stroke {
            line_dash: canvas::LineDash {
                segments: &[3.0, 4.0],
                offset: 0,
            },
            ..Stroke::default().with_color(grid)
        };
        let label = |content, x: f32, y: f32, horizontal_alignment| Text {
            content,
            position: Point::new(x.round(), y.round()),
            color: p.text_secondary,
            size: 11.0.into(),
            font: font_ui(Weight::Medium),
            horizontal_alignment,
            vertical_alignment: Vertical::Center,
            shaping: iced::widget::text::Shaping::Advanced,
            ..Text::default()
        };
        let rows = if plot.height >= 80.0 { 4 } else { 2 };
        for step in 0..=rows {
            let ratio = step as f64 / rows as f64;
            let y = bottom - (plot.height * ratio as f32).round();
            if step == 0 {
                frame.fill_rectangle(Point::new(plot.x, y), Size::new(plot.width, 1.0), grid);
            } else {
                frame.stroke(
                    &Path::line(Point::new(plot.x, y + 0.5), Point::new(right, y + 0.5)),
                    guide,
                );
            }
            let text = if step == 0 {
                "0".into()
            } else {
                format_rate_axis(self.y_scale.max(4.0 * KB) * ratio)
            };
            frame.fill_text(label(text, plot.x - 10.0, y, Horizontal::Right));
        }
        let cols = if plot.width < 260.0 {
            1
        } else if self.seconds == 300 {
            5
        } else {
            4
        };
        for i in 0..=cols {
            let x = plot.x + plot.width * i as f32 / cols as f32;
            let align = if i == 0 {
                Horizontal::Left
            } else if i == cols {
                Horizontal::Right
            } else {
                Horizontal::Center
            };
            let age = self.seconds * (cols - i) / cols;
            let text = if age == 60 && self.seconds == 300 {
                crate::i18n::pick(p.zh, "-1m", "-1 分").into()
            } else {
                tick(age, p.zh)
            };
            frame.fill_text(label(text, x, bottom + 16.0, align));
        }

        let samples = self.project(plot);
        let (Some(first), Some(last)) = (samples.first(), samples.last()) else {
            return vec![frame.into_geometry()];
        };
        let curve = |b: &mut canvas::path::Builder, n: usize| {
            b.move_to(first.points[n]);
            for pair in samples.windows(2) {
                let (a, z) = (pair[0].points[n], pair[1].points[n]);
                let mid = (a.x + z.x) * 0.5;
                b.bezier_curve_to(Point::new(mid, a.y), Point::new(mid, z.y), z);
            }
        };
        // Draw both washes before either trace to keep the lower trace sharp.
        if samples.len() >= 2 {
            for (n, color) in colors.into_iter().enumerate() {
                let area = Path::new(|b| {
                    curve(b, n);
                    b.line_to(Point::new(last.points[n].x, bottom));
                    b.line_to(Point::new(first.points[n].x, bottom));
                    b.close();
                });
                let top = samples.iter().map(|s| s.points[n].y).fold(bottom, f32::min);
                let wash = p.skin.map_or(0.22, |s| s.wash);
                let fade = canvas::gradient::Linear::new(
                    Point::new(plot.x, top),
                    Point::new(plot.x, bottom),
                )
                .add_stop(0.0, Color { a: wash, ..color })
                .add_stop(1.0, Color { a: 0.0, ..color });
                frame.fill(&area, fade);
            }
            for (n, color) in colors.into_iter().enumerate() {
                frame.stroke(
                    &Path::new(|b| curve(b, n)),
                    Stroke::default()
                        .with_color(color)
                        .with_width(p.skin.map_or(2.1, |s| s.line))
                        .with_line_join(canvas::LineJoin::Round)
                        .with_line_cap(canvas::LineCap::Round),
                );
            }
        }

        let hovered = cursor
            .position_in(bounds)
            .filter(|pos| plot.contains(*pos))
            .and_then(|pos| nearest(&samples, pos.x));
        if let Some(sample) = hovered {
            let x = sample.points[0].x;
            let stroke = guide.with_color(Color {
                a: 0.65,
                ..p.text_secondary
            });
            frame.stroke(
                &Path::line(Point::new(x, plot.y), Point::new(x, bottom)),
                stroke,
            );
            if plot.width >= 320.0 && plot.height >= 72.0 {
                let w = 146.0;
                let tx = if x + w + 12.0 < right {
                    x + 12.0
                } else {
                    x - w - 12.0
                };
                let ty = plot.y + 3.0;
                let box_path =
                    Path::rounded_rectangle(Point::new(tx, ty), Size::new(w, 65.0), 3.0.into());
                frame.fill(&box_path, p.card_alt_bg);
                frame.stroke(&box_path, Stroke::default().with_color(grid));
                let age = if sample.age < 0.5 {
                    crate::i18n::pick(p.zh, "Now", "现在").into()
                } else {
                    format!("-{}:{:02}", sample.age as u32 / 60, sample.age as u32 % 60)
                };
                frame.fill_text(label(age, tx + 10.0, ty + 13.0, Horizontal::Left));
                let series = if p.zh {
                    ["下载", "上传"]
                } else {
                    ["Down", "Up"]
                };
                for (i, name) in series.into_iter().enumerate() {
                    let y = ty + 32.0 + i as f32 * 18.0;
                    frame.fill_rectangle(
                        Point::new(tx + 10.0, y - 4.0),
                        Size::new(3.0, 8.0),
                        colors[i],
                    );
                    frame.fill_text(label(name.to_owned(), tx + 20.0, y, Horizontal::Left));
                    frame.fill_text(Text {
                        color: colors[i],
                        font: font_ui(Weight::Semibold),
                        ..label(
                            format_rate(sample.rates[i]),
                            tx + w - 10.0,
                            y,
                            Horizontal::Right,
                        )
                    });
                }
            }
        }
        for (point, color) in hovered.unwrap_or(last).points.into_iter().zip(colors) {
            frame.fill(&Path::circle(point, 5.0), Color { a: 0.24, ..color });
            frame.fill(&Path::circle(point, 2.5), color);
        }
        vec![frame.into_geometry()]
    }
}

#[test]
fn hover_tracks_sample_time_and_ignores_empty_window() {
    let chart = ThroughputChart {
        palette: Palette::light(),
        down_history: vec![1.0, 2.0, 3.0, 4.0],
        up_history: vec![4.0, 3.0, 2.0, 1.0],
        ages: vec![62.0, 30.0, 6.0, 0.0],
        seconds: 60,
        y_scale: 4.0 * KB,
    };
    let plot = Rectangle::new(Point::ORIGIN, Size::new(600.0, 120.0));
    let data = chart.project(plot);
    assert_eq!(data.len(), 3);
    assert!(nearest(&data, 0.0).is_none());
    assert_eq!(data[0].points[0].x, 300.0);
    assert_eq!(nearest(&data, 543.0).unwrap().rates, [3.0, 2.0]);
    assert_eq!(nearest(&data, 600.0).unwrap().age, 0.0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_requires_elapsed_time_and_monotonic_counters() {
        let start = Instant::now();
        let later = start + std::time::Duration::from_secs(2);
        assert_eq!(
            sample_rates((start, 10, 20), (later, 10, 20)),
            Some((0.0, 0.0))
        );
        assert_eq!(
            sample_rates((start, 10, 20), (later, 30, 60)),
            Some((10.0, 20.0))
        );
        assert_eq!(sample_rates((start, 10, 20), (later, 0, 40)), None);
        assert_eq!(sample_rates((start, 10, 20), (start, 10, 20)), None);
    }

    #[test]
    fn nice_scale_snaps_to_clean_human_steps() {
        assert_eq!(nice_scale_ceil(0.0), 4.0 * KB);
        assert_eq!(nice_scale_ceil(30.0 * KB), 50.0 * KB);
        assert_eq!(nice_scale_ceil(400.0 * KB), 500.0 * KB);
        assert_eq!(nice_scale_ceil(1.2 * MB), 2.5 * MB);
    }

    #[test]
    fn scale_changes_only_between_clean_steps() {
        assert_eq!(update_chart_scale(50.0 * KB, 400.0 * KB), 500.0 * KB);
        assert_eq!(update_chart_scale(500.0 * KB, 20.0 * KB), 25.0 * KB);
        assert_eq!(update_chart_scale(25.0 * KB, 21.0 * KB), 25.0 * KB);
    }
    #[test]
    fn axis_formatting_handles_zero_and_megabytes() {
        assert_eq!(format_rate_axis(0.0), "0 B/s");
        assert!(format_rate_axis(2.5 * 1024.0 * 1024.0).contains("MB/s"));
    }
}

#[test]
fn localized_ticks_keep_the_time_scale() {
    for (age, en, cn) in [
        (0, "Now", "现在"),
        (15, "-15s", "-15 秒"),
        (60, "-60s", "-60 秒"),
        (120, "-2m", "-2 分"),
        (3600, "-1h", "-1 小时"),
    ] {
        assert_eq!(tick(age, false), en);
        assert_eq!(tick(age, true), cn);
    }
}
