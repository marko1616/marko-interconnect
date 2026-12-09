use crate::model::format_rate_axis;
use crate::theme::{font_ui, Palette};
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

/// Y-axis ceiling for the 60 s window: always one of the clean steps.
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
    pub y_scale: f64,
    pub palette: Palette,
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
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry<R>> {
        let mut frame = Frame::new(renderer, bounds.size());
        let pad_left = 4.0_f32;
        let pad_right = 72.0_f32;
        let pad_top = 10.0_f32;
        let pad_bottom = 8.0_f32;
        let w = (bounds.width - pad_left - pad_right).max(24.0);
        let h = (bounds.height - pad_top - pad_bottom).max(24.0);

        // Subtle plot surface so the chart frame is immediately legible even at idle.
        frame.fill_rectangle(
            Point::new(pad_left, pad_top),
            Size::new(w, h),
            self.palette.card_alt_bg,
        );

        let max_val = self.y_scale.max(4.0 * KB);

        // Draw crisp 1px horizontal gridlines.
        let grid_color = if self.palette.dark {
            Color::from_rgba(1.0, 1.0, 1.0, 0.09)
        } else {
            Color::from_rgba(0.0, 0.0, 0.0, 0.08)
        };

        for step in 0..=2 {
            let ratio = step as f32 / 2.0;
            let y = pad_top + h * (1.0 - ratio);
            frame.fill_rectangle(Point::new(pad_left, y), Size::new(w, 1.0), grid_color);

            let label = if step == 0 {
                "0".to_owned()
            } else {
                format_rate_axis(max_val * (ratio as f64))
            };
            frame.fill_text(Text {
                content: label,
                position: Point::new(pad_left + w + 8.0, (y - 6.5).max(0.0)),
                color: self.palette.text_secondary,
                size: 11.0.into(),
                font: font_ui(Weight::Normal),
                ..Text::default()
            });
        }

        let base_y = pad_top + h;
        let step_x = w / (crate::MAX_HISTORY_SAMPLES - 1) as f32;
        let points_of = |data: &[f64]| -> Vec<Point> {
            let start_x = pad_left + w - data.len().saturating_sub(1) as f32 * step_x;
            data.iter()
                .enumerate()
                .map(|(i, &val)| {
                    let norm = (val / max_val).clamp(0.0, 1.0) as f32;
                    // Inset by the stroke width so a zero or full-scale line stays visible.
                    Point::new(start_x + i as f32 * step_x, base_y - 1.5 - norm * (h - 3.0))
                })
                .collect()
        };
        let curve = |b: &mut canvas::path::Builder, points: &[Point]| {
            for (i, pt) in points.iter().enumerate() {
                if i == 0 {
                    b.move_to(*pt);
                } else {
                    let prev = points[i - 1];
                    let mid_x = (prev.x + pt.x) * 0.5;
                    b.bezier_curve_to(Point::new(mid_x, prev.y), Point::new(mid_x, pt.y), *pt);
                }
            }
        };
        let fill_series = |frame: &mut Frame<R>, points: &[Point], color: Color, alpha: f32| {
            if points.len() < 2 {
                return;
            }
            let area = Path::new(|b| {
                curve(b, points);
                b.line_to(Point::new(points[points.len() - 1].x, base_y));
                b.line_to(Point::new(points[0].x, base_y));
                b.close();
            });
            frame.fill(&area, Color { a: alpha, ..color });
        };
        let stroke_series = |frame: &mut Frame<R>, points: &[Point], color: Color, dashed: bool| {
            if points.len() >= 2 {
                let line = Path::new(|b| curve(b, points));
                let segments: &[f32] = if dashed { &[6.0, 4.0] } else { &[] };
                frame.stroke(
                    &line,
                    Stroke {
                        line_dash: canvas::LineDash { segments, offset: 0 },
                        ..Stroke::default().with_color(color).with_width(2.0)
                    },
                );
            }
            if let Some(&last) = points.last() {
                frame.fill(&Path::circle(last, 4.5), Color { a: 0.22, ..color });
                frame.fill(&Path::circle(last, 2.5), color);
            }
        };

        let down = points_of(&self.down_history);
        let up = points_of(&self.up_history);
        // Fills first, then lines, so neither series' fill can cover the other line.
        fill_series(&mut frame, &down, self.palette.primary, 0.14);
        fill_series(&mut frame, &up, self.palette.success, 0.10);
        stroke_series(&mut frame, &down, self.palette.primary, false);
        stroke_series(&mut frame, &up, self.palette.success, true);

        vec![frame.into_geometry()]
    }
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
