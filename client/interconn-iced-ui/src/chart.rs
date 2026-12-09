use crate::model::format_rate_axis;
use crate::theme::{font_ui, Palette};
use iced::font::Weight;
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke, Text};
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};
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

/// Smooth Y-axis scaling with instant rise on peaks and gentle decay when spikes roll off.
pub fn update_chart_scale(current: f64, window_peak: f64) -> f64 {
    let desired = nice_scale_ceil(window_peak);
    if current <= 0.0 || desired > current {
        desired
    } else if desired < current {
        // Decay smoothly toward the lower nice step (never snaps jarringly on a single quiet tick).
        let blended = current * 0.72 + desired * 0.28;
        if (blended - desired) <= desired * 0.12 {
            desired
        } else {
            blended
        }
    } else {
        current
    }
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

impl<Message> canvas::Program<Message> for ThroughputChart {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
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

        // Draw crisp 1px horizontal gridlines using fill_rectangle (height = 1.0 > 0.0)
        // to avoid iced_tiny_skia's zero-height Path::line clipping bug!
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

        let draw_series = |frame: &mut Frame, data: &[f64], color: Color, fill_alpha: f32| {
            let base_y = pad_top + h;
            match data {
                [] => return,
                [sample] => {
                    let norm = (sample / max_val).clamp(0.0, 1.0) as f32;
                    let point = Point::new(pad_left + w - 2.0, base_y - 2.0 - norm * (h - 4.0));
                    frame.fill(&Path::circle(point, 2.0), color);
                    return;
                }
                _ => {}
            }
            let n = data.len();
            let step_x = w / (crate::MAX_HISTORY_SAMPLES - 1) as f32;
            let start_x = pad_left + w - (n - 1) as f32 * step_x;

            let points: Vec<Point> = data
                .iter()
                .enumerate()
                .map(|(i, &val)| {
                    let x = start_x + i as f32 * step_x;
                    let norm = (val / max_val).clamp(0.0, 1.0) as f32;
                    // Keep active baseline slightly above base_y so fill polygon always has height >= 1.5px.
                    let y = (base_y - norm * (h - 3.0)).min(base_y - 1.2);
                    Point::new(x, y)
                })
                .collect();

            let has_activity = data.iter().any(|&v| v > 0.5);

            // Smooth area fill under curve (guaranteed non-zero height >= 1.2px)
            let area_path = Path::new(|b| {
                b.move_to(Point::new(start_x, base_y));
                for (i, pt) in points.iter().enumerate() {
                    if i == 0 {
                        b.line_to(*pt);
                    } else {
                        let prev = points[i - 1];
                        let mid_x = (prev.x + pt.x) * 0.5;
                        b.bezier_curve_to(Point::new(mid_x, prev.y), Point::new(mid_x, pt.y), *pt);
                    }
                }
                b.line_to(Point::new(pad_left + w, base_y));
                b.close();
            });
            frame.fill(
                &area_path,
                Color {
                    a: if has_activity { fill_alpha } else { 0.05 },
                    ..color
                },
            );

            // Smooth curve stroke; ensure path bounding box height >= 1.0px so tiny_skia never drops flat lines.
            let line_path = Path::new(|b| {
                for (i, pt) in points.iter().enumerate() {
                    let mut p = *pt;
                    if !has_activity && i == 0 {
                        p.y -= 1.0;
                    }
                    if i == 0 {
                        b.move_to(p);
                    } else {
                        let prev = points[i - 1];
                        let mid_x = (prev.x + p.x) * 0.5;
                        b.bezier_curve_to(Point::new(mid_x, prev.y), Point::new(mid_x, p.y), p);
                    }
                }
            });
            frame.stroke(
                &line_path,
                Stroke::default()
                    .with_color(Color {
                        a: if has_activity { 0.95 } else { 0.35 },
                        ..color
                    })
                    .with_width(2.0),
            );

            // Live rightmost indicator dot
            if let Some(&last) = points.last() {
                if has_activity {
                    let halo = Path::circle(last, 4.5);
                    frame.fill(&halo, Color { a: 0.22, ..color });
                    let dot = Path::circle(last, 2.5);
                    frame.fill(&dot, color);
                }
            }
        };

        draw_series(&mut frame, &self.down_history, self.palette.primary, 0.16);
        draw_series(&mut frame, &self.up_history, self.palette.success, 0.14);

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
    fn scale_rises_immediately_and_decays_smoothly() {
        let up = update_chart_scale(50.0 * KB, 400.0 * KB);
        assert_eq!(up, 500.0 * KB);
        let decay1 = update_chart_scale(up, 20.0 * KB);
        assert!(decay1 < up && decay1 > 25.0 * KB);
        let mut s = decay1;
        for _ in 0..20 {
            s = update_chart_scale(s, 20.0 * KB);
        }
        assert_eq!(s, 25.0 * KB);
    }
}
