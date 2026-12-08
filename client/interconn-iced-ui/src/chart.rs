use crate::model::format_rate;
use crate::theme::Palette;
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke, Text};
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};

#[derive(Debug, Clone)]
pub struct ThroughputChart {
    pub down_history: Vec<f64>,
    pub up_history: Vec<f64>,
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
        let pad_left = 8.0_f32;
        let pad_right = 76.0_f32;
        let pad_top = 12.0_f32;
        let pad_bottom = 10.0_f32;
        let w = (bounds.width - pad_left - pad_right).max(20.0);
        let h = (bounds.height - pad_top - pad_bottom).max(20.0);

        let max_val = self
            .down_history
            .iter()
            .chain(self.up_history.iter())
            .copied()
            .fold(1024.0_f64, f64::max)
            * 1.15;

        // Horizontal subtle gridlines + Y-axis labels
        let grid_color = Color {
            a: if self.palette.dark { 0.35 } else { 0.65 },
            ..self.palette.border
        };
        for step in 0..=2 {
            let ratio = step as f32 / 2.0;
            let y = pad_top + h * (1.0 - ratio);
            let line = Path::line(Point::new(pad_left, y), Point::new(pad_left + w, y));
            frame.stroke(&line, Stroke::default().with_color(grid_color).with_width(1.0));

            let label_val = max_val * (ratio as f64);
            let label = if step == 0 {
                "0".to_owned()
            } else {
                format_rate(label_val)
            };
            frame.fill_text(Text {
                content: label,
                position: Point::new(pad_left + w + 8.0, y - 6.0),
                color: self.palette.text_muted,
                size: 11.0.into(),
                ..Text::default()
            });
        }

        let draw_series = |frame: &mut Frame, data: &[f64], color: Color, fill_alpha: f32| {
            if data.len() < 2 {
                return;
            }
            let n = data.len();
            let step_x = w / (n - 1) as f32;

            let line_path = Path::new(|b| {
                for (i, &val) in data.iter().enumerate() {
                    let x = pad_left + i as f32 * step_x;
                    let norm = (val / max_val).clamp(0.0, 1.0) as f32;
                    let y = pad_top + h * (1.0 - norm);
                    if i == 0 {
                        b.move_to(Point::new(x, y));
                    } else {
                        b.line_to(Point::new(x, y));
                    }
                }
            });

            let area_path = Path::new(|b| {
                let base_y = pad_top + h;
                b.move_to(Point::new(pad_left, base_y));
                for (i, &val) in data.iter().enumerate() {
                    let x = pad_left + i as f32 * step_x;
                    let norm = (val / max_val).clamp(0.0, 1.0) as f32;
                    let y = pad_top + h * (1.0 - norm);
                    b.line_to(Point::new(x, y));
                }
                b.line_to(Point::new(pad_left + w, base_y));
                b.close();
            });

            frame.fill(&area_path, Color { a: fill_alpha, ..color });
            frame.stroke(&line_path, Stroke::default().with_color(color).with_width(2.0));
        };

        draw_series(&mut frame, &self.down_history, self.palette.primary, 0.14);
        draw_series(&mut frame, &self.up_history, self.palette.success, 0.12);

        // Baseline
        let base = Path::rectangle(
            Point::new(pad_left, pad_top + h),
            Size::new(w, 1.0),
        );
        frame.fill(&base, grid_color);

        vec![frame.into_geometry()]
    }
}
