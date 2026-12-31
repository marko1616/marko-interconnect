//! Vector-only backgrounds. Window decoration is provided by the platform.
use super::{skins::Pattern, theme::Palette, Message};
use iced::{
    mouse,
    widget::{
        canvas as draw,
        canvas::{self, Geometry, Path, Stroke},
    },
    Color, Element, Length, Point, Rectangle, Theme,
};
#[derive(Clone, Copy, PartialEq)]
struct Scene(Pattern, Color, bool);
pub fn ground(p: Palette, rail: bool) -> Element<'static, Message> {
    let (layer, ink, hatch) = p.skin.map_or((Pattern::None, p.primary, false), |s| {
        if rail {
            (s.map, s.dim, s.hatch)
        } else {
            (s.backdrop, p.text_primary, false)
        }
    });
    draw(Scene(layer, ink, hatch))
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}
impl<R: iced::advanced::graphics::geometry::Renderer + 'static> canvas::Program<Message, Theme, R>
    for Scene
{
    type State = (canvas::Cache<R>, std::cell::Cell<Option<Scene>>);
    fn draw(
        &self,
        state: &Self::State,
        renderer: &R,
        _: &Theme,
        b: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<Geometry<R>> {
        let (w, h) = (b.width, b.height);
        if w < 1. || h < 1. {
            return vec![];
        }
        if state.1.replace(Some(*self)) != Some(*self) {
            state.0.clear()
        }
        vec![state.0.draw(renderer, b.size(), |f| {
            let Scene(pattern, ink, hatch) = *self;
            let pen = |a| {
                Stroke::default()
                    .with_color(Color { a, ..ink })
                    .with_width(0.85)
            };
            if hatch {
                for i in 0..((w + h) / 8.) as usize {
                    let x = i as f32 * 8.;
                    f.stroke(
                        &Path::line(Point::new(x, 0.), Point::new(x - h, h)),
                        pen(0.075),
                    )
                }
            }
            match pattern {
                Pattern::None => {}
                Pattern::Grid(alpha, pitch) => {
                    let step = pitch.max(8.);
                    for i in 0..(w.max(h) / step).ceil().min(512.) as usize {
                        let x = i as f32 * step;
                        f.stroke(&Path::line(Point::new(x, 0.), Point::new(x, h)), pen(alpha));
                        f.stroke(&Path::line(Point::new(0., x), Point::new(w, x)), pen(alpha))
                    }
                }
                Pattern::Contours(alpha, zoom, seed) => {
                    let (cx, cy) = if w < 300. {
                        (w * 0.25, h * 0.71)
                    } else {
                        (w * 0.84, 12.)
                    };
                    for i in 1..25 {
                        let r = i as f32 * 6. * zoom;
                        let path = Path::new(|p| {
                            for j in 0..=100 {
                                let t = j as f32 * std::f32::consts::TAU / 100.;
                                let q = r
                                    * (1.
                                        + 0.16 * (t * 3. + seed).sin()
                                        + 0.075 * (t * 5. + r * 0.01).cos());
                                let point =
                                    Point::new(cx + q * t.cos() * 1.42, cy + q * t.sin() * 0.82);
                                if j == 0 {
                                    p.move_to(point)
                                } else {
                                    p.line_to(point)
                                }
                            }
                            p.close()
                        });
                        f.stroke(&path, pen(alpha * (1. - i as f32 / 26.)));
                    }
                }
            }
        })]
    }
}
