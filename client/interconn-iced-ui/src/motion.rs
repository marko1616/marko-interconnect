//! Draw-only motion. Iced still owns hit testing, keyboard/overlay delivery and messages.
//! Render state belongs to each widget tree, never the network model.
use super::{
    model::{NavPage, Verdict},
    Message, Palette,
};
use iced::{
    advanced::{
        layout, mouse, overlay,
        renderer::{self, Renderer as _},
        widget::{tree, Operation, Tree},
        Clipboard, Layout, Shell, Widget,
    },
    event,
    widget::button,
    window, Background, Color, Element, Event, Length, Padding, Rectangle, Renderer, Size, Theme,
    Transformation, Vector,
};
use serde_json::Value;
use std::{
    cell::Cell,
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy)]
pub struct Timing {
    ms: u32,
    curve: [f32; 4],
}
impl Timing {
    fn parse(v: &Value, default: Self, max: u32) -> Result<Self, String> {
        if v.is_null() {
            return Ok(default);
        }
        let ms = v["time"]
            .as_u64()
            .filter(|&n| n <= max as u64)
            .ok_or("Invalid motion time")? as u32;
        let curve = serde_json::from_value::<[f32; 4]>(v["curve"].clone())
            .map_err(|_| "Expected cubic-bezier coordinates")?;
        if !curve.iter().all(|n| (0.0..=1.0).contains(n)) {
            return Err("Motion coordinates out of range".into());
        }
        Ok(Self { ms, curve })
    }
    fn phase(self, elapsed: Duration) -> f32 {
        if self.ms == 0 {
            return 1.;
        }
        (elapsed.as_secs_f32() * 1000. / self.ms as f32).min(1.)
    }
    fn ease(self, x: f32) -> f32 {
        if x <= 0. || x >= 1. {
            return x.clamp(0., 1.);
        }
        let [a, b, c, d] = self.curve;
        let cubic = |u: f32, v: f32, t: f32| 3. * (1. - t) * t * ((1. - t) * u + t * v) + t * t * t;
        // CSS time is the x coordinate, not the Bezier parameter.
        let (mut lo, mut hi) = (0., 1.);
        for _ in 0..12 {
            let mid = (lo + hi) * 0.5;
            if cubic(a, c, mid) < x {
                lo = mid
            } else {
                hi = mid
            }
        }
        cubic(b, d, (hi + lo) * 0.5)
    }
}
#[derive(Debug, Clone, Copy)]
pub struct Motion {
    short: Timing,
    reveal: Timing,
    pulse: Timing,
    shift: f32,
    label: f32,
    press: f32,
}
impl Motion {
    pub const DEFAULT: Self = Self {
        short: Timing {
            ms: 140,
            curve: [0.2, 0., 0., 1.],
        },
        reveal: Timing {
            ms: 190,
            curve: [0.16, 1., 0.3, 1.],
        },
        pulse: Timing {
            ms: 1250,
            curve: [0.35, 0., 0.25, 1.],
        },
        shift: 0.,
        label: 3.,
        press: 0.97,
    };
    pub fn parse(t: &Value) -> Result<Self, String> {
        let v = &t["motion"];
        if !(v.is_object() || v.is_null()) {
            return Err("Invalid motion".into());
        }
        let c = &t["components"];
        let base = Self::DEFAULT;
        let number = |x: &Value, f: f32, min: f32, max: f32| {
            if x.is_null() {
                Ok(f)
            } else {
                x.as_f64()
                    .map(|x| x as f32)
                    .filter(|x| (min..=max).contains(x))
                    .ok_or("Invalid control motion")
            }
        };
        let primary = &c["primary"]["states"];
        let pulse = Timing::parse(&v["pulse"], base.pulse, 10000)?;
        if (1..300).contains(&pulse.ms) {
            return Err("Pulse must be disabled or at least 300 ms".into());
        }
        Ok(Self {
            short: Timing::parse(&v["short"], base.short, 1000)?,
            reveal: Timing::parse(&v["reveal"], base.reveal, 1500)?,
            pulse,
            shift: number(&c["navItem"]["states"]["hover"]["shift"], 0., -8., 8.)?,
            label: number(&primary["hover"]["labelShift"], 3., -8., 8.)?,
            press: number(&primary["pressed"]["scale"], 0.97, 0.9, 1.)?,
        })
    }
    pub fn reduce(&mut self) {
        self.short.ms = 0;
        self.reveal.ms = 0;
        self.pulse.ms = 0;
    }
}

#[derive(Clone, Copy)]
enum Tween {
    Rest(f32),
    Moving { from: f32, to: f32, start: Instant },
}
impl Tween {
    fn sample(self, now: Instant, t: Timing) -> (f32, bool) {
        match self {
            Self::Rest(x) => (x, false),
            Self::Moving { from, to, start } => {
                let x = t.phase(now.saturating_duration_since(start));
                (from + (to - from) * t.ease(x), x < 1.)
            }
        }
    }
    fn aim(&mut self, on: bool, now: Instant, t: Timing) {
        let to = if on { 1. } else { 0. };
        let (from, live) = self.sample(now, t);
        let target = match *self {
            Self::Rest(x) => x,
            Self::Moving { to, .. } => to,
        };
        if t.ms == 0 || from == to {
            *self = Self::Rest(to)
        } else if to != target || !live {
            *self = Self::Moving {
                from,
                to,
                start: now,
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Control,
    Page(NavPage),
    Notice(u64, Verdict, bool),
}
struct State {
    key: Kind,
    start: Option<Instant>,
    hover: Tween,
    down: Tween,
}
impl State {
    fn new(key: Kind) -> Self {
        Self {
            key,
            start: None,
            hover: Tween::Rest(0.),
            down: Tween::Rest(0.),
        }
    }
    fn elapsed(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.start.unwrap_or(now))
    }
}
struct Surface<'a> {
    child: Element<'a, Message>,
    kind: Kind,
    motion: Motion,
    ink: Color,
    fill: Color,
    background: Option<[button::Style; 2]>,
    hover: Option<Rc<Cell<f32>>>,
    shift: f32,
    press: f32,
    mark: bool,
}
impl<'a> Surface<'a> {
    fn new(p: Palette, child: Element<'a, Message>, kind: Kind) -> Self {
        Self {
            child,
            kind,
            motion: p.motion,
            ink: p.primary,
            fill: p.canvas_bg,
            background: None,
            hover: None,
            shift: 0.,
            press: 1.,
            mark: false,
        }
    }
}
pub fn page(p: Palette, key: NavPage, content: Element<'_, Message>) -> Element<'_, Message> {
    Element::new(Surface::new(p, content, Kind::Page(key)))
}
pub fn notice<'a>(
    p: Palette,
    when: u64,
    result: Verdict,
    expanded: bool,
    ink: Color,
    content: Element<'a, Message>,
) -> Element<'a, Message> {
    let mut s = Surface::new(p, content, Kind::Notice(when, result, expanded));
    s.ink = ink;
    Element::new(s)
}

pub(super) struct Control<'a> {
    inner: button::Button<'a, Message>,
    p: Palette,
    amount: Rc<Cell<f32>>,
    enabled: bool,
    selected: bool,
    shift: f32,
    primary: bool,
    mark: bool,
}
pub fn control<'a>(p: Palette, content: impl Into<Element<'a, Message>>) -> Control<'a> {
    Control {
        inner: iced::widget::button(content),
        p,
        amount: Rc::new(Cell::new(0.)),
        enabled: false,
        selected: false,
        shift: 0.,
        primary: false,
        mark: false,
    }
}
fn mix(a: Color, b: Color, t: f32) -> Color {
    let f = |x, y| x + (y - x) * t;
    Color::from_rgba(f(a.r, b.r), f(a.g, b.g), f(a.b, b.b), f(a.a, b.a))
}
fn blend(mut a: button::Style, b: button::Style, t: f32) -> button::Style {
    if t >= 1. {
        return b;
    }
    if t <= 0. {
        return a;
    }
    if let (Some(Background::Color(x)), Some(Background::Color(y))) = (a.background, b.background) {
        let x = if x.a == 0. { Color { a: 0., ..y } } else { x };
        a.background = Some(mix(x, y, t).into());
    }
    a.text_color = mix(a.text_color, b.text_color, t);
    a.border.color = mix(a.border.color, b.border.color, t);
    a.border.radius = (a.border.radius.top_left * (1. - t) + b.border.radius.top_left * t).into();
    a
}
impl<'a> Control<'a> {
    pub fn height(mut self, h: impl Into<Length>) -> Self {
        self.inner = self.inner.height(h);
        self
    }
    pub fn width(mut self, w: impl Into<Length>) -> Self {
        self.inner = self.inner.width(w);
        self
    }
    pub fn padding(mut self, d: impl Into<Padding>) -> Self {
        self.inner = self.inner.padding(d);
        self
    }
    pub fn on_press(self, m: Message) -> Self {
        self.on_press_maybe(Some(m))
    }
    pub fn on_press_maybe(mut self, m: Option<Message>) -> Self {
        self.enabled = m.is_some();
        self.inner = self.inner.on_press_maybe(m);
        self
    }
    pub fn navigation(mut self, selected: bool) -> Self {
        self.shift = self.p.motion.shift;
        self.selected = selected;
        self
    }
    pub fn marked(mut self) -> Self {
        self.mark = true;
        self.primary()
    }
    pub fn primary(mut self) -> Self {
        self.shift = self.p.motion.label;
        self.primary = true;
        self
    }
    pub fn style(mut self, f: impl Fn(&Theme, button::Status) -> button::Style + 'a) -> Self {
        let value = self.amount.clone();
        let separate = self.primary && self.p.motion.short.ms > 0;
        self.inner = self.inner.style(move |theme, status| {
            use button::Status::*;
            if matches!(status, Disabled) {
                return f(theme, status);
            }
            let mut style = blend(f(theme, Active), f(theme, Hovered), value.get());
            if separate {
                style.background = None;
                style.border.width = 0.;
            }
            style
        });
        self
    }
}
impl<'a> From<Control<'a>> for Element<'a, Message> {
    fn from(c: Control<'a>) -> Self {
        let mut s = Surface::new(c.p, c.inner.into(), Kind::Control);
        if c.enabled && !c.selected {
            s.hover = Some(c.amount);
            s.shift = c.shift;
            s.mark = c.mark;
            if c.primary && c.p.motion.short.ms > 0 {
                let style = super::theme::primary_btn(c.p);
                let t = c.p.iced_theme();
                s.background = Some([
                    style(&t, button::Status::Active),
                    style(&t, button::Status::Hovered),
                ]);
            }
            s.press = if c.primary { c.p.motion.press } else { 0.98 };
            s.ink = c.p.skin.map_or(Color::WHITE, |s| s.on_action);
        }
        Element::new(s)
    }
}
impl Widget<Message, Theme, Renderer> for Surface<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }
    fn state(&self) -> tree::State {
        tree::State::new(State::new(self.kind))
    }
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.child)]
    }
    fn diff(&self, tree: &mut Tree) {
        let st = tree.state.downcast_mut::<State>();
        if self.kind != st.key {
            *st = State::new(self.kind)
        }
        tree.diff_children(std::slice::from_ref(&self.child))
    }
    fn size(&self) -> Size<Length> {
        self.child.as_widget().size()
    }
    fn size_hint(&self) -> Size<Length> {
        self.child.as_widget().size_hint()
    }
    fn layout(&self, tree: &mut Tree, r: &Renderer, l: &layout::Limits) -> layout::Node {
        self.child.as_widget().layout(&mut tree.children[0], r, l)
    }
    fn operate(&self, tree: &mut Tree, l: Layout<'_>, r: &Renderer, op: &mut dyn Operation) {
        self.child
            .as_widget()
            .operate(&mut tree.children[0], l, r, op)
    }
    fn mouse_interaction(
        &self,
        tree: &Tree,
        l: Layout<'_>,
        c: mouse::Cursor,
        v: &Rectangle,
        r: &Renderer,
    ) -> mouse::Interaction {
        self.child
            .as_widget()
            .mouse_interaction(&tree.children[0], l, c, v, r)
    }
    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        l: Layout<'_>,
        r: &Renderer,
        t: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.child
            .as_widget_mut()
            .overlay(&mut tree.children[0], l, r, t)
    }
    fn on_event(
        &mut self,
        tree: &mut Tree,
        e: Event,
        l: Layout<'_>,
        c: mouse::Cursor,
        r: &Renderer,
        clip: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        v: &Rectangle,
    ) -> event::Status {
        let st = tree.state.downcast_mut::<State>();
        let now = Instant::now();
        let m = self.motion;
        let mut live = false;
        if self.hover.is_some() {
            let over = c.is_over(l.bounds()) && c.is_over(*v);
            st.hover.aim(over, now, m.short);
            match &e {
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) if over => {
                    st.down.aim(true, now, m.short)
                }
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
                | Event::Window(window::Event::Unfocused) => st.down.aim(false, now, m.short),
                _ if !over => st.down.aim(false, now, m.short),
                _ => {}
            }
            live = st.hover.sample(now, m.short).1 || st.down.sample(now, m.short).1;
        } else if self.kind != Kind::Control {
            st.start.get_or_insert(now);
            live = m.reveal.phase(st.elapsed(now)) < 1.
                || (matches!(self.kind, Kind::Notice(_, Verdict::Pending, _)) && m.pulse.ms > 0)
        }
        if live && l.bounds().intersects(v) {
            shell.request_redraw(window::RedrawRequest::NextFrame)
        }
        self.child
            .as_widget_mut()
            .on_event(&mut tree.children[0], e, l, c, r, clip, shell, v)
    }
    fn draw(
        &self,
        tree: &Tree,
        r: &mut Renderer,
        t: &Theme,
        style: &renderer::Style,
        l: Layout<'_>,
        c: mouse::Cursor,
        v: &Rectangle,
    ) {
        let st = tree.state.downcast_ref::<State>();
        let now = Instant::now();
        let b = l.bounds();
        let draw = |r: &mut Renderer| {
            self.child
                .as_widget()
                .draw(&tree.children[0], r, t, style, l, c, v)
        };
        let paint = |r: &mut Renderer, bounds: Rectangle, color: Color| {
            if let Some(bounds) = bounds.intersection(v) {
                r.fill_quad(
                    renderer::Quad {
                        bounds,
                        ..Default::default()
                    },
                    color,
                );
            }
        };
        let m = self.motion;
        if self.kind == Kind::Control {
            let Some(cell) = &self.hover else {
                return draw(r);
            };
            let a = st.hover.sample(now, m.short).0;
            cell.set(a);
            if m.short.ms == 0 {
                return draw(r);
            }
            let press = st.down.sample(now, m.short).0;
            let scale = 1. - (1. - self.press) * press;
            let dx = self.shift * a;
            let center = b.center();
            let offset = Transformation::translate(center.x, center.y)
                * Transformation::scale(scale)
                * Transformation::translate(-center.x, -center.y);
            let paint_control = |r: &mut Renderer| {
                if let Some([from, to]) = self.background {
                    let bg = blend(from, to, a);
                    if let Some(fill) = bg.background {
                        r.fill_quad(
                            renderer::Quad {
                                bounds: b,
                                border: bg.border,
                                shadow: bg.shadow,
                            },
                            fill,
                        );
                    }
                }
                if self.mark {
                    use iced::advanced::graphics::geometry::Renderer as _;
                    use iced::widget::canvas::{Frame, Path};
                    // The HTML action's leading rule unfolds into a wedge, not a replacement app icon.
                    let mut frame = Frame::new(r, Size::new(12., 16.));
                    let path = Path::new(|path| {
                        path.move_to(iced::Point::ORIGIN);
                        path.line_to(iced::Point::new(4. * (1. - a), 0.));
                        path.line_to(iced::Point::new(4. + 7. * a, 7.5));
                        path.line_to(iced::Point::new(4. * (1. - a), 15.));
                        path.line_to(iced::Point::new(0., 15.));
                        path.close()
                    });
                    frame.fill(&path, self.ink);
                    r.with_translation(Vector::new(b.x + 15. + 3.5 * a, center.y - 7.5), |r| {
                        r.draw_geometry(frame.into_geometry())
                    });
                }
                if dx != 0. {
                    r.with_translation(Vector::new(dx, 0.), draw)
                } else {
                    draw(r)
                }
            };
            if press != 0. {
                r.with_transformation(offset, paint_control)
            } else {
                paint_control(r)
            }
            return;
        }
        let elapsed = st.elapsed(now);
        let progress = m.reveal.ease(m.reveal.phase(elapsed));
        if progress < 1. {
            r.with_translation(Vector::new(0., (1. - progress) * 6.), draw);
            paint(
                r,
                b,
                Color {
                    a: (1. - progress) * 0.62,
                    ..self.fill
                },
            );
        } else {
            draw(r)
        }
        if let Kind::Notice(_, verdict, _) = self.kind {
            let track = Rectangle {
                x: b.x + 1.,
                y: b.y + b.height - 4.,
                width: (b.width - 2.).max(0.),
                height: 3.,
            };
            if verdict == Verdict::Pending {
                paint(
                    r,
                    track,
                    Color {
                        a: 0.17,
                        ..self.ink
                    },
                );
                if m.pulse.ms > 0 {
                    let phase = (elapsed.as_secs_f32() * 500. / m.pulse.ms as f32).fract();
                    let x = m.pulse.ease(1. - (2. * phase - 1.).abs());
                    let width = track.width * 0.28;
                    let slug = Rectangle {
                        x: track.x + (track.width - width) * x,
                        width,
                        ..track
                    };
                    if let Some(part) = slug.intersection(&track) {
                        paint(r, part, self.ink)
                    }
                }
            } else if progress < 1. {
                paint(
                    r,
                    Rectangle {
                        width: track.width * progress,
                        ..track
                    },
                    Color {
                        a: 1. - progress,
                        ..self.ink
                    },
                )
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hover_reverses_in_place_and_settles() {
        let start = Instant::now();
        let timing = Motion::DEFAULT.short;
        let mut a = Tween::Rest(0.);
        a.aim(true, start, timing);
        let mid = start + Duration::from_millis(48);
        let before = a.sample(mid, timing);
        assert!(before.0 > 0. && before.0 < 1. && before.1);
        a.aim(false, mid, timing);
        assert_eq!(before, a.sample(mid, timing));
        assert_eq!(a.sample(mid + Duration::from_secs(1), timing), (0., false));
    }
    #[test]
    fn validate_motion_and_snap_reduced() {
        let mut m = Motion::DEFAULT;
        m.reduce();
        let now = Instant::now();
        let mut h = Tween::Rest(0.);
        h.aim(true, now, m.short);
        assert_eq!(h.sample(now, m.short), (1., false));
        assert_eq!(m.reveal.phase(Duration::ZERO), 1.);
        assert_eq!(m.pulse.ms, 0);
        for bad in [
            serde_json::json!({"time":5000,"curve":[0,0,0,1]}),
            serde_json::json!({"time":15,"curve":[2,0,1,1]}),
        ] {
            assert!(Motion::parse(&serde_json::json!({"motion":{"short":bad}})).is_err())
        }
    }
}
