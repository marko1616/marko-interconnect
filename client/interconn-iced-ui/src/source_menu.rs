//! A compact anchor with a wider, right-aligned list. Hover is deliberately
//! independent of the committed source, unlike the stock pick-list highlight.
use super::*;
use iced::{
    advanced::{
        layout, mouse, overlay, renderer,
        widget::{tree, Tree},
        Clipboard, Layout, Shell, Widget,
    },
    event, keyboard, touch,
    widget::canvas::{self, Frame, Geometry, Path, Stroke},
    window, Border, Event, Point, Rectangle, Renderer, Shadow, Vector,
};

pub(super) fn picker(p: Palette, selected: Launch, width: f32) -> Element<'static, Message> {
    let label = |source| match source {
        Launch::Cached => i18n::pick(p.zh, "Cached", "缓存"),
        Launch::Latest => i18n::pick(p.zh, "Latest", "最新"),
    };
    let caption = |source| text(label(source)).size(13).font(font_ui(Weight::Medium));
    let radius = p.skin.map_or(6., |s| s.radius);
    let anchor = container(
        row![
            caption(selected),
            horizontal_space(),
            canvas(Chevron(p.text_secondary)).width(12).height(9)
        ]
        .align_y(Alignment::Center),
    )
    .padding([7, 10])
    .width(width)
    .height(31);
    let option = |source| {
        let current = selected == source;
        let (bg, fg) = p
            .skin
            .map_or((p.primary, Color::WHITE), |s| (s.action, s.on_action));
        let dot = if current { fg } else { Color::TRANSPARENT };
        motion::control(
            p,
            row![
                caption(source),
                horizontal_space(),
                container(Space::new(6, 6)).style(theme::status_dot(dot))
            ]
            .align_y(Alignment::Center),
        )
        .padding([9, 10])
        .width(Length::Fill)
        .height(36)
        .on_press(Message::ChooseSource(source))
        .style(move |_, state| {
            let hover = matches!(state, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(
                    if current {
                        bg
                    } else if hover {
                        p.card_alt_bg
                    } else {
                        p.card_bg
                    }
                    .into(),
                ),
                text_color: if current { fg } else { p.text_primary },
                border: Border {
                    radius: radius.into(),
                    ..Border::default()
                },
                ..Default::default()
            }
        })
    };
    let panel = container(iced::widget::column![
        option(Launch::Cached),
        option(Launch::Latest)
    ])
    .padding(5)
    .width(178)
    .style(move |_| iced::widget::container::Style {
        background: Some(p.card_bg.into()),
        border: Border {
            width: 1.,
            radius: radius.into(),
            color: p.border_strong,
        },
        shadow: Shadow {
            color: Color::from_rgba(0., 0., 0., 0.15),
            offset: Vector::new(0., 8.),
            blur_radius: 22.,
        },
        ..Default::default()
    });
    Element::new(SourceMenu {
        palette: p,
        anchor: anchor.into(),
        panel: panel.into(),
    })
}

struct Chevron(Color);
impl canvas::Program<Message> for Chevron {
    type State = ();
    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        _: &Theme,
        b: Rectangle,
        _: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut f = Frame::new(renderer, b.size());
        let v = Path::new(|p| {
            p.move_to(Point::new(1.5, 2.));
            p.line_to(Point::new(6., 6.5));
            p.line_to(Point::new(10.5, 2.));
        });
        f.stroke(&v, Stroke::default().with_color(self.0).with_width(1.5));
        vec![f.into_geometry()]
    }
}

struct SourceMenu {
    palette: Palette,
    anchor: Element<'static, Message>,
    panel: Element<'static, Message>,
}
#[derive(Default)]
struct State {
    open: bool,
}
fn press(e: &Event) -> bool {
    matches!(
        e,
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
            | Event::Touch(touch::Event::FingerPressed { .. })
    )
}

impl Widget<Message, Theme, Renderer> for SourceMenu {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }
    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.anchor), Tree::new(&self.panel)]
    }
    fn diff(&self, t: &mut Tree) {
        t.diff_children(&[&self.anchor, &self.panel])
    }
    fn size(&self) -> Size<Length> {
        self.anchor.as_widget().size()
    }
    fn layout(&self, t: &mut Tree, r: &Renderer, l: &layout::Limits) -> layout::Node {
        self.anchor.as_widget().layout(&mut t.children[0], r, l)
    }
    fn draw(
        &self,
        t: &Tree,
        r: &mut Renderer,
        theme: &Theme,
        s: &renderer::Style,
        l: Layout<'_>,
        c: mouse::Cursor,
        v: &Rectangle,
    ) {
        use iced::advanced::Renderer as _;
        let p = self.palette;
        let hover = t.state.downcast_ref::<State>().open || c.is_over(l.bounds());
        let bg = if hover {
            p.card_alt_bg
        } else {
            Color {
                r: p.card_bg.r * 0.65 + p.card_alt_bg.r * 0.35,
                g: p.card_bg.g * 0.65 + p.card_alt_bg.g * 0.35,
                b: p.card_bg.b * 0.65 + p.card_alt_bg.b * 0.35,
                a: 1.,
            }
        };
        r.fill_quad(
            renderer::Quad {
                bounds: l.bounds(),
                border: Border {
                    width: 1.,
                    color: if hover { p.border_strong } else { p.border },
                    radius: p.skin.map_or(6., |s| s.radius).into(),
                },
                ..Default::default()
            },
            bg,
        );
        self.anchor
            .as_widget()
            .draw(&t.children[0], r, theme, s, l, c, v)
    }
    fn mouse_interaction(
        &self,
        _: &Tree,
        l: Layout<'_>,
        c: mouse::Cursor,
        v: &Rectangle,
        _: &Renderer,
    ) -> mouse::Interaction {
        if c.is_over(l.bounds()) && c.is_over(*v) {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::None
        }
    }
    fn on_event(
        &mut self,
        t: &mut Tree,
        e: Event,
        l: Layout<'_>,
        c: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn Clipboard,
        s: &mut Shell<'_, Message>,
        v: &Rectangle,
    ) -> event::Status {
        if press(&e) && c.is_over(l.bounds()) && c.is_over(*v) {
            let state = t.state.downcast_mut::<State>();
            state.open = !state.open;
            s.invalidate_layout();
            return event::Status::Captured;
        }
        event::Status::Ignored
    }
    fn overlay<'a>(
        &'a mut self,
        t: &'a mut Tree,
        l: Layout<'_>,
        _: &Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'a, Message, Theme, Renderer>> {
        let state = t.state.downcast_mut::<State>();
        if !state.open {
            return None;
        }
        Some(overlay::Element::new(Box::new(Popup {
            anchor: l.bounds() + translation,
            panel: &mut self.panel,
            tree: &mut t.children[1],
            state,
        })))
    }
}

struct Popup<'a> {
    anchor: Rectangle,
    panel: &'a mut Element<'static, Message>,
    tree: &'a mut Tree,
    state: &'a mut State,
}
fn origin(anchor: Rectangle, panel: Size, screen: Size) -> Point {
    let below = anchor.y + anchor.height + 3.;
    let y = if below + panel.height <= screen.height {
        below
    } else {
        anchor.y - panel.height - 3.
    };
    Point::new(
        (anchor.x + anchor.width - panel.width).clamp(0., (screen.width - panel.width).max(0.)),
        y.clamp(0., (screen.height - panel.height).max(0.)),
    )
}
impl overlay::Overlay<Message, Theme, Renderer> for Popup<'_> {
    fn layout(&mut self, r: &Renderer, bounds: Size) -> layout::Node {
        let node =
            self.panel
                .as_widget()
                .layout(self.tree, r, &layout::Limits::new(Size::ZERO, bounds));
        let offset = origin(self.anchor, node.size(), bounds);
        node.move_to(offset)
    }
    fn draw(
        &self,
        r: &mut Renderer,
        theme: &Theme,
        s: &renderer::Style,
        l: Layout<'_>,
        c: mouse::Cursor,
    ) {
        self.panel
            .as_widget()
            .draw(self.tree, r, theme, s, l, c, &l.bounds())
    }
    fn mouse_interaction(
        &self,
        l: Layout<'_>,
        c: mouse::Cursor,
        v: &Rectangle,
        r: &Renderer,
    ) -> mouse::Interaction {
        self.panel
            .as_widget()
            .mouse_interaction(self.tree, l, c, v, r)
    }
    fn on_event(
        &mut self,
        e: Event,
        l: Layout<'_>,
        c: mouse::Cursor,
        r: &Renderer,
        clip: &mut dyn Clipboard,
        s: &mut Shell<'_, Message>,
    ) -> event::Status {
        let close = matches!(
            &e,
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(keyboard::key::Named::Escape),
                ..
            }) | Event::Window(window::Event::Unfocused)
        ) || (press(&e) && !c.is_over(l.bounds()));
        if close {
            self.state.open = false;
            s.invalidate_layout();
            return event::Status::Captured;
        }
        let status =
            self.panel
                .as_widget_mut()
                .on_event(self.tree, e, l, c, r, clip, s, &l.bounds());
        if !s.is_empty() {
            self.state.open = false;
            s.invalidate_layout();
        }
        status
    }
}

#[test]
fn aligns_to_right_and_flips_above_bottom_edge() {
    let panel = Size::new(178., 82.);
    let screen = Size::new(860., 580.);
    let mut anchor = Rectangle::new(Point::new(430., 180.), Size::new(82., 31.));
    assert_eq!(origin(anchor, panel, screen), Point::new(334., 214.));
    anchor.y = 495.;
    assert_eq!(origin(anchor, panel, screen), Point::new(334., 410.));
}
