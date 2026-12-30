//! One client-drawn title bar, using the same palette as the rest of the viewport.
use crate::theme::{palette, Palette};
use egui::{
    pos2, vec2, Align, Color32, CursorIcon, Pos2, Rect, ResizeDirection, Sense, Stroke, Ui,
    ViewportCommand as Cmd,
};

const HEIGHT: f32 = 48.;
const BUTTON: f32 = 46.;
const BORDER: f32 = 5.;
const TOOL_GAP: f32 = 12.;
pub(super) const THEME_BUTTON: egui::Vec2 = vec2(82., 32.);

fn theme_left(window_buttons_left: f32) -> f32 {
    window_buttons_left - TOOL_GAP - THEME_BUTTON.x
}
#[derive(Clone, Copy, PartialEq)]
enum Action {
    Minimize,
    Maximize,
    Restore,
    Close,
}
impl Action {
    fn command(self) -> Cmd {
        match self {
            Self::Minimize => Cmd::Minimized(true),
            Self::Maximize => Cmd::Maximized(true),
            Self::Restore => Cmd::Maximized(false),
            Self::Close => Cmd::Close,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Minimize => "最小化",
            Self::Maximize => "最大化",
            Self::Restore => "还原",
            Self::Close => "关闭",
        }
    }
}
fn button(ui: &mut Ui, rect: Rect, action: Action, pal: Palette) {
    let r = ui.interact(rect, ui.scope_id().with(action.label()), Sense::click());
    r.widget_info(|| {
        egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), action.label())
    });
    let p = ui.painter();
    let mut color = pal.ink;
    if r.hovered() || r.has_focus() || r.is_pointer_button_down_on() {
        let down = r.is_pointer_button_down_on();
        let bg = if action == Action::Close {
            color = Color32::WHITE;
            if down {
                Color32::from_rgb(173, 22, 37)
            } else {
                Color32::from_rgb(196, 43, 28)
            }
        } else if ui.visuals().dark_mode {
            Color32::from_white_alpha(if down { 22 } else { 35 })
        } else {
            Color32::from_black_alpha(if down { 14 } else { 25 })
        };
        p.rect_filled(rect, 0, bg);
    }
    let c = rect.center();
    let s = Stroke::new(1.15, color);
    let line = |a, b| p.line_segment([c + a, c + b], s);
    match action {
        Action::Minimize => {
            line(vec2(-5., 0.), vec2(5., 0.));
        }
        Action::Maximize => {
            p.rect_stroke(
                Rect::from_center_size(c, vec2(10., 10.)),
                1,
                s,
                egui::StrokeKind::Middle,
            );
        }
        Action::Restore => {
            p.rect_stroke(
                Rect::from_center_size(c + vec2(-1., 1.), vec2(8., 8.)),
                1,
                s,
                egui::StrokeKind::Middle,
            );
            p.add(egui::Shape::line(
                vec![
                    c + vec2(-3., -3.),
                    c + vec2(-3., -5.),
                    c + vec2(5., -5.),
                    c + vec2(5., 3.),
                    c + vec2(3., 3.),
                ],
                s,
            ));
        }
        Action::Close => {
            line(vec2(-5., -5.), vec2(5., 5.));
            line(vec2(-5., 5.), vec2(5., -5.));
        }
    }
    if r.on_hover_text(action.label()).clicked() {
        ui.ctx().send_viewport_cmd(action.command());
    }
}
fn edge(rect: Rect, p: Pos2) -> Option<(ResizeDirection, CursorIcon)> {
    use ResizeDirection::*;
    if !rect.contains(p) {
        return None;
    }
    let x = if p.x < rect.left() + BORDER {
        -1
    } else if p.x > rect.right() - BORDER {
        1
    } else {
        0
    };
    let y = if p.y < rect.top() + BORDER {
        -1
    } else if p.y > rect.bottom() - BORDER {
        1
    } else {
        0
    };
    Some(match (x, y) {
        (-1, -1) => (NorthWest, CursorIcon::ResizeNwSe),
        (1, 1) => (SouthEast, CursorIcon::ResizeNwSe),
        (1, -1) => (NorthEast, CursorIcon::ResizeNeSw),
        (-1, 1) => (SouthWest, CursorIcon::ResizeNeSw),
        (-1, 0) => (West, CursorIcon::ResizeHorizontal),
        (1, 0) => (East, CursorIcon::ResizeHorizontal),
        (0, -1) => (North, CursorIcon::ResizeVertical),
        (0, 1) => (South, CursorIcon::ResizeVertical),
        _ => return None,
    })
}

/// Use the current client size, including during synchronous Windows resize
/// messages. Leave the theme button and window controls to egui.
pub(super) fn hit_test(size: egui::Vec2, pos: Pos2, maximized: bool) -> Option<u32> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCAPTION, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT,
        HTTOPRIGHT,
    };
    if pos.x < 0. || pos.y < 0. || pos.x >= size.x || pos.y >= size.y {
        return None;
    }
    if !maximized {
        if let Some((direction, _)) = edge(Rect::from_min_size(Pos2::ZERO, size), pos) {
            use ResizeDirection::*;
            return Some(match direction {
                NorthWest => HTTOPLEFT,
                North => HTTOP,
                NorthEast => HTTOPRIGHT,
                West => HTLEFT,
                East => HTRIGHT,
                SouthWest => HTBOTTOMLEFT,
                South => HTBOTTOM,
                SouthEast => HTBOTTOMRIGHT,
            });
        }
    }
    let border = if maximized { 0. } else { BORDER };
    (pos.y < HEIGHT && pos.x < theme_left(size.x - border - 3. * BUTTON)).then_some(HTCAPTION)
}

const LOGO: &[u8; 64 * 64 * 4] = include_bytes!(concat!(env!("OUT_DIR"), "/uacalm.rgba"));

fn title_icon(ctx: &egui::Context) -> egui::TextureHandle {
    let id = egui::Id::unique("uacalm-logo");
    if let Some(icon) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return icon;
    }
    let icon = ctx.load_texture(
        "UACalm",
        egui::ColorImage::from_rgba_unmultiplied([64, 64], LOGO),
        egui::TextureOptions::LINEAR,
    );
    ctx.data_mut(|d| d.insert_temp(id, icon.clone()));
    icon
}

pub fn show(ui: &mut Ui, toolbar: impl FnOnce(&mut Ui)) {
    let pal = palette(ui);
    let maximized = ui.input(|i| i.viewport().maximized.unwrap_or(false));
    let toggle = if maximized {
        Action::Restore
    } else {
        Action::Maximize
    };
    let bounds = ui.max_rect();
    let border = if maximized { 0. } else { BORDER };
    let native = crate::desktop::native_caption();
    if !native && !maximized {
        if let Some((direction, cursor)) = ui
            .input(|i| i.pointer.hover_pos())
            .and_then(|p| edge(bounds, p))
        {
            ui.ctx().set_cursor_icon(cursor);
            if ui.input(|i| i.pointer.primary_pressed()) {
                ui.ctx().send_viewport_cmd(Cmd::BeginResize(direction));
            }
        }
    }
    // The caption shares the sidebar's frame layer (the window background painted in App::draw),
    // so under Acrylic the title bar stays as translucent as the frame, like Arke's top bar.
    egui::Panel::top("app-caption")
        .frame(egui::Frame::new().fill(Color32::TRANSPARENT))
        .exact_size(HEIGHT)
        .show(ui, |ui| {
            let full = ui.max_rect();
            let top = full.top();
            let mut right = full.right() - border;
            for action in [Action::Close, toggle, Action::Minimize] {
                let rect = Rect::from_min_max(
                    pos2(right - BUTTON, top + border),
                    pos2(right, top + HEIGHT),
                );
                button(ui, rect, action, pal);
                right -= BUTTON;
            }
            let tools = Rect::from_min_max(
                pos2(right - 390., top + 8.),
                pos2(right - TOOL_GAP, top + HEIGHT - 8.),
            );
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(tools)
                    .layout(egui::Layout::right_to_left(Align::Center)),
                toolbar,
            );
            let p = ui.painter();
            let logo =
                Rect::from_center_size(pos2(full.left() + 29., tools.center().y), vec2(30., 30.));
            p.image(
                title_icon(ui.ctx()).id(),
                logo,
                Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)),
                Color32::WHITE,
            );
            p.text(
                pos2(full.left() + 53., tools.center().y),
                egui::Align2::LEFT_CENTER,
                env!("CARGO_BIN_NAME"),
                egui::FontId::proportional(17.),
                pal.ink,
            );
            // The native frame handles dragging and double clicks immediately.
            if native {
                return;
            }
            let drag = Rect::from_min_max(
                pos2(full.left() + border, top + border),
                pos2(theme_left(right), top + HEIGHT),
            );
            let r = ui.interact(drag, ui.scope_id().with("move"), Sense::click_and_drag());
            if r.double_clicked() {
                ui.ctx().send_viewport_cmd(toggle.command());
            } else if r.drag_started_by(egui::PointerButton::Primary) {
                ui.ctx().send_viewport_cmd(Cmd::StartDrag);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Context, Event, PointerButton, RawInput, ViewportId};

    #[test]
    fn title_icon_is_transparent_at_the_edges_and_reused_between_frames() {
        assert_eq!(env!("CARGO_BIN_NAME"), "UACalm");
        assert_eq!(LOGO[3], 0);
        assert_eq!(LOGO[(32 * 64 + 32) * 4 + 3], 255);
        let ctx = Context::default();
        let id = title_icon(&ctx).id();
        ctx.set_visuals(egui::Visuals::light());
        assert_eq!(title_icon(&ctx).id(), id);
    }

    fn frame(ctx: &Context, max: bool, event: Event) -> Vec<Cmd> {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900., 560.))),
            events: vec![event],
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&ViewportId::ROOT)
            .unwrap()
            .maximized = Some(max);
        let mut out = ctx.run_ui(input, |ui| {
            show(ui, |ui| {
                ui.label("工具");
            })
        });
        out.textures_delta.clear();
        out.viewport_output
            .remove(&ViewportId::ROOT)
            .unwrap()
            .commands
            .to_vec()
    }
    fn press(pos: Pos2, pressed: bool) -> Event {
        Event::PointerButton {
            pos,
            pressed,
            button: PointerButton::Primary,
            modifiers: Default::default(),
        }
    }
    fn click(ctx: &Context, max: bool, pos: Pos2) -> Vec<Cmd> {
        frame(ctx, max, Event::PointerMoved(pos));
        frame(ctx, max, press(pos, true));
        frame(ctx, max, press(pos, false))
    }
    #[test]
    fn caption_buttons() {
        for (x, max, expected) in [
            (872., false, Cmd::Close),
            (826., false, Cmd::Maximized(true)),
            (826., true, Cmd::Maximized(false)),
            (780., false, Cmd::Minimized(true)),
        ] {
            let ctx = Context::default();
            let cmds = click(&ctx, max, pos2(x, 24.));
            assert!(cmds.contains(&expected), "{x} {cmds:?}");
        }
    }
    #[test]
    fn native_drag_stops_before_the_theme_and_window_buttons() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{HTCAPTION, HTTOPLEFT};
        let size = vec2(900., 560.);
        for max in [true, false] {
            for x in [20., 160., 660.] {
                assert_eq!(hit_test(size, pos2(x, 24.), max), Some(HTCAPTION));
            }
            for x in [670., 704., 744., 780., 826., 872.] {
                assert_eq!(hit_test(size, pos2(x, 24.), max), None);
            }
            assert_eq!(hit_test(size, pos2(200., HEIGHT), max), None);
            assert_eq!(hit_test(size, pos2(-1., 22.), max), None);
        }
        assert_eq!(hit_test(size, pos2(1., 1.), false), Some(HTTOPLEFT));
        assert_eq!(hit_test(size, pos2(1., 1.), true), Some(HTCAPTION));
    }

    #[test]
    fn drag_and_double_click() {
        let ctx = Context::default();
        let p = pos2(160., 24.);
        click(&ctx, false, p);
        assert!(click(&ctx, false, p).contains(&Cmd::Maximized(true)));
        let ctx = Context::default();
        frame(&ctx, false, Event::PointerMoved(p));
        frame(&ctx, false, press(p, true));
        assert!(
            frame(&ctx, false, Event::PointerMoved(p + vec2(40., 0.))).contains(&Cmd::StartDrag)
        );
    }
    #[test]
    fn resize_edges_and_maximized_window() {
        let rect = Rect::from_min_size(Pos2::ZERO, vec2(900., 560.));
        use ResizeDirection::*;
        for (x, y, d) in [
            (1., 1., NorthWest),
            (450., 1., North),
            (899., 1., NorthEast),
            (899., 250., East),
            (899., 559., SouthEast),
            (450., 559., South),
            (1., 559., SouthWest),
            (1., 250., West),
        ] {
            assert_eq!(edge(rect, pos2(x, y)).unwrap().0, d);
        }
        assert!(edge(rect, rect.center()).is_none());
        for max in [false, true] {
            let ctx = Context::default();
            let p = pos2(1., 250.);
            frame(&ctx, max, Event::PointerMoved(p));
            assert_eq!(
                frame(&ctx, max, press(p, true)).contains(&Cmd::BeginResize(West)),
                !max
            );
        }
    }
}
