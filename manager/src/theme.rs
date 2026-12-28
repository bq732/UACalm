use egui::{Color32 as C, RichText, Ui};
use std::sync::OnceLock;

pub static HAS_ICONS: OnceLock<bool> = OnceLock::new();
pub fn icon_text(glyph: &str, text: &str) -> String {
    if HAS_ICONS.get() == Some(&true) {
        format!("{glyph}  {text}")
    } else {
        text.into()
    }
}
#[derive(Clone, Copy)]
pub struct Palette {
    pub ink: C,
    pub mute: C,
    pub accent: C,
    pub on_accent: C,
    pub green: C,
    pub red: C,
    pub bg: C,
    pub line: C,
    pub tint: C,
    pub card: C,
    pub control: C,
    pub pane: C,
    pub base: C,
    pub good: C,
}
pub fn colors(dark: bool) -> Palette {
    let rgb = C::from_rgb;
    let glass = C::from_rgba_unmultiplied;
    if dark {
        Palette {
            ink: rgb(248, 248, 250),
            mute: rgb(196, 199, 206),
            accent: rgb(96, 205, 255),
            on_accent: rgb(4, 32, 47),
            green: rgb(107, 226, 162),
            red: rgb(255, 153, 161),
            bg: rgb(19, 20, 22),
            line: glass(255, 255, 255, 29),
            tint: rgb(41, 69, 88),
            // Match the light theme's card: the frame stays translucent (~0.60) while the
            // card is nearly solid on top (~0.93 combined over frame + pane), so cards never
            // read as transparent as the surrounding Acrylic frame.
            card: glass(44, 45, 48, 198),
            control: rgb(56, 58, 62),
            // Layers tuned like Arke's Acrylic material: the frame (sidebar + caption) is
            // the base layer at ~0.60 opacity; the content pane adds ~0.20 more on top
            // (combined ~0.68), so the blurred desktop stays faintly visible through both.
            // Colours follow Arke's near-black dark theme (ground #101012, paper #1e1f22).
            pane: glass(34, 34, 36, 52),
            base: glass(16, 16, 18, 153),
            good: rgb(34, 65, 54),
        }
    } else {
        Palette {
            ink: rgb(27, 30, 36),
            mute: rgb(82, 92, 106),
            accent: rgb(0, 103, 184),
            on_accent: C::WHITE,
            green: rgb(9, 111, 72),
            red: rgb(173, 35, 53),
            bg: rgb(235, 240, 247),
            line: glass(17, 31, 47, 32),
            tint: rgb(218, 236, 252),
            card: glass(255, 255, 255, 150),
            control: rgb(252, 253, 255),
            // Same Acrylic layering as the dark theme: frame ~0.48, content ~0.83 combined.
            pane: glass(248, 250, 254, 170),
            base: glass(236, 242, 250, 122),
            good: rgb(216, 244, 228),
        }
    }
}
pub fn palette(ui: &Ui) -> Palette {
    colors(ui.visuals().dark_mode)
}
pub fn install(ctx: &egui::Context, dark: bool) {
    let c = colors(dark);
    ctx.set_theme(if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    });
    ctx.set_visuals(if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    });
    ctx.global_style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8., 8.);
        s.spacing.button_padding = egui::vec2(12., 7.);
        s.spacing.interact_size.y = 32.;
        s.spacing.scroll = egui::style::ScrollStyle::solid();
        s.spacing.scroll.bar_width = 4.;
        s.spacing.scroll.foreground_color = true;
        s.spacing.window_margin = 20.into();
        s.spacing.menu_margin = 6.into();
        s.spacing.text_edit_width = 260.;
        for (style, size) in [
            (egui::TextStyle::Body, 14.),
            (egui::TextStyle::Button, 14.),
            (egui::TextStyle::Small, 13.),
            (egui::TextStyle::Heading, 24.),
        ] {
            s.text_styles
                .insert(style, egui::FontId::proportional(size));
        }
        let v = &mut s.visuals;
        v.panel_fill = c.bg;
        v.window_fill = if dark {
            C::from_rgba_unmultiplied(35, 36, 39, 250)
        } else {
            C::from_rgba_unmultiplied(251, 252, 254, 248)
        };
        v.window_stroke = egui::Stroke::new(1., c.line);
        v.extreme_bg_color = if dark {
            C::from_rgb(25, 26, 29)
        } else {
            C::WHITE
        };
        v.window_corner_radius = 8.into();
        v.menu_corner_radius = 8.into();
        v.selection.bg_fill = c.tint;
        v.selection.stroke = egui::Stroke::new(1.5, c.accent);

        v.hyperlink_color = c.accent;
        v.error_fg_color = c.red;
        v.widgets.noninteractive.fg_stroke.color = c.ink;
        v.widgets.noninteractive.bg_stroke.color = c.line;
        for (w, bg, fg, border) in [
            (&mut v.widgets.inactive, c.control, c.ink, c.line),
            (&mut v.widgets.active, c.tint, c.ink, c.accent),
            (&mut v.widgets.hovered, c.tint, c.accent, c.accent),
            (&mut v.widgets.open, c.tint, c.accent, c.line),
        ] {
            w.weak_bg_fill = bg;
            w.bg_fill = bg;
            w.fg_stroke.color = fg;
            w.bg_stroke = egui::Stroke::new(1., border);
            w.corner_radius = 4.into();
            w.expansion = 0.;
        }
    });
}
pub fn primary(ui: &mut Ui, label: &str) -> bool {
    let c = palette(ui);
    ui.add(
        egui::Button::new(RichText::new(label).color(c.on_accent))
            .fill(c.accent)
            .corner_radius(4),
    )
    .clicked()
}
pub fn surface(ui: &Ui) -> egui::Frame {
    let c = palette(ui);
    egui::Frame::new()
        .fill(c.card)
        .stroke(egui::Stroke::new(1., c.line))
        .corner_radius(8)
        .inner_margin(16)
}
pub fn badge(ui: &mut Ui, label: &str, good: bool) {
    let c = palette(ui);
    egui::Frame::new()
        .corner_radius(4)
        .inner_margin(egui::Margin::symmetric(9, 4))
        .fill(if good { c.good } else { c.tint })
        .show(ui, |ui| {
            ui.label(
                RichText::new(label)
                    .size(13.)
                    .color(if good { c.green } else { c.accent }),
            );
        });
}
pub fn title(ui: &mut Ui, title: &str, desc: &str) {
    let c = palette(ui);
    ui.label(RichText::new(title).color(c.ink).size(21.).strong());
    ui.label(RichText::new(desc).color(c.mute).size(14.));
    ui.add_space(4.);
}
pub fn tab(ui: &mut Ui, label: &str, selected: bool) -> bool {
    let c = palette(ui);
    let r = ui.add(
        egui::Button::new(RichText::new(label).color(if selected { c.ink } else { c.mute }))
            .frame_when_inactive(false),
    );
    if selected {
        let p = r.rect.center_bottom();
        ui.painter().rect_filled(
            egui::Rect::from_center_size(p, egui::vec2(24., 3.)),
            2,
            c.accent,
        );
    }
    r.clicked()
}

/// Keep the caption at the first line, including when the content wraps.
pub fn field(ui: &mut Ui, label: &str, body: impl FnOnce(&mut Ui)) {
    let c = palette(ui);
    let width = ui.available_width();
    ui.push_id(label, |ui| {
        if width < 400. {
            ui.label(RichText::new(label).strong().color(c.ink));
            ui.vertical(body);
        } else {
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(120., 0.),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(120.);
                        ui.label(RichText::new(label).color(c.ink).strong());
                    },
                );
                ui.vertical(|ui| {
                    ui.set_width(ui.available_width());
                    body(ui);
                });
            });
        }
    });
}
pub fn detail(ui: &mut Ui, label: &str, value: impl Into<String>) {
    field(ui, label, |ui| {
        ui.add(egui::Label::new(RichText::new(value.into()).color(palette(ui).mute)).wrap());
    });
}
pub fn muted(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).color(palette(ui).mute).size(13.));
}

/// Give every check box its own cell. Long policy names never run into the next option.
pub fn check_group(ui: &mut Ui, rights: &mut crate::accounts::DenyRights) {
    let values = [
        &mut rights.interactive,
        &mut rights.network,
        &mut rights.remote_interactive,
        &mut rights.service,
    ];
    let labels = [
        "拒绝本地登录并隐藏登录界面显示",
        "拒绝从网络访问这台计算机",
        "拒绝通过远程桌面服务登录",
        "拒绝以服务身份登录",
    ];
    // The combined logon/hide label is long; keep two columns only when each column
    // has enough room so the label never truncated or collides with its neighbour.
    let columns = if ui.available_width() >= 560. { 2 } else { 1 };
    let mut items = values.into_iter().zip(labels);
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 4.;
        ui.spacing_mut().interact_size.y = 26.;
        while items.len() > 0 {
            ui.columns(columns, |cols| {
                for col in cols {
                    if let Some((value, label)) = items.next() {
                        col.checkbox(value, label);
                    }
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn over(bottom: f32, top_alpha: u8) -> f32 {
        let top = top_alpha as f32 / 255.;
        1. - (1. - bottom) * (1. - top)
    }

    #[test]
    fn card_is_more_opaque_than_the_frame_in_both_themes() {
        for dark in [false, true] {
            let c = colors(dark);
            assert!(
                c.card.a() > c.base.a(),
                "dark={dark}: card alpha {} should be higher than frame alpha {}",
                c.card.a(),
                c.base.a()
            );
        }
    }

    #[test]
    fn card_effective_opacity_matches_between_themes() {
        let effective = |dark: bool| {
            let c = colors(dark);
            let frame = over(c.base.a() as f32 / 255., c.pane.a());
            over(frame, c.card.a())
        };
        let (light, dark) = (effective(false), effective(true));
        assert!(
            (light - dark).abs() < 0.01,
            "card opacity light={light:.3} dark={dark:.3}"
        );
    }
}
