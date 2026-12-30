//! The theme belongs to this installation. Never change Windows settings.
use crate::store::ThemeMode as Mode;
use egui::{Theme, Ui};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMSBT_NONE, DWMSBT_TRANSIENTWINDOW, DWMWA_SYSTEMBACKDROP_TYPE,
    DWMWA_USE_IMMERSIVE_DARK_MODE,
};

impl Mode {
    fn next(self) -> Self {
        match self {
            Self::Auto => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::Auto,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Auto => "自动",
            Self::Light => "浅色",
            Self::Dark => "深色",
        }
    }
    fn dark(self, system_dark: bool) -> bool {
        match self {
            Self::Auto => system_dark,
            Self::Light => false,
            Self::Dark => true,
        }
    }
}
pub(super) fn set_dwm(hwnd: isize, attribute: i32, value: i32) -> bool {
    // The attributes used here take 32-bit values. The window owns the handle throughout this call.
    unsafe { DwmSetWindowAttribute(hwnd, attribute as u32, (&value as *const i32).cast(), 4) >= 0 }
}
#[repr(C)]
struct Contrast {
    size: u32,
    flags: u32,
    scheme: *mut u16,
}
#[link(name = "user32")]
extern "system" {
    fn SystemParametersInfoW(action: u32, size: u32, info: &mut Contrast, flags: u32) -> i32;
}
fn high_contrast() -> bool {
    let size = std::mem::size_of::<Contrast>() as u32;
    let mut info = Contrast {
        size,
        flags: 0,
        scheme: std::ptr::null_mut(),
    };
    // SPI_GETHIGHCONTRAST, HCF_HIGHCONTRASTON
    unsafe { SystemParametersInfoW(0x42, size, &mut info, 0) == 0 || info.flags & 1 != 0 }
}
fn preference(name: &str) -> Option<bool> {
    const HKCU: isize = 0x80000001u32 as i32 as isize;
    let path = crate::ffi::wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let name = crate::ffi::wide(name);
    let mut value = 0u32;
    let mut size = 4;
    // RRF_RT_REG_DWORD; both UTF-16 buffers remain alive through this synchronous read.
    let status = unsafe {
        crate::ffi::RegGetValueW(
            HKCU,
            path.as_ptr(),
            name.as_ptr(),
            0x10,
            std::ptr::null_mut(),
            std::ptr::addr_of_mut!(value).cast(),
            &mut size,
        )
    };
    (status == 0 && size == 4).then_some(value != 0)
}
fn transparency_enabled() -> bool {
    preference("EnableTransparency").unwrap_or(true) && !high_contrast()
}

#[derive(Default)]
pub struct Appearance {
    hwnd: isize,
    mode: Mode,
    last: Option<Instant>,
    applied: Option<(bool, bool)>,
    pending_tint: Option<bool>,
    pub glass: bool,
    changed: bool,
    #[cfg(test)]
    pub(super) button_rect: Option<egui::Rect>,
}
impl Appearance {
    /// Loading or restoring a manifest must not generate another save event.
    pub fn apply_saved_mode(&mut self, mode: Mode) {
        if self.mode != mode {
            self.mode = mode;
            self.last = None;
        }
        self.changed = false;
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }
    pub fn attach(&mut self, ctx: &egui::Context, target: &impl HasWindowHandle) {
        if let Ok(window) = target.window_handle() {
            if let RawWindowHandle::Win32(w) = window.as_raw() {
                self.hwnd = w.hwnd.get();
            }
        }
        self.sync(ctx);
    }
    fn update_palette(&mut self, ctx: &egui::Context, system_dark: bool, enabled: bool) {
        let dark = self.mode.dark(system_dark);
        // Auto and a fixed mode can resolve to the same colors. Only the button changes.
        if self.applied == Some((dark, enabled)) {
            return;
        }
        let previous = self.applied.replace((dark, enabled));
        if previous.map(|p| p.0) != Some(dark) {
            crate::theme::install(ctx, dark);
            self.pending_tint = Some(dark);
        }
        // Preserve the backdrop across theme and focus changes. Recreating it
        // exposes the window's default background while DWM switches materials.
        if previous.map(|p| p.1) != Some(enabled) && self.hwnd != 0 {
            self.glass =
                enabled && set_dwm(self.hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_TRANSIENTWINDOW);
            if !self.glass {
                set_dwm(self.hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_NONE);
            }
        }
    }
    /// Keep the previous tint until the new software frame is ready for the blit.
    pub fn before_present(&mut self) {
        if let Some(dark) = self.pending_tint.take() {
            set_dwm(self.hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, i32::from(dark));
        }
    }
    pub fn system_theme_changed(&mut self, ctx: &egui::Context, system_dark: bool) {
        // The event carries the new theme before egui receives its next RawInput.
        // Apply it now, even if we just polled the system preferences.
        self.last = Some(Instant::now());
        self.update_palette(ctx, system_dark, transparency_enabled());
        // winit may already have applied the system tint to a fixed-theme window.
        self.pending_tint = Some(self.mode.dark(system_dark));
    }
    pub fn settings_changed(&mut self) {
        self.last = None;
    }
    pub fn sync(&mut self, ctx: &egui::Context) {
        if self.hwnd == 0 {
            return;
        }
        // Backstop for changes that don't generate a theme event, e.g. transparency.
        let period = Duration::from_secs(60);
        if let Some(last) = self.last {
            let elapsed = last.elapsed();
            if elapsed < period {
                ctx.request_repaint_after(period - elapsed);
                return;
            }
        }
        self.last = Some(Instant::now());
        ctx.request_repaint_after(period);
        let system_dark = self.mode == Mode::Auto
            && preference("AppsUseLightTheme")
                .map(|light| !light)
                .unwrap_or_else(|| ctx.system_theme() == Some(Theme::Dark));
        self.update_palette(ctx, system_dark, transparency_enabled());
    }
    pub fn controls(&mut self, ui: &mut Ui) -> egui::Response {
        let automatic = self.mode == Mode::Auto;
        let label = match self.mode {
            Mode::Auto => "　　自动".to_owned(),
            Mode::Light => crate::theme::icon_text("\u{E706}", self.mode.name()),
            Mode::Dark => crate::theme::icon_text("\u{E708}", self.mode.name()),
        };
        let response = ui
            .add_sized(crate::caption::THEME_BUTTON, egui::Button::new(label))
            .on_hover_text(format!(
                "深浅主题 · 自动跟随 Windows 应用模式\n点击切换到{}",
                self.mode.next().name()
            ));
        if automatic {
            // Half-lit sun. Draw in points so the icon scales with DPI and works without icon fonts.
            let center = response.rect.left_center() + egui::vec2(22., 0.);
            let stroke = egui::Stroke::new(1.35, ui.style().interact(&response).fg_stroke.color);
            let p = ui.painter();
            let dir = |i: usize| egui::Vec2::angled(std::f32::consts::PI * (i as f32 / 16. - 0.5));
            let half = (0..=16).map(|i| center + dir(i) * 6.).collect();
            p.add(egui::Shape::convex_polygon(
                half,
                stroke.color,
                egui::Stroke::NONE,
            ));
            p.circle_stroke(center, 6., stroke);
            for i in (0..32).step_by(4) {
                let d = dir(i);
                p.line_segment([center + d * 8., center + d * 10.], stroke);
            }
        }
        #[cfg(test)]
        {
            self.button_rect = Some(response.rect);
        }
        if response.clicked() {
            self.mode = self.mode.next();
            self.changed = true;
            self.last = None;
            ui.ctx().request_repaint();
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn theme_button_cycles_once_per_click() {
        let ctx = egui::Context::default();
        let mut state = Appearance::default();
        let pos = egui::pos2(28., 16.);
        for expected in [Mode::Light, Mode::Dark, Mode::Auto]
            .into_iter()
            .cycle()
            .take(120)
        {
            for event in [
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: Default::default(),
                },
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: Default::default(),
                },
            ] {
                let mut out = ctx.run_ui(
                    egui::RawInput {
                        events: vec![event],
                        ..Default::default()
                    },
                    |ui| {
                        state.controls(ui);
                    },
                );
                out.textures_delta.clear();
            }
            assert_eq!(state.mode, expected);
            assert!(state.take_changed());
            assert!(!state.take_changed());
        }
    }
    #[test]
    fn persisted_mode_values_roundtrip() {
        for mode in [Mode::Auto, Mode::Dark, Mode::Light] {
            let value = serde_json::to_value(mode).unwrap();
            assert_eq!(Mode::from_value(value.as_str().unwrap()), Some(mode));
        }
        assert_eq!(Mode::from_value(" DARK "), Some(Mode::Dark));
        assert_eq!(Mode::from_value(""), None);
        assert_eq!(Mode::from_value("system"), None);
        let mut state = Appearance::default();
        state.apply_saved_mode(Mode::Dark);
        assert_eq!(state.mode(), Mode::Dark);
        state.apply_saved_mode(Mode::Auto);
        assert_eq!(state.mode(), Mode::Auto);
        assert!(!state.take_changed());
    }
    #[test]
    fn three_buttons_have_the_same_size() {
        let ctx = egui::Context::default();
        for mode in [Mode::Auto, Mode::Dark, Mode::Light] {
            let mut state = Appearance {
                mode,
                ..Default::default()
            };
            let mut out = ctx.run_ui(Default::default(), |ui| {
                assert_eq!(state.controls(ui).rect.size(), egui::vec2(82., 32.));
            });
            out.textures_delta.clear();
        }
    }
    #[test]
    fn system_theme_event_updates_the_next_frame_even_after_a_recent_poll() {
        let ctx = egui::Context::default();
        let mut state = Appearance::default();
        state.update_palette(&ctx, false, false);
        state.last = Some(Instant::now());
        for (mode, system_dark, expected_dark) in [
            (Mode::Auto, true, true),
            (Mode::Auto, false, false),
            (Mode::Auto, true, true),
            (Mode::Dark, false, true),
            (Mode::Light, true, false),
        ] {
            state.apply_saved_mode(mode);
            state.pending_tint = None;
            state.system_theme_changed(&ctx, system_dark);
            let mut out = ctx.run_ui(Default::default(), |ui| {
                assert_eq!(ui.visuals().dark_mode, expected_dark);
            });
            out.textures_delta.clear();
            assert_eq!(state.pending_tint, Some(expected_dark));
            assert!(!state.take_changed());
        }
    }

    #[test]
    fn same_palette_does_not_reapply_native_theme() {
        let ctx = egui::Context::default();
        let mut state = Appearance::default();
        for (mode, system_dark, glass, tint) in [
            (Mode::Auto, false, true, Some(false)),
            (Mode::Light, false, true, None),
            (Mode::Dark, true, true, Some(true)),
            (Mode::Auto, true, true, None),
            (Mode::Dark, true, true, None),
            (Mode::Auto, true, true, None),
            (Mode::Auto, false, true, Some(false)),
            (Mode::Auto, false, false, None),
        ] {
            state.apply_saved_mode(mode);
            state.update_palette(&ctx, system_dark, glass);
            assert_eq!(state.pending_tint.take(), tint);
            let mut out = ctx.run_ui(Default::default(), |ui| {
                assert_eq!(ui.visuals().dark_mode, mode.dark(system_dark));
            });
            assert!(!out.viewport_output.values().any(|v| v
                .commands
                .iter()
                .any(|command| matches!(command, egui::ViewportCommand::SetTheme(_)))));
            out.textures_delta.clear();
        }
    }
    #[test]
    fn cycle_and_follow_windows() {
        let mut m = Mode::default();
        for (expected, a, b) in [
            (Mode::Auto, false, true),
            (Mode::Light, false, false),
            (Mode::Dark, true, true),
        ] {
            assert_eq!(m, expected);
            assert_eq!((m.dark(false), m.dark(true)), (a, b));
            m = m.next();
        }
        assert_eq!(m, Mode::Auto);
    }
}
