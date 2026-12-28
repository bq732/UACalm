//! Preferences are per window. Never change user or machine settings.
use egui::{Theme, Ui};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Auto,
    Light,
    Dark,
}
impl Mode {
    fn next(self) -> Self {
        match self {
            Self::Auto => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::Auto,
        }
    }
    pub fn as_value(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
    pub fn from_value(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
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
// DWMSBT_TRANSIENTWINDOW requests Desktop Acrylic across the viewport (the same system
// backdrop Arke uses). The frame is deliberately NOT extended into the client area
// (DwmExtendFrameIntoClientArea): with an extended frame DWM also paints its native caption
// over the top of our custom caption, in the Windows accent color when "show accent color on
// title bars" is enabled. The backdrop attribute alone works on the transparent window
// surface that winit's with_transparent(true) creates.
const DESKTOP_ACRYLIC: i32 = 3;
#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, key: u32, value: &i32, size: u32) -> i32;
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
#[derive(Default)]
pub struct Appearance {
    hwnd: isize,
    mode: Mode,
    last: Option<Instant>,
    applied: Option<(bool, bool)>,
    pub glass: bool,
    changed: bool,
}
impl Appearance {
    /// Apply the persisted user choice before the first native theme sync.
    pub fn apply_initial_mode(&mut self, mode: Option<Mode>) {
        if let Some(mode) = mode {
            self.mode = mode;
            self.last = None;
            self.applied = None;
        }
    }
    pub fn mode_value(&self) -> &'static str {
        self.mode.as_value()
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
    fn palette_changed(&mut self, system_dark: bool, enabled: bool) -> bool {
        let state = (self.mode.dark(system_dark), enabled);
        self.applied.replace(state) != Some(state)
    }
    pub fn sync(&mut self, ctx: &egui::Context) {
        if self.hwnd == 0 {
            return;
        }
        // Theme/transparency changes are rare; re-check every 5 s instead of forcing a
        // full software-rendered repaint every second while idle. Schedule from the last
        // check (not from the last draw) so other repaint events cannot starve the poll.
        let period = Duration::from_secs(5);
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
        let dark = self.mode.dark(system_dark);
        let enabled = preference("EnableTransparency").unwrap_or(true) && !high_contrast();
        if !self.palette_changed(system_dark, enabled) {
            return;
        }
        // Keep native window chrome and the acrylic tint in step with our selected palette.
        use egui::viewport::SystemTheme;
        ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(if dark {
            SystemTheme::Dark
        } else {
            SystemTheme::Light
        }));
        crate::theme::install(ctx, dark);
        // DWMWA_USE_IMMERSIVE_DARK_MODE and DWMWA_SYSTEMBACKDROP_TYPE.
        // The handle belongs to this viewport for the lifetime of the app.
        self.glass = unsafe {
            DwmSetWindowAttribute(self.hwnd, 20, &(dark as i32), 4);
            let ok = enabled && DwmSetWindowAttribute(self.hwnd, 38, &DESKTOP_ACRYLIC, 4) >= 0;
            if !ok {
                DwmSetWindowAttribute(self.hwnd, 38, &1, 4);
            }
            ok
        };
        ctx.request_repaint();
    }
    pub fn controls(&mut self, ui: &mut Ui) -> egui::Response {
        let automatic = self.mode == Mode::Auto;
        let label = match self.mode {
            Mode::Auto => "　　自动".to_owned(),
            Mode::Light => crate::theme::icon_text("\u{E706}", self.mode.name()),
            Mode::Dark => crate::theme::icon_text("\u{E708}", self.mode.name()),
        };
        let response = ui
            .add_sized([82., 32.], egui::Button::new(label))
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
        for expected in [Mode::Light, Mode::Dark, Mode::Auto] {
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
            assert_eq!(Mode::from_value(mode.as_value()), Some(mode));
        }
        assert_eq!(Mode::from_value(" DARK "), Some(Mode::Dark));
        assert_eq!(Mode::from_value(""), None);
        assert_eq!(Mode::from_value("system"), None);
        let mut state = Appearance::default();
        state.apply_initial_mode(Some(Mode::Dark));
        assert_eq!(state.mode_value(), "dark");
        state.apply_initial_mode(None);
        assert_eq!(state.mode_value(), "dark");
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
    fn same_palette_does_not_reapply_native_theme() {
        let mut state = Appearance::default();
        assert!(state.palette_changed(false, true));
        state.mode = Mode::Light;
        assert!(!state.palette_changed(false, true));
        state.mode = Mode::Dark;
        assert!(state.palette_changed(true, true));
        state.mode = Mode::Auto;
        assert!(!state.palette_changed(true, true));
        assert!(state.palette_changed(false, true));
        assert!(state.palette_changed(false, false));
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
