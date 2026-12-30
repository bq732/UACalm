//! Window geometry is a per-user display preference, independent of the protected manifest.
use windows_sys::Win32::{
    Foundation::HWND,
    System::Registry::{
        RegGetValueW, RegSetKeyValueW, HKEY, HKEY_CURRENT_USER, REG_BINARY, RRF_RT_REG_BINARY,
    },
    UI::WindowsAndMessaging::{
        GetWindowPlacement, SW_SHOWMAXIMIZED, WINDOWPLACEMENT, WPF_RESTORETOMAXIMIZED,
    },
};

const KEY: &str = r"Software\UACalm";
const VALUE: &str = "ManagerWindow";

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Layout {
    size: [u32; 2],
    pub maximized: bool,
}

impl Layout {
    pub(super) fn decode([width, height, zoom]: [u32; 3]) -> Option<Self> {
        (width > 0 && height > 0 && zoom <= 1).then_some(Self {
            size: [width, height],
            maximized: zoom == 1,
        })
    }

    pub fn load() -> Option<Self> {
        Self::read_from(HKEY_CURRENT_USER)
    }

    fn read_from(root: HKEY) -> Option<Self> {
        let mut data = [0u32; 3];
        let mut size = std::mem::size_of_val(&data) as u32;
        // Only accept the complete fixed-size value, never positions or paths.
        let status = unsafe {
            RegGetValueW(
                root,
                crate::ffi::wide(KEY).as_ptr(),
                crate::ffi::wide(VALUE).as_ptr(),
                RRF_RT_REG_BINARY,
                std::ptr::null_mut(),
                data.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 0 || size as usize != std::mem::size_of_val(&data) {
            return None;
        }
        Self::decode(data)
    }

    pub fn save(self) {
        // A single best-effort write. A read-only profile must not prevent closing.
        let _ = self.write_to(HKEY_CURRENT_USER);
    }

    fn write_to(self, root: HKEY) -> u32 {
        let data = [self.size[0], self.size[1], u32::from(self.maximized)];
        unsafe {
            RegSetKeyValueW(
                root,
                crate::ffi::wide(KEY).as_ptr(),
                crate::ffi::wide(VALUE).as_ptr(),
                REG_BINARY,
                data.as_ptr().cast(),
                std::mem::size_of_val(&data) as u32,
            )
        }
    }

    pub fn capture(hwnd: HWND) -> Option<Self> {
        // rcNormalPosition retains the unmaximized bounds while maximized or minimized.
        let mut p: WINDOWPLACEMENT = unsafe { std::mem::zeroed() };
        p.length = std::mem::size_of::<WINDOWPLACEMENT>() as u32;
        if unsafe { GetWindowPlacement(hwnd, &mut p) } == 0 {
            return None;
        }
        let r = p.rcNormalPosition;
        let maximized =
            p.showCmd == SW_SHOWMAXIMIZED as u32 || p.flags & WPF_RESTORETOMAXIMIZED != 0;
        Self::decode([
            r.right.checked_sub(r.left)?.try_into().ok()?,
            r.bottom.checked_sub(r.top)?.try_into().ok()?,
            u32::from(maximized),
        ])
    }
}

/// Size and position are expressed in logical points when passed to egui-winit.
pub(super) fn centered(
    builder: egui::ViewportBuilder,
    saved: Option<Layout>,
    screen: [u32; 2],
    scale: f32,
) -> egui::ViewportBuilder {
    let monitor = egui::vec2(screen[0] as f32, screen[1] as f32) / scale;
    let minimum = builder.min_inner_size.unwrap_or(egui::vec2(900., 560.));
    let size = match saved {
        Some(layout) => egui::vec2(layout.size[0] as f32, layout.size[1] as f32) / scale,
        None => (monitor - egui::vec2(48., 100.)).min(egui::vec2(1200., 780.)),
    };
    // An old display may be larger than the current one. Keep the title bar reachable.
    let size = size.min(monitor).max(minimum);
    let origin = ((monitor - size) * 0.5).max(egui::Vec2::ZERO);
    builder
        .with_inner_size(size)
        .with_position(origin.to_pos2())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_preferences_round_trip_in_a_private_hive() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegLoadAppKeyW, KEY_READ, KEY_WRITE, REG_PROCESS_APPKEY,
        };
        // Exercise the real registry APIs in a temporary file, never in the user's profile key.
        let dir = std::env::temp_dir().join(format!(
            "uacalm-layout-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path: Vec<_> = dir
            .join("settings.dat")
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let mut root = 0;
        let result = unsafe {
            RegLoadAppKeyW(
                path.as_ptr(),
                &mut root,
                KEY_READ | KEY_WRITE,
                REG_PROCESS_APPKEY,
                0,
            )
        };
        assert_eq!(result, 0);
        let initial = Layout::read_from(root);
        let saved = Layout::decode([1222, 789, 1]).unwrap();
        let status = saved.write_to(root);
        let loaded = Layout::read_from(root);
        unsafe {
            RegCloseKey(root);
        }
        let absolute = dir.canonicalize().unwrap();
        assert_eq!(
            absolute.parent().unwrap(),
            std::env::temp_dir().canonicalize().unwrap()
        );
        assert_eq!(absolute.file_name(), dir.file_name());
        std::fs::remove_dir_all(absolute).unwrap();
        assert_eq!(initial, None);
        assert_eq!(status, 0);
        assert_eq!(loaded, Some(saved));
    }

    #[test]
    fn normal_size_is_centered_even_when_restoring_maximized() {
        for zoom in [0, 1] {
            let saved = Layout::decode([1500, 950, zoom]).unwrap();
            let builder = centered(Default::default(), Some(saved), [2400, 1350], 1.25);
            assert_eq!(builder.inner_size, Some(egui::vec2(1200., 760.)));
            assert_eq!(builder.position, Some(egui::pos2(360., 160.)));
            assert_eq!(saved.maximized, zoom == 1);
        }
    }

    #[test]
    fn first_run_and_changed_display_keep_the_title_visible() {
        let first = centered(Default::default(), None, [1920, 1080], 1.);
        assert_eq!(first.position, Some(egui::pos2(360., 150.)));
        let saved = Layout::decode([u32::MAX, 2160, 0]);
        let small = centered(Default::default(), saved, [1280, 800], 1.);
        assert_eq!(small.inner_size, Some(egui::vec2(1280., 800.)));
        assert_eq!(small.position, Some(egui::Pos2::ZERO));
        assert!(Layout::decode([0, 760, 1]).is_none());
        assert!(Layout::decode([900, 560, 2]).is_none());
    }
}
