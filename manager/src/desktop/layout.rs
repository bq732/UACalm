use crate::store::WindowLayout as Layout;
use windows_sys::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{
        GetWindowPlacement, SW_SHOWMAXIMIZED, WINDOWPLACEMENT, WPF_RESTORETOMAXIMIZED,
    },
};

impl Layout {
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
        let width = r.right.checked_sub(r.left)?.try_into().ok()?;
        let height = r.bottom.checked_sub(r.top)?.try_into().ok()?;
        (width > 0 && height > 0).then_some(Self {
            width,
            height,
            maximized,
        })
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
        Some(layout) => egui::vec2(layout.width as f32, layout.height as f32) / scale,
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
    fn normal_size_is_centered_even_when_restoring_maximized() {
        for maximized in [false, true] {
            let saved = Layout {
                width: 1500,
                height: 950,
                maximized,
            };
            let builder = centered(Default::default(), Some(saved), [2400, 1350], 1.25);
            assert_eq!(builder.inner_size, Some(egui::vec2(1200., 760.)));
            assert_eq!(builder.position, Some(egui::pos2(360., 160.)));
        }
    }

    #[test]
    fn first_run_and_changed_display_keep_the_title_visible() {
        let first = centered(Default::default(), None, [1920, 1080], 1.);
        assert_eq!(first.position, Some(egui::pos2(360., 150.)));
        let saved = Some(Layout {
            width: u32::MAX,
            height: 2160,
            maximized: false,
        });
        let small = centered(Default::default(), saved, [1280, 800], 1.);
        assert_eq!(small.inner_size, Some(egui::vec2(1280., 800.)));
        assert_eq!(small.position, Some(egui::Pos2::ZERO));
    }
}
