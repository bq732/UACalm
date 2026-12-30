//! Present complete alpha-preserving frames on local and remote desktops.
mod layout;
use super::{
    appearance::set_dwm, environment::Background, software::Canvas, store::WindowLayout as Layout,
    App,
};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::time::Instant;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmFlush, DWMWA_CLOAK, DWMWA_TRANSITIONS_FORCEDISABLED};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, GetClientRect, GetForegroundWindow, GetWindowThreadProcessId, HWND_TOP,
    IsIconic, IsZoomed, PostMessageW, SC_MAXIMIZE, SC_RESTORE, SetForegroundWindow, SetWindowPos,
    ShowWindow, SW_RESTORE, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, WM_ERASEBKGND, WM_NCACTIVATE,
    WM_NCDESTROY, WM_NCHITTEST, WM_SIZE, WM_SYSCOMMAND,
};
#[cfg(test)]
use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowLongW, GWL_STYLE, WS_CAPTION};
use winit::{
    application::ApplicationHandler,
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    platform::windows::{CornerPreference, IconExtWindows, WindowAttributesExtWindows},
    window::{Icon, Window, WindowId},
};

enum Event {
    Paint(Instant),
    Background,
}
#[derive(Default, Clone)]
pub(super) struct Wake(Option<std::sync::Arc<dyn Fn() + Send + Sync>>);
impl Wake {
    pub fn new(send: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Some(std::sync::Arc::new(send)))
    }
    pub fn send(&self) {
        if let Some(send) = &self.0 {
            send()
        }
    }
    pub fn or_repaint(&self, ctx: &egui::Context) -> Self {
        if self.0.is_some() {
            return self.clone();
        }
        let ctx = ctx.clone();
        Self::new(move || ctx.request_repaint())
    }
}

pub fn run(viewport: egui::ViewportBuilder) {
    let Ok(events) = EventLoop::<Event>::with_user_event().build() else {
        return;
    };
    let mut driver = Driver::new(&events, viewport);
    let _ = events.run_app(&mut driver);
}

fn create_window(
    ctx: &egui::Context,
    events: &ActiveEventLoop,
    builder: &egui::ViewportBuilder,
) -> Result<Window, winit::error::OsError> {
    // egui-winit enables the undecorated shadow by default. Its WM_NCCALCSIZE
    // adjustment moves the client area one pixel below the top of the window.
    let icon = |size| Icon::from_resource(1, Some(winit::dpi::PhysicalSize::new(size, size))).ok();
    let attrs = egui_winit::create_winit_window_attributes(ctx, builder.clone())
        .with_window_icon(icon(32))
        .with_taskbar_icon(icon(64))
        .with_undecorated_shadow(false)
        .with_corner_preference(CornerPreference::Round);
    let attrs = egui_winit::apply_monitor_to_window_attributes(attrs, builder, events);
    let window = events.create_window(attrs)?;
    egui_winit::apply_viewport_builder_to_window(ctx, &window, builder);
    if let Some(hwnd) = window_hwnd(&window) {
        install_custom_frame(hwnd);
    }
    Ok(window)
}

struct Driver {
    pending: Option<App>,
    background: bool,
    viewport: egui::ViewportBuilder,
    ctx: egui::Context,
    next: Option<Instant>,
    state: Option<State>,
}
struct State {
    window: Window,
    input: egui_winit::State,
    info: egui::ViewportInfo,
    app: App,
    canvas: Canvas,
    startup: Option<Startup>,
}

// A hidden winit window may briefly become visible while maximizing. Keep it
// out of desktop composition until the first full-size DIB has been copied.
struct Startup {
    hwnd: HWND,
    cloaked: bool,
    transitions_disabled: bool,
}

impl Startup {
    fn begin(hwnd: HWND) -> Self {
        Self {
            hwnd,
            cloaked: set_dwm(hwnd, DWMWA_CLOAK, 1),
            transitions_disabled: set_dwm(hwnd, DWMWA_TRANSITIONS_FORCEDISABLED, 1),
        }
    }

    fn reveal(self) {
        if self.cloaked {
            #[cfg(test)]
            {
                use windows_sys::Win32::Graphics::Dwm::{
                    DwmGetWindowAttribute, DWMWA_CLOAKED, DWM_CLOAKED_APP,
                };
                let mut flags = 0u32;
                let status = unsafe {
                    DwmGetWindowAttribute(
                        self.hwnd,
                        DWMWA_CLOAKED as u32,
                        (&mut flags as *mut u32).cast(),
                        4,
                    )
                };
                if status >= 0 {
                    assert_ne!(
                        flags & DWM_CLOAKED_APP,
                        0,
                        "window exposed before first blit"
                    );
                }
            }
            unsafe {
                GdiFlush();
                DwmFlush();
            }
            set_dwm(self.hwnd, DWMWA_CLOAK, 0);
        }
        if self.transitions_disabled {
            set_dwm(self.hwnd, DWMWA_TRANSITIONS_FORCEDISABLED, 0);
        }
        activate_window(self.hwnd);
    }
}

// winit shows a window created hidden with SW_SHOWNOACTIVATE, so the first
// frame appears without taking foreground, the top of the z-order or focus.
// Bring it up once the first full-size frame has been revealed.
fn activate_window(hwnd: HWND) {
    unsafe {
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        SetWindowPos(
            hwnd,
            HWND_TOP,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        );
        if SetForegroundWindow(hwnd) != 0 {
            return;
        }
        // Forward lock: share the foreground thread's input queue, raise the
        // window, then detach again.
        let foreground = GetForegroundWindow();
        let foreground_thread = if foreground != 0 {
            GetWindowThreadProcessId(foreground, std::ptr::null_mut())
        } else {
            0
        };
        let current = GetCurrentThreadId();
        if foreground_thread != 0 && foreground_thread != current {
            AttachThreadInput(current, foreground_thread, 1);
            BringWindowToTop(hwnd);
            SetForegroundWindow(hwnd);
            AttachThreadInput(current, foreground_thread, 0);
        }
    }
}
impl Driver {
    fn new(events: &EventLoop<Event>, viewport: egui::ViewportBuilder) -> Self {
        let ctx = egui::Context::default();
        let bg = events.create_proxy();
        let wake = Wake::new(move || {
            let _ = bg.send_event(Event::Background);
        });
        let proxy = events.create_proxy();
        ctx.set_request_repaint_callback(move |r| {
            if let Some(at) = Instant::now().checked_add(r.delay) {
                let _ = proxy.send_event(Event::Paint(at));
            }
        });
        Self {
            pending: Some(App::new(&ctx, wake)),
            background: true,
            ctx,
            viewport: viewport.with_transparent(true).with_visible(false),
            next: None,
            state: None,
        }
    }
    fn open_when_ready(&mut self, events: &ActiveEventLoop) {
        let Some(app) = self.pending.as_mut() else {
            return;
        };
        // Use the same checked manifest as the editor. The worker wakes this
        // event loop on completion, before we size or show the first frame.
        if app.job.is_some() && !app.collect_job() {
            return;
        }
        let mut app = self.pending.take().unwrap();
        let saved = app.store.window;
        let ctx = &self.ctx;
        let mut builder = self.viewport.clone();
        if let Some(m) = events
            .primary_monitor()
            .or_else(|| events.available_monitors().next())
        {
            let size = m.size();
            builder = layout::centered(
                builder,
                saved,
                [size.width, size.height],
                m.scale_factor() as f32,
            );
        }
        let Ok(window) = create_window(ctx, events, &builder) else {
            events.exit();
            return;
        };
        let startup = window_hwnd(&window).map(Startup::begin);
        if saved.is_some_and(|layout| layout.maximized) {
            window.set_maximized(true);
        }
        let input = egui_winit::State::new(
            ctx.clone(),
            egui::ViewportId::ROOT,
            &window,
            Some(window.scale_factor() as f32),
            window.theme(),
            None,
        );
        let mut info = egui::ViewportInfo::default();
        egui_winit::update_viewport_info(&mut info, ctx, &window, true);
        app.appearance.attach(ctx, &window);
        let mut state = State {
            window,
            input,
            info,
            app,
            canvas: Canvas::default(),
            startup,
        };
        state.draw(ctx, events);
        self.state = Some(state);
    }
}
impl ApplicationHandler<Event> for Driver {
    fn resumed(&mut self, events: &ActiveEventLoop) {
        self.open_when_ready(events);
    }
    fn user_event(&mut self, _: &ActiveEventLoop, event: Event) {
        match event {
            Event::Paint(at) => self.next = Some(self.next.map_or(at, |old| old.min(at))),
            Event::Background => self.background = true,
        }
    }
    fn about_to_wait(&mut self, events: &ActiveEventLoop) {
        if self.pending.is_some() && self.background {
            self.open_when_ready(events);
        }
        if self.next.is_some_and(|at| at <= Instant::now()) {
            self.next = None;
            if let Some(s) = &self.state {
                s.window.request_redraw();
            }
        }
        let mut next = self.next;
        if let Some(state) = self.state.as_mut() {
            if self.background || state.app.deadline().is_some_and(|t| t <= Instant::now()) {
                self.background = false;
                if !state.app.can_save_preferences() {
                    // Sample before a successful retry can re-enable writes.
                    state.observe_window();
                }
                match state.app.background(&self.ctx) {
                    // A minimized window may not receive another repaint. Deliver
                    // the deferred close just like a native close request.
                    Background::Close => state.request_close(&self.ctx, events),
                    Background::Repaint if state.window.is_minimized() != Some(true) => {
                        state.window.request_redraw();
                    }
                    _ => {}
                }
            }
            next = next.into_iter().chain(state.app.deadline()).min();
        }
        events.set_control_flow(next.map_or(ControlFlow::Wait, ControlFlow::WaitUntil));
    }
    fn window_event(&mut self, events: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        let Some(s) = self.state.as_mut() else { return };
        if id != s.window.id() {
            return;
        }
        match event {
            WindowEvent::Destroyed => events.exit(),
            WindowEvent::CloseRequested => s.request_close(&self.ctx, events),
            WindowEvent::RedrawRequested => {
                s.draw(&self.ctx, events);
                if s.app.resume_deferred() {
                    self.background = true
                }
            }
            _ => {
                if matches!(event, WindowEvent::Resized(_)) && s.startup.is_none() {
                    s.observe_window();
                }
                if matches!(event, WindowEvent::Focused(true)) {
                    s.app.focus_refresh()
                }
                if let WindowEvent::ThemeChanged(theme) = &event {
                    s.app
                        .appearance
                        .system_theme_changed(&self.ctx, *theme == winit::window::Theme::Dark);
                }
                if s.input.on_window_event(&s.window, &event).repaint {
                    s.window.request_redraw();
                }
            }
        }
    }
}
impl State {
    fn request_close(&mut self, ctx: &egui::Context, events: &ActiveEventLoop) {
        self.info.events.push(egui::ViewportEvent::Close);
        self.draw(ctx, events);
    }

    fn observe_window(&mut self) {
        if let Some(layout) = window_hwnd(&self.window).and_then(Layout::capture) {
            self.app.observe_window(layout);
        }
    }

    fn draw(&mut self, ctx: &egui::Context, events: &ActiveEventLoop) {
        let size = self.window.inner_size();
        let close = self.info.close_requested();
        if close {
            self.observe_window();
        }
        if !close
            && (size.width == 0 || size.height == 0 || self.window.is_minimized() == Some(true))
        {
            return;
        }
        egui_winit::update_viewport_info(&mut self.info, ctx, &self.window, false);
        let mut raw = self.input.take_egui_input(&self.window);
        raw.viewports
            .insert(egui::ViewportId::ROOT, self.info.take());
        self.app.appearance.sync(ctx);
        let mut out = ctx.run_ui(raw, |ui| self.app.draw(ui));
        self.input.handle_platform_output_with_event_loop(
            &self.window,
            events,
            out.platform_output,
        );
        let mut root = out.viewport_output.remove(&egui::ViewportId::ROOT).unwrap();
        if close && !root.commands.contains(&egui::ViewportCommand::CancelClose) {
            out.textures_delta.clear();
            events.exit();
            return;
        }
        // Post the normal system command once this frame is ready. In particular
        // never resize the window and then blit a frame at its previous size.
        if let Some(hwnd) = window_hwnd(&self.window) {
            root.commands.retain(|cmd| {
                if let egui::ViewportCommand::Maximized(max) = cmd {
                    return !post_zoom(hwnd, *max);
                }
                true
            });
        }
        egui_winit::process_viewport_commands(
            ctx,
            &mut self.info,
            root.commands,
            &self.window,
            &mut Vec::new(),
        );
        if self.info.close_requested() {
            self.window.request_redraw();
        }
        let shapes = ctx.tessellate(out.shapes, out.pixels_per_point);
        let pixels = self.canvas.render(
            [size.width as usize, size.height as usize],
            out.pixels_per_point,
            &mut out.textures_delta,
            &shapes,
        );
        self.app.appearance.before_present();
        if self.startup.is_some() {
            self.window.set_visible(true);
        }
        if let Some(hwnd) = window_hwnd(&self.window) {
            if self.window.inner_size() == size {
                present(
                    hwnd,
                    size.width,
                    size.height,
                    pixels,
                    size.width,
                    size.height,
                );
                PREVIEW.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    slot.hwnd = hwnd;
                    slot.scale = out.pixels_per_point;
                    slot.size = (size.width, size.height);
                    self.canvas.exchange(&mut slot.pixels);
                });
                if let Some(startup) = self.startup.take() {
                    self.observe_window();
                    startup.reveal();
                }
            } else {
                self.window.request_redraw();
            }
        }
    }
}

fn window_hwnd(window: &Window) -> Option<HWND> {
    match window.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(raw) => Some(raw.hwnd.get()),
        _ => None,
    }
}

fn post_zoom(hwnd: HWND, maximize: bool) -> bool {
    let command = if maximize { SC_MAXIMIZE } else { SC_RESTORE };
    unsafe { PostMessageW(hwnd, WM_SYSCOMMAND, command as WPARAM, 0) != 0 }
}

// WM_SIZE can be delivered synchronously inside DefWindowProc, before the
// event loop can produce a new egui frame. Keep the last completed DIB
// available on the owning thread, never a pointer into a borrowed Canvas.
#[derive(Default)]
struct Preview {
    hwnd: HWND,
    native: bool,
    scale: f32,
    size: (u32, u32),
    pixels: Vec<[u8; 4]>,
}
#[cfg(test)]
thread_local! {static RESIZE_SAMPLES: std::cell::RefCell<Vec<(u32,u32,u32)>>=Default::default();}
thread_local! {static PREVIEW:std::cell::RefCell<Preview>=Default::default();}

pub(super) fn native_caption() -> bool {
    PREVIEW.with(|slot| slot.borrow().native)
}

// Let Windows paint its normal rounded border. Suppress only the redundant
// activation repaint, forwarding the focus change to winit.
unsafe extern "system" fn custom_frame_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    id: usize,
    _: usize,
) -> LRESULT {
    match msg {
        WM_NCHITTEST => {
            let scale = PREVIEW.with(|slot| {
                let frame = slot.try_borrow().ok()?;
                (frame.hwnd == hwnd && frame.scale > 0.).then_some(frame.scale)
            });
            if let Some(scale) = scale {
                let mut point = POINT {
                    x: lparam as i16 as i32,
                    y: (lparam >> 16) as i16 as i32,
                };
                let mut client = std::mem::zeroed();
                if ScreenToClient(hwnd, &mut point) != 0 && GetClientRect(hwnd, &mut client) != 0 {
                    let size = egui::vec2(client.right as f32, client.bottom as f32) / scale;
                    let pos = egui::pos2(point.x as f32 / scale, point.y as f32 / scale);
                    if let Some(hit) = super::caption::hit_test(size, pos, IsZoomed(hwnd) != 0) {
                        return hit as LRESULT;
                    }
                }
            }
        }
        WM_NCACTIVATE if IsIconic(hwnd) == 0 => return DefSubclassProc(hwnd, msg, wparam, -1),
        // Every blit covers the whole window. Leave the last frame intact until then.
        WM_ERASEBKGND => return 1,
        WM_SIZE if IsIconic(hwnd) == 0 => {
            let w = lparam as u32 & 0xffff;
            let h = (lparam as u32 >> 16) & 0xffff;
            PREVIEW.with(|slot| {
                let Ok(frame) = slot.try_borrow() else { return };
                if frame.hwnd == hwnd && frame.size != (w, h) {
                    present(hwnd, frame.size.0, frame.size.1, &frame.pixels, w, h);
                    #[cfg(test)]
                    if w > 0 && h > 0 {
                        let dc = GetDC(hwnd);
                        let pixel = GetPixel(dc, (w / 2) as i32, (h / 2) as i32);
                        ReleaseDC(hwnd, dc);
                        RESIZE_SAMPLES.with(|v| v.borrow_mut().push((w, h, pixel)));
                    }
                }
            });
        }
        WM_NCDESTROY => {
            PREVIEW.with(|slot| {
                if let Ok(mut frame) = slot.try_borrow_mut() {
                    if frame.hwnd == hwnd {
                        *frame = Preview::default()
                    }
                }
            });
            RemoveWindowSubclass(hwnd, Some(custom_frame_proc), id);
        }
        _ => {}
    }
    DefSubclassProc(hwnd, msg, wparam, lparam)
}

fn install_custom_frame(hwnd: HWND) {
    // Installed on the owning thread before the window is shown. No Rust
    // references are retained by the subclass, which detaches on WM_NCDESTROY.
    if unsafe { SetWindowSubclass(hwnd, Some(custom_frame_proc), 1, 0) } != 0 {
        PREVIEW.with(|slot| {
            let mut frame = slot.borrow_mut();
            frame.hwnd = hwnd;
            frame.native = true;
        });
    }
    // Keep WS_CAPTION, WS_THICKFRAME and the native maximize box for DWM
    // transitions and snapping. Winit's WM_NCCALCSIZE already makes the
    // title area part of our client rectangle.
}
fn present(hwnd: HWND, w: u32, h: u32, pixels: &[[u8; 4]], dst_w: u32, dst_h: u32) {
    if w == 0 || h == 0 || dst_w == 0 || dst_h == 0 || pixels.len() != w as usize * h as usize {
        return;
    }
    // Top-down DIB, four bytes per pixel, naturally aligned scanlines. The
    // input storage outlives the synchronous blit to this window's own DC.
    unsafe {
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w as i32;
        bmi.bmiHeader.biHeight = -(h as i32);
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let dc = GetDC(hwnd);
        if dc != 0 {
            if (dst_w, dst_h) != (w, h) {
                StretchDIBits(
                    dc,
                    0,
                    0,
                    dst_w as i32,
                    dst_h as i32,
                    0,
                    0,
                    w as i32,
                    h as i32,
                    pixels.as_ptr().cast(),
                    &bmi,
                    DIB_RGB_COLORS,
                    SRCCOPY,
                );
            } else {
                SetDIBitsToDevice(
                    dc,
                    0,
                    0,
                    w,
                    h,
                    0,
                    0,
                    0,
                    h,
                    pixels.as_ptr().cast(),
                    &bmi,
                    DIB_RGB_COLORS,
                );
            }
            ReleaseDC(hwnd, dc);
        }
    }
}

#[test]
fn custom_frame_preserves_border_painting_without_activation_flashes() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, SendMessageW, WM_NCPAINT, WS_POPUP, WS_THICKFRAME,
    };

    // Observe what would reach winit. The hidden window never takes actual focus.
    unsafe extern "system" fn probe(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _: usize,
        _: usize,
    ) -> LRESULT {
        match msg {
            WM_NCACTIVATE if lparam == -1 => 10 + wparam as isize,
            WM_NCPAINT => 12,
            WM_NCACTIVATE | WM_ERASEBKGND => 99,
            _ => DefSubclassProc(hwnd, msg, wparam, lparam),
        }
    }

    let class = crate::ffi::wide("STATIC");
    unsafe {
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            WS_POPUP | WS_CAPTION | WS_THICKFRAME,
            0,
            0,
            320,
            180,
            0,
            0,
            0,
            std::ptr::null(),
        );
        assert_ne!(hwnd, 0);
        assert_ne!(SetWindowSubclass(hwnd, Some(probe), 2, 0), 0);
        install_custom_frame(hwnd);
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        assert_eq!(style & WS_CAPTION, WS_CAPTION);
        assert_ne!(style & WS_THICKFRAME, 0);
        for active in [1, 0, 1] {
            assert_eq!(
                SendMessageW(hwnd, WM_NCACTIVATE, active, 0),
                10 + active as isize
            );
        }
        assert_eq!(SendMessageW(hwnd, WM_ERASEBKGND, 0, 0), 1);
        assert_eq!(SendMessageW(hwnd, WM_NCPAINT, 1, 0), 12);
        use windows_sys::Win32::UI::WindowsAndMessaging::{PeekMessageW, PM_REMOVE};
        for (max, expected) in [(true, SC_MAXIMIZE), (false, SC_RESTORE)] {
            assert!(post_zoom(hwnd, max));
            let mut msg = std::mem::zeroed();
            assert_ne!(
                PeekMessageW(&mut msg, hwnd, WM_SYSCOMMAND, WM_SYSCOMMAND, PM_REMOVE),
                0
            );
            assert_eq!(msg.wParam, expected as usize);
        }
        RemoveWindowSubclass(hwnd, Some(probe), 2);
        assert_ne!(DestroyWindow(hwnd), 0);
    }
}

#[test]
fn hidden_window_draws_from_the_top_and_keeps_round_corners() {
    use std::time::Duration;
    use windows_sys::Win32::Graphics::Dwm::{
        DwmGetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
        DWMWCP_ROUND,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageW, ICON_BIG, ICON_SMALL, WM_GETICON,
    };
    use winit::platform::{
        pump_events::EventLoopExtPumpEvents, windows::EventLoopBuilderExtWindows,
    };

    // Use the actual winit window and frame configuration without starting the manager.
    #[derive(Default)]
    struct HiddenWindow(Option<Window>);
    impl ApplicationHandler for HiddenWindow {
        fn resumed(&mut self, events: &ActiveEventLoop) {
            let builder = egui::ViewportBuilder::default()
                .with_decorations(false)
                .with_transparent(true)
                .with_visible(false)
                .with_inner_size([320., 180.]);
            self.0 = Some(create_window(&egui::Context::default(), events, &builder).unwrap());
        }
        fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: WindowEvent) {}
    }
    let mut events = EventLoop::builder().with_any_thread(true).build().unwrap();
    let mut test = HiddenWindow::default();
    events.pump_app_events(Some(Duration::ZERO), &mut test);
    let window = test.0.unwrap();
    let hwnd = window_hwnd(&window).unwrap();
    for size in [ICON_SMALL, ICON_BIG] {
        assert_ne!(
            unsafe { SendMessageW(hwnd, WM_GETICON, size as usize, 0) },
            0
        );
    }
    let ctx = egui::Context::default();
    let mut appearance = super::appearance::Appearance::default();
    appearance.attach(&ctx, &window);
    let mut canvas = Canvas::default();
    let mut previous = Vec::new();
    for round in 0..48 {
        let dark = round % 2 == 0;
        appearance.system_theme_changed(&ctx, dark);
        appearance.sync(&ctx);
        assert_eq!(ctx.global_style().visuals.dark_mode, dark);
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(320., 180.),
                )),
                ..Default::default()
            },
            |ui| {
                ui.painter()
                    .rect_filled(ui.max_rect(), 0, crate::theme::colors(dark).base);
                appearance.controls(ui);
            },
        );
        let meshes = ctx.tessellate(out.shapes, out.pixels_per_point);
        let pixels = canvas.render([320, 180], 1., &mut out.textures_delta, &meshes);
        assert!(pixels.iter().all(|p| p[3] > 0));
        appearance.before_present();
        present(hwnd, 320, 180, pixels, 320, 180);
        canvas.exchange(&mut previous);
        assert_eq!(window.is_visible(), Some(false));
        assert_eq!(
            window.inner_position().unwrap(),
            window.outer_position().unwrap()
        );
        assert_eq!(window.inner_size(), window.outer_size());
        for (attribute, expected) in [
            (DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND),
            (DWMWA_USE_IMMERSIVE_DARK_MODE, i32::from(dark)),
        ] {
            let mut value = 0i32;
            let result = unsafe {
                DwmGetWindowAttribute(hwnd, attribute as u32, (&mut value as *mut i32).cast(), 4)
            };
            // Windows 10 doesn't expose all of the Windows 11 frame attributes.
            if result >= 0 {
                assert_eq!(value, expected, "DWM attribute {attribute}");
            }
        }
    }
}

// Open only our own test window and compare its displayed client pixels with
// the frame we produced. No desktop images or user content are saved.
#[test]
#[ignore = "requires a separate test process for winit and permission to create a private desktop"]
fn sandbox_display() {
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, CreateDesktopW, SetThreadDesktop,
    };
    // The OS desktop is never activated. User windows, focus and settings are untouched.
    let name = crate::ffi::wide(&format!("ManagerWindowTest-{}", std::process::id()));
    let desktop = unsafe {
        CreateDesktopW(
            name.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            0x10000000,
            std::ptr::null(),
        )
    };
    assert_ne!(desktop, 0, "{}", std::io::Error::last_os_error());
    let result = std::thread::spawn(move || {
        assert_ne!(
            unsafe { SetThreadDesktop(desktop) },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        display_test();
    })
    .join();
    unsafe {
        CloseDesktop(desktop);
    }
    result.unwrap()
}
#[cfg(test)]
fn display_test() {
    use std::time::Duration;
    use winit::{
        dpi::PhysicalSize,
        platform::{pump_events::EventLoopExtPumpEvents, windows::EventLoopBuilderExtWindows},
    };
    let mut events = EventLoop::<Event>::with_user_event()
        .with_any_thread(true)
        .build()
        .unwrap();
    let mut driver = Driver::new(
        &events,
        egui::ViewportBuilder::default()
            .with_title("沙箱绘制检查")
            .with_decorations(false),
    );
    // Simulate a previous maximized session without reading or changing the user's preferences.
    let saved = Layout {
        width: 1000,
        height: 640,
        maximized: true,
    };
    driver
        .pending
        .as_mut()
        .unwrap()
        .run_job("测试加载", move |store| {
            store.window = Some(saved);
            |_: &mut App| {}
        });
    let timeout = Some(Duration::from_millis(80));
    for _ in 0..10 {
        events.pump_app_events(timeout, &mut driver);
        if driver.state.is_some() {
            break;
        }
    }
    let state = driver.state.as_ref().unwrap();
    assert!(state.startup.is_none() && state.window.is_maximized());
    let hwnd = window_hwnd(&state.window).unwrap();
    assert_eq!(Layout::capture(hwnd), Some(saved));
    let hit = |x: i32, y: i32| {
        use windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW;
        let mut pt = POINT { x, y };
        unsafe {
            assert_ne!(ClientToScreen(hwnd, &mut pt), 0);
            let packed = (pt.x as u16 as usize) | ((pt.y as u16 as usize) << 16);
            SendMessageW(hwnd, WM_NCHITTEST, 0, packed as LPARAM) as u32
        }
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{HTCAPTION, HTTOPLEFT};
    assert_eq!(hit(100, 1), HTCAPTION);
    assert!(post_zoom(hwnd, false));
    for _ in 0..4 {
        events.pump_app_events(timeout, &mut driver);
    }
    let restored = &driver.state.as_ref().unwrap().window;
    assert_eq!(restored.inner_size(), PhysicalSize::new(1000, 640));
    assert_eq!(
        Layout::capture(hwnd),
        Some(Layout {
            maximized: false,
            ..saved
        })
    );
    let screen = restored.primary_monitor().unwrap().size();
    let position = restored.outer_position().unwrap();
    assert!((2 * position.x + 1000 - screen.width as i32).abs() <= 2);
    assert!((2 * position.y + 640 - screen.height as i32).abs() <= 2);
    assert_eq!(hit(1, 1), HTTOPLEFT);
    assert_eq!(hit(150, 22), HTCAPTION);
    assert_ne!(hit(980, 22), HTCAPTION);
    println!("maximized startup, centered restore and native caption verified");
    let sizes = [(900, 560), (1140, 680), (960, 600)];
    for step in 0..sizes.len() + 2 {
        let window = &driver.state.as_ref().unwrap().window;
        if let Some(&(w, h)) = sizes.get(step) {
            let _ = window.request_inner_size(PhysicalSize::new(w, h));
        } else {
            RESIZE_SAMPLES.with(|v| v.borrow_mut().clear());
            assert!(post_zoom(window_hwnd(window).unwrap(), step == sizes.len()));
        }
        window.request_redraw();
        for _ in 0..6 {
            events.pump_app_events(timeout, &mut driver);
        }
        let s = driver.state.as_ref().unwrap();
        assert_eq!(hit(150, 22), HTCAPTION);
        let theme = s.app.appearance.button_rect.unwrap().center() * driver.ctx.pixels_per_point();
        assert_ne!(hit(theme.x as i32, theme.y as i32), HTCAPTION);
        let size = s.window.inner_size();
        assert_eq!(s.window.is_maximized(), step == sizes.len());
        if step != sizes.len() {
            let expected = sizes[step.min(sizes.len() - 1)];
            assert_eq!((size.width, size.height), expected);
        }
        let (w, h) = (size.width as usize, size.height as usize);
        if step >= sizes.len() {
            RESIZE_SAMPLES.with(|samples| {
                let samples = samples.borrow();
                println!("resize previews: {samples:?}");
                assert!(samples.iter().any(|&(a, b, pixel)| a == size.width
                    && b == size.height
                    && pixel < 0x00ff_ffff));
            });
        }
        let frame = PREVIEW.with(|slot| slot.borrow().pixels.clone());
        let pixels = &frame;
        assert_eq!(pixels.len(), w * h);
        let RawWindowHandle::Win32(raw) = s.window.window_handle().unwrap().as_raw() else {
            panic!()
        };
        let hwnd = raw.hwnd.get();
        let style = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32;
        assert_eq!(style & WS_CAPTION, WS_CAPTION, "native zoom style lost");
        if s.app.appearance.glass {
            let mut value = 0i32;
            let result = unsafe {
                windows_sys::Win32::Graphics::Dwm::DwmGetWindowAttribute(
                    hwnd,
                    38,
                    (&mut value as *mut i32).cast(),
                    4,
                )
            };
            assert!(result >= 0 && value == 3, "expected acrylic");
            assert!(pixels.iter().any(|p| p[3] > 0 && p[3] < 255));
            assert!(pixels.iter().all(|p| p[3] > 0));
            println!("acrylic enabled");
        }
        let mut matched = 0;
        let mut samples = 0;
        let mut distinct = std::collections::HashSet::new();
        unsafe {
            let dc = GetDC(hwnd);
            assert_ne!(dc, 0);
            for y in (12..h - 10).step_by(41) {
                for x in (19..w - 10).step_by(51) {
                    let actual = GetPixel(dc, x as i32, y as i32);
                    if actual == u32::MAX {
                        continue;
                    }
                    let [b, g, r, _] = pixels[y * w + x];
                    samples += 1;
                    if actual == u32::from_le_bytes([r, g, b, 0]) {
                        matched += 1;
                        distinct.insert(actual);
                    }
                }
            }
            ReleaseDC(hwnd, dc);
        }
        println!(
            "frame {w}x{h} matches {matched}/{samples}, {} colors",
            distinct.len()
        );
        assert!(samples > 100 && matched * 100 >= samples * 98 && distinct.len() >= 6);
    }

    // Inject only egui input on this test's private desktop. Exercise the real
    // frame loop, viewport commands, DWM tint and reused image buffers together.
    use crate::store::ThemeMode::{Auto, Dark, Light};
    let rounds = if cfg!(debug_assertions) { 6 } else { 60 };
    for mode in [Light, Dark, Auto].into_iter().cycle().take(rounds) {
        for pressed in [true, false] {
            let state = driver.state.as_mut().unwrap();
            let pos = state.app.appearance.button_rect.unwrap().center();
            let raw = state.input.egui_input_mut();
            raw.events.push(egui::Event::PointerMoved(pos));
            raw.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            });
            state.window.request_redraw();
            events.pump_app_events(Some(Duration::from_millis(5)), &mut driver);
        }
        events.pump_app_events(Some(Duration::from_millis(5)), &mut driver);
        assert_eq!(driver.state.as_ref().unwrap().app.appearance.mode(), mode);
    }
    println!("theme switches: {rounds}");
    driver.state.as_ref().unwrap().window.set_minimized(true);
    for _ in 0..3 {
        events.pump_app_events(timeout, &mut driver);
    }
    let state = driver.state.as_mut().unwrap();
    assert_eq!(state.window.is_minimized(), Some(true));
    state
        .app
        .run_job("后台测试", |_| |app: &mut App| app.page = 42);
    for _ in 0..10 {
        events.pump_app_events(timeout, &mut driver);
        if driver.state.as_ref().unwrap().app.page == 42 {
            break;
        }
    }
    let state = driver.state.as_ref().unwrap();
    assert_eq!(state.window.is_minimized(), Some(true));
    assert_eq!(
        state.app.page, 42,
        "background completion required a redraw"
    );
    assert_eq!(state.app.store.window, Some(saved));
    assert!(!state.app.environment.preferences_pending());
    let state = driver.state.as_mut().unwrap();
    state.app.close_pending = true;
    state
        .app
        .run_job("测试关闭", |_| |app: &mut App| app.page = 43);
    for _ in 0..10 {
        let status = events.pump_app_events(timeout, &mut driver);
        if let winit::platform::pump_events::PumpStatus::Exit(0) = status {
            assert_eq!(driver.state.as_ref().unwrap().app.page, 43);
            println!("deferred close while minimized verified");
            return;
        }
    }
    panic!("minimized window did not close after the background job");
}
