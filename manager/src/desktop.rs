//! Present complete alpha-preserving frames on local and remote desktops.
use super::{software::Canvas, App};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::time::Instant;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetWindowLongW, SetWindowLongW, SetWindowPos, GWL_STYLE, SWP_FRAMECHANGED, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, WS_CAPTION,
};
use winit::{
    application::ApplicationHandler,
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    window::{Window, WindowId},
};

pub fn run(viewport: egui::ViewportBuilder) {
    let Ok(events) = EventLoop::<Instant>::with_user_event().build() else {
        return;
    };
    let mut driver = Driver::new(&events, viewport);
    let _ = events.run_app(&mut driver);
}

struct Driver {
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
    shown: bool,
}
impl Driver {
    fn new(events: &EventLoop<Instant>, viewport: egui::ViewportBuilder) -> Self {
        let ctx = egui::Context::default();
        let proxy = events.create_proxy();
        ctx.set_request_repaint_callback(move |r| {
            if let Some(at) = Instant::now().checked_add(r.delay) {
                let _ = proxy.send_event(at);
            }
        });
        Self {
            ctx,
            viewport: viewport.with_transparent(true).with_visible(false),
            next: None,
            state: None,
        }
    }
}
impl ApplicationHandler<Instant> for Driver {
    fn resumed(&mut self, events: &ActiveEventLoop) {
        if self.state.is_some() {
            return;
        }
        let ctx = &self.ctx;
        let mut builder = self.viewport.clone();
        if let Some(m) = events.primary_monitor() {
            let size = m.size().to_logical::<f32>(m.scale_factor());
            builder = builder.with_inner_size([
                (size.width - 48.).clamp(900., 1200.),
                (size.height - 100.).clamp(560., 780.),
            ]);
        }
        let Ok(window) = egui_winit::create_window(ctx, events, &builder) else {
            events.exit();
            return;
        };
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
        let app = App::new(ctx, &window);
        let mut state = State {
            window,
            input,
            info,
            app,
            canvas: Canvas::default(),
            shown: false,
        };
        state.draw(ctx, events);
        self.state = Some(state);
    }
    fn user_event(&mut self, _: &ActiveEventLoop, at: Instant) {
        self.next = Some(self.next.map_or(at, |old| old.min(at)));
    }
    fn about_to_wait(&mut self, events: &ActiveEventLoop) {
        if self.next.is_some_and(|at| at <= Instant::now()) {
            self.next = None;
            if let Some(s) = &self.state {
                s.window.request_redraw();
            }
        }
        events.set_control_flow(self.next.map_or(ControlFlow::Wait, ControlFlow::WaitUntil));
    }
    fn window_event(&mut self, events: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        let Some(s) = self.state.as_mut() else { return };
        if id != s.window.id() {
            return;
        }
        match event {
            WindowEvent::Destroyed => events.exit(),
            WindowEvent::CloseRequested => {
                s.info.events.push(egui::ViewportEvent::Close);
                s.draw(&self.ctx, events);
            }
            WindowEvent::RedrawRequested => s.draw(&self.ctx, events),
            _ => {
                if s.input.on_window_event(&s.window, &event).repaint {
                    s.window.request_redraw();
                }
            }
        }
    }
}
impl State {
    fn draw(&mut self, ctx: &egui::Context, events: &ActiveEventLoop) {
        let size = self.window.inner_size();
        let close = self.info.close_requested();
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
        let root = out.viewport_output.remove(&egui::ViewportId::ROOT).unwrap();
        if close && !root.commands.contains(&egui::ViewportCommand::CancelClose) {
            out.textures_delta.clear();
            events.exit();
            return;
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
        if !self.shown {
            self.window.set_visible(true);
            self.shown = true;
        }
        ensure_custom_caption(&self.window);
        present(&self.window, size.width, size.height, pixels);
    }
}

// winit overrides WM_NCCALCSIZE for undecorated windows but retains WS_CAPTION.
// DWM can paint those system buttons over our custom ones after a style change.
fn ensure_custom_caption(window: &Window) {
    let Ok(handle) = window.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(raw) = handle.as_raw() else {
        return;
    };
    let hwnd = raw.hwnd.get();
    unsafe {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if style & WS_CAPTION == WS_CAPTION {
            SetWindowLongW(hwnd, GWL_STYLE, (style & !WS_CAPTION) as i32);
            SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOACTIVATE | SWP_NOZORDER | SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED,
            );
        }
    }
}

fn present(window: &Window, w: u32, h: u32, pixels: &[[u8; 4]]) {
    if w == 0 || h == 0 {
        return;
    }
    let Ok(handle) = window.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(raw) = handle.as_raw() else {
        return;
    };
    let hwnd = raw.hwnd.get();
    assert_eq!(pixels.len(), w as usize * h as usize);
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
            ReleaseDC(hwnd, dc);
        }
    }
}

// Open only our own test window and compare its displayed client pixels with
// the frame we produced. No desktop images or user content are saved.
#[test]
#[ignore = "needs a visible, isolated Windows desktop"]
fn sandbox_display() {
    use std::time::Duration;
    use winit::{
        dpi::PhysicalSize,
        platform::{pump_events::EventLoopExtPumpEvents, windows::EventLoopBuilderExtWindows},
    };
    let mut events = EventLoop::<Instant>::with_user_event()
        .with_any_thread(true)
        .build()
        .unwrap();
    let mut driver = Driver::new(
        &events,
        egui::ViewportBuilder::default()
            .with_title("沙箱绘制检查")
            .with_decorations(false),
    );
    let timeout = Some(Duration::from_millis(80));
    events.pump_app_events(timeout, &mut driver);
    let sizes = [(900, 560), (1140, 680), (960, 600)];
    for step in 0..sizes.len() + 2 {
        let window = &driver.state.as_ref().unwrap().window;
        if let Some(&(w, h)) = sizes.get(step) {
            let _ = window.request_inner_size(PhysicalSize::new(w, h));
        } else {
            window.set_maximized(step == sizes.len());
        }
        window.request_redraw();
        for _ in 0..6 {
            events.pump_app_events(timeout, &mut driver);
        }
        let s = driver.state.as_ref().unwrap();
        let size = s.window.inner_size();
        assert_eq!(s.window.is_maximized(), step == sizes.len());
        if step != sizes.len() {
            let expected = sizes[step.min(sizes.len() - 1)];
            assert_eq!((size.width, size.height), expected);
        }
        let (w, h) = (size.width as usize, size.height as usize);
        let pixels = s.canvas.pixels();
        assert_eq!(pixels.len(), w * h);
        let RawWindowHandle::Win32(raw) = s.window.window_handle().unwrap().as_raw() else {
            panic!()
        };
        let hwnd = raw.hwnd.get();
        let style = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32;
        assert_ne!(style & WS_CAPTION, WS_CAPTION, "native caption reappeared");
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
}
