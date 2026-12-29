use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Color32, ColorImage, CornerRadius, Rect, Stroke, TextureHandle, TextureId,
    TextureOptions, Ui, Vec2,
};

use crate::ui::{icons, theme};

const MAX_CACHE_ENTRIES: usize = 512;
/// How long exit waits for an extraction in progress. The shell can block for much longer
/// than this on an executable that lives on an unreachable network share.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

enum IconState {
    Loading,
    Ready(TextureHandle),
    /// The path has no usable icon. Kept so it is not tried again every frame.
    Failed,
}

struct CachedIcon {
    state: IconState,
    last_used_frame: u64,
}

/// Cross-platform icon cache mapping executable paths to GPU textures.
///
/// Icons load on one background thread and a placeholder is drawn until they arrive.
/// The extraction logic is isolated in `load_icon_image` so macOS and Linux
/// backends can plug in their own native icon loader without touching UI code.
pub struct ProcessIconCache {
    entries: HashMap<String, CachedIcon>,
    frame: u64,
    worker: IconWorker,
}

impl ProcessIconCache {
    pub fn new(ctx: &egui::Context) -> Self {
        Self::with_loader(ctx, load_icon_image)
    }

    fn with_loader(
        ctx: &egui::Context,
        load: impl FnMut(&str) -> Option<ColorImage> + Send + 'static,
    ) -> Self {
        Self {
            entries: HashMap::new(),
            frame: 0,
            worker: IconWorker::spawn(ctx.clone(), load),
        }
    }

    /// Uploads icons that finished loading since the last frame.
    pub fn begin_frame(&mut self, ctx: &egui::Context) {
        self.frame += 1;
        while let Ok((path, image)) = self.worker.results.try_recv() {
            self.store(ctx, path, image);
        }
    }

    fn store(&mut self, ctx: &egui::Context, path: String, image: Option<ColorImage>) {
        if let Some(entry) = self.entries.get_mut(&path) {
            entry.state = match image {
                Some(img) => IconState::Ready(ctx.load_texture(
                    format!("proc_icon:{path}"),
                    img,
                    TextureOptions::LINEAR,
                )),
                None => IconState::Failed,
            };
        }
    }

    /// Returns the icon for `path` if it is loaded, and queues it if it has not been requested.
    fn icon(&mut self, path: &str) -> Option<TextureId> {
        if let Some(entry) = self.entries.get_mut(path) {
            entry.last_used_frame = self.frame;
            return match &entry.state {
                IconState::Ready(tex) => Some(tex.id()),
                IconState::Loading | IconState::Failed => None,
            };
        }

        if self.entries.len() >= MAX_CACHE_ENTRIES && !self.evict_least_recently_used() {
            return None;
        }
        let state = if self.worker.request(path) {
            IconState::Loading
        } else {
            IconState::Failed
        };
        self.entries.insert(
            path.to_owned(),
            CachedIcon {
                state,
                last_used_frame: self.frame,
            },
        );
        None
    }

    /// Frees one slot. Loading entries stay, so that a path in the queue is never queued again,
    /// and so do icons already drawn this frame. Returns `false` if that leaves nothing to evict.
    fn evict_least_recently_used(&mut self) -> bool {
        let oldest = self
            .entries
            .iter()
            .filter(|(_, e)| {
                !matches!(e.state, IconState::Loading) && e.last_used_frame < self.frame
            })
            .min_by_key(|(_, e)| e.last_used_frame)
            .map(|(path, _)| path.clone());
        match oldest {
            Some(path) => self.entries.remove(&path).is_some(),
            None => false,
        }
    }

    pub fn draw(&mut self, ui: &mut Ui, exe_path: Option<&str>, is_system: bool, size: f32) {
        let (rect, _resp) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
        if !ui.is_rect_visible(rect) {
            return;
        }

        // Skip NT device paths that cannot be resolved by shell APIs.
        let icon = exe_path
            .filter(|path| !path.is_empty() && !path.starts_with(r"\Device\"))
            .and_then(|path| self.icon(path));
        match icon {
            Some(tex) => {
                ui.painter().image(
                    tex,
                    rect,
                    Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                    Color32::WHITE,
                );
            }
            None => draw_placeholder(ui, rect, is_system),
        }
    }
}

/// The background thread that extracts icons, one at a time and in request order.
struct IconWorker {
    /// `None` only while shutting down. Dropping it ends the thread's loop.
    requests: Option<Sender<String>>,
    results: Receiver<(String, Option<ColorImage>)>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl IconWorker {
    fn spawn(
        ctx: egui::Context,
        mut load: impl FnMut(&str) -> Option<ColorImage> + Send + 'static,
    ) -> Self {
        let (requests, request_rx) = mpsc::channel::<String>();
        let (result_tx, results) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("process-icons".to_owned())
            .spawn(move || {
                #[cfg(target_os = "windows")]
                let _com = ComApartment::enter();
                for path in request_rx {
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    let image = load(&path);
                    if result_tx.send((path, image)).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            })
            .expect("failed to spawn process icon thread");
        Self {
            requests: Some(requests),
            results,
            stop,
            thread: Some(thread),
        }
    }

    fn request(&self, path: &str) -> bool {
        self.requests
            .as_ref()
            .is_some_and(|tx| tx.send(path.to_owned()).is_ok())
    }
}

impl Drop for IconWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.requests = None;
        let Some(thread) = self.thread.take() else {
            return;
        };
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        while !thread.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        if thread.is_finished() {
            let _ = thread.join();
        }
    }
}

/// COM initialized on the current thread, which `SHGetFileInfoW` requires.
#[cfg(target_os = "windows")]
struct ComApartment {
    initialized: bool,
}

#[cfg(target_os = "windows")]
impl ComApartment {
    fn enter() -> Self {
        use windows_sys::Win32::System::Com::{
            CoInitializeEx, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        };
        // SAFETY: The reserved pointer must be null. `Drop` balances a successful call, on the same
        // thread because the guard is a local of the worker's thread function.
        let hr = unsafe {
            CoInitializeEx(
                std::ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        Self {
            initialized: hr >= 0,
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: Balances the successful `CoInitializeEx` made on this thread in `enter`.
            unsafe { windows_sys::Win32::System::Com::CoUninitialize() };
        }
    }
}

fn draw_placeholder(ui: &Ui, rect: Rect, is_system: bool) {
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::ZERO, theme::BG_ELEVATED);
    painter.rect_stroke(
        rect,
        CornerRadius::ZERO,
        Stroke::new(1.0, theme::BORDER_HAIRLINE),
        egui::StrokeKind::Inside,
    );
    let icon = if is_system {
        icons::UiIcon::Shield
    } else {
        icons::UiIcon::App
    };
    icons::paint_small_icon(painter, rect.shrink(1.0), icon, theme::TEXT_MUTED);
}

#[cfg(target_os = "windows")]
fn load_icon_image(path: &str) -> Option<ColorImage> {
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Graphics::Gdi::{
        DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    };
    use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_SMALLICON};
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};

    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `SHFILEINFOW` is a plain C struct (null handle, integers, `u16` arrays), so all-zeroes is valid.
    let mut shfi: SHFILEINFOW = unsafe { zeroed() };
    // SAFETY: `wide` is null-terminated UTF-16 that outlives the call, and `shfi` is a writable
    // `SHFILEINFOW` whose exact size is passed.
    let ok = unsafe {
        SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut shfi,
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_SMALLICON,
        )
    };
    if ok == 0 || shfi.hIcon.is_null() {
        return None;
    }

    let result = (|| {
        // SAFETY: `ICONINFO` is a plain C struct (integers and null bitmap handles), so all-zeroes is valid.
        let mut info: ICONINFO = unsafe { zeroed() };
        // SAFETY: `shfi.hIcon` is the non-null icon returned by `SHGetFileInfoW`, not yet destroyed,
        // and `info` is a writable `ICONINFO`.
        if unsafe { GetIconInfo(shfi.hIcon, &mut info) } == 0 {
            return None;
        }

        let res = if !info.hbmColor.is_null() {
            // SAFETY: `BITMAP` is a plain C struct (integers and a null pointer), so all-zeroes is valid.
            let mut bm: BITMAP = unsafe { zeroed() };
            // SAFETY: `info.hbmColor` is a non-null bitmap from `GetIconInfo`, not yet deleted, and `bm`
            // is writable for the `size_of::<BITMAP>()` bytes passed.
            let got = unsafe {
                GetObjectW(
                    info.hbmColor,
                    size_of::<BITMAP>() as i32,
                    (&mut bm as *mut BITMAP).cast(),
                )
            };
            if got != 0
                && bm.bmWidth > 0
                && bm.bmHeight > 0
                && bm.bmWidth <= 64
                && bm.bmHeight <= 64
            {
                let w = bm.bmWidth as usize;
                let h = bm.bmHeight as usize;
                // SAFETY: `BITMAPINFO` is a plain C struct of integers, so all-zeroes is valid.
                let mut bmi: BITMAPINFO = unsafe { zeroed() };
                bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
                bmi.bmiHeader.biWidth = bm.bmWidth;
                // Negative height requests a top-down DIB so rows match egui image order.
                bmi.bmiHeader.biHeight = -bm.bmHeight;
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;

                let mut bgra = vec![0u8; w * h * 4];
                // SAFETY: A null window asks for the screen DC. A non-null result is released below.
                let hdc = unsafe { GetDC(std::ptr::null_mut()) };
                let lines = if !hdc.is_null() {
                    // SAFETY: `hdc` and `info.hbmColor` are live handles, and the bitmap is not selected into
                    // a DC. `bmi` asks for `h` rows of `w` 32-bit pixels, exactly the `w * h * 4` bytes
                    // in `bgra`. `BI_RGB` at 32 bits writes no color table past `bmi`.
                    let n = unsafe {
                        GetDIBits(
                            hdc,
                            info.hbmColor,
                            0,
                            h as u32,
                            bgra.as_mut_ptr().cast(),
                            &mut bmi,
                            DIB_RGB_COLORS,
                        )
                    };
                    // SAFETY: `hdc` came from `GetDC(null)` on this thread and is released exactly once,
                    // with the same null window.
                    unsafe {
                        ReleaseDC(std::ptr::null_mut(), hdc);
                    }
                    n
                } else {
                    0
                };

                if lines > 0 {
                    let (pixels, _) = bgra.as_chunks::<4>();
                    let has_alpha = pixels.iter().any(|p| p[3] != 0);
                    let mut rgba = Vec::with_capacity(w * h * 4);
                    for p in pixels {
                        rgba.push(p[2]); // R
                        rgba.push(p[1]); // G
                        rgba.push(p[0]); // B
                        rgba.push(if has_alpha { p[3] } else { 255 }); // A
                    }
                    Some(ColorImage::from_rgba_unmultiplied([w, h], &rgba))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        // SAFETY: `GetIconInfo` gave us ownership of both bitmaps. Neither is selected into a DC or
        // used after this, and each non-null handle is deleted once.
        unsafe {
            if !info.hbmColor.is_null() {
                DeleteObject(info.hbmColor);
            }
            if !info.hbmMask.is_null() {
                DeleteObject(info.hbmMask);
            }
        }
        res
    })();

    // SAFETY: `SHGetFileInfoW` gave us ownership of the non-null `shfi.hIcon`. It is destroyed once
    // and not used afterwards.
    unsafe {
        DestroyIcon(shfi.hIcon);
    }
    result
}

#[cfg(not(target_os = "windows"))]
fn load_icon_image(_path: &str) -> Option<ColorImage> {
    // Future macOS (NSWorkspace) / Linux (xdg icon theme) hook.
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    type Calls = Arc<Mutex<Vec<String>>>;

    /// A cache whose loader records each call. Paths starting with "bad" have no icon.
    /// Each load waits for a message on (or the closing of) the returned gate.
    fn fake_cache(ctx: &egui::Context) -> (ProcessIconCache, Calls, Sender<()>) {
        let calls = Calls::default();
        let log = Arc::clone(&calls);
        let (gate, gate_rx) = mpsc::channel::<()>();
        let cache = ProcessIconCache::with_loader(ctx, move |path| {
            let _ = gate_rx.recv();
            log.lock().unwrap().push(path.to_owned());
            (!path.starts_with("bad")).then(|| ColorImage::filled([1, 1], Color32::WHITE))
        });
        (cache, calls, gate)
    }

    /// Waits for `n` icons to finish loading, then starts a new frame.
    fn finish_loads(cache: &mut ProcessIconCache, ctx: &egui::Context, n: usize) {
        for _ in 0..n {
            let (path, image) = cache
                .worker
                .results
                .recv_timeout(Duration::from_secs(10))
                .expect("icon worker should answer every request");
            cache.store(ctx, path, image);
        }
        cache.begin_frame(ctx);
    }

    fn times_loaded(calls: &Calls, path: &str) -> usize {
        calls.lock().unwrap().iter().filter(|p| *p == path).count()
    }

    #[test]
    fn a_path_is_queued_once_and_shown_after_loading() {
        let ctx = egui::Context::default();
        let (mut cache, calls, gate) = fake_cache(&ctx);

        // The gate holds the load open, so these all happen while it is in progress.
        for _ in 0..20 {
            cache.begin_frame(&ctx);
            assert!(cache.icon("a.exe").is_none());
        }
        drop(gate);
        finish_loads(&mut cache, &ctx, 1);

        assert!(cache.icon("a.exe").is_some());
        // A second path proves the queue held nothing else for the first one.
        cache.icon("b.exe");
        finish_loads(&mut cache, &ctx, 1);
        assert_eq!(*calls.lock().unwrap(), ["a.exe", "b.exe"]);
    }

    #[test]
    fn failures_are_remembered() {
        let ctx = egui::Context::default();
        let (mut cache, calls, gate) = fake_cache(&ctx);
        drop(gate);

        cache.icon("bad.exe");
        finish_loads(&mut cache, &ctx, 1);
        for _ in 0..20 {
            cache.begin_frame(&ctx);
            assert!(cache.icon("bad.exe").is_none());
        }
        cache.icon("b.exe");
        finish_loads(&mut cache, &ctx, 1);
        assert_eq!(times_loaded(&calls, "bad.exe"), 1);
    }

    #[test]
    fn full_cache_evicts_the_least_recently_used_icon() {
        let ctx = egui::Context::default();
        let (mut cache, calls, gate) = fake_cache(&ctx);
        drop(gate);

        for i in 0..MAX_CACHE_ENTRIES {
            cache.begin_frame(&ctx);
            cache.icon(&format!("{i}.exe"));
        }
        while cache
            .entries
            .values()
            .any(|e| matches!(e.state, IconState::Loading))
        {
            finish_loads(&mut cache, &ctx, 1);
        }

        // Using the oldest icon makes "1.exe" the next to go.
        assert!(cache.icon("0.exe").is_some());
        cache.begin_frame(&ctx);
        cache.icon("new.exe");
        finish_loads(&mut cache, &ctx, 1);

        assert_eq!(cache.entries.len(), MAX_CACHE_ENTRIES);
        assert!(cache.icon("new.exe").is_some());
        assert!(cache.icon("0.exe").is_some());
        assert!(!cache.entries.contains_key("1.exe"));

        // An evicted icon loads again when it is next needed.
        cache.icon("1.exe");
        finish_loads(&mut cache, &ctx, 1);
        assert!(cache.icon("1.exe").is_some());
        assert_eq!(times_loaded(&calls, "1.exe"), 2);
    }

    #[test]
    fn icons_still_loading_are_not_evicted_or_queued_again() {
        let ctx = egui::Context::default();
        let (mut cache, calls, gate) = fake_cache(&ctx);

        for i in 0..MAX_CACHE_ENTRIES {
            cache.icon(&format!("{i}.exe"));
        }
        cache.begin_frame(&ctx);
        assert!(cache.icon("extra.exe").is_none());
        assert!(!cache.entries.contains_key("extra.exe"));
        cache.icon("0.exe");

        drop(gate);
        finish_loads(&mut cache, &ctx, MAX_CACHE_ENTRIES);
        cache.icon("extra.exe");
        finish_loads(&mut cache, &ctx, 1);
        assert!(cache.icon("extra.exe").is_some());
        assert_eq!(calls.lock().unwrap().len(), MAX_CACHE_ENTRIES + 1);
    }

    #[test]
    fn dropping_the_cache_skips_queued_icons_and_ends_the_thread() {
        let ctx = egui::Context::default();
        let (mut cache, calls, gate) = fake_cache(&ctx);
        for i in 0..100 {
            cache.icon(&format!("{i}.exe"));
        }
        let stop = Arc::clone(&cache.worker.stop);
        let dropper = std::thread::spawn(move || drop(cache));
        while !stop.load(Ordering::Relaxed) {
            std::thread::yield_now();
        }
        drop(gate);
        dropper.join().unwrap();
        // Only the thread held the other reference to `calls`, so it has exited.
        assert_eq!(Arc::strong_count(&calls), 1);
        assert!(calls.lock().unwrap().len() <= 1);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn real_loader_extracts_a_shell_icon_on_the_worker() {
        let ctx = egui::Context::default();
        let mut cache = ProcessIconCache::new(&ctx);
        let path = r"C:\Windows\explorer.exe";
        cache.icon(path);
        finish_loads(&mut cache, &ctx, 1);
        assert!(cache.icon(path).is_some());
    }
}
