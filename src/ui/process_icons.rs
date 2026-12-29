use std::collections::HashMap;

use eframe::egui::{
    self, Color32, CornerRadius, Rect, Stroke, TextureHandle, TextureOptions, Ui, Vec2,
};

use crate::ui::{icons, theme};

const MAX_LOADS_PER_FRAME: usize = 16;
const MAX_CACHE_ENTRIES: usize = 512;

/// Cross-platform icon cache mapping executable paths to GPU textures.
///
/// The extraction logic is isolated in `load_icon_image` so macOS and Linux
/// backends can plug in their own native icon loader without touching UI code.
#[derive(Default)]
pub struct ProcessIconCache {
    entries: HashMap<String, Option<TextureHandle>>,
    loads_this_frame: usize,
}

impl ProcessIconCache {
    pub fn begin_frame(&mut self) {
        self.loads_this_frame = 0;
    }

    pub fn draw(&mut self, ui: &mut Ui, exe_path: Option<&str>, is_system: bool, size: f32) {
        let (rect, _resp) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
        if !ui.is_rect_visible(rect) {
            return;
        }

        if let Some(path) = exe_path {
            // Skip NT device paths that cannot be resolved by shell APIs.
            if !path.is_empty() && !path.starts_with(r"\Device\") {
                if !self.entries.contains_key(path)
                    && self.loads_this_frame < MAX_LOADS_PER_FRAME
                    && self.entries.len() < MAX_CACHE_ENTRIES
                {
                    self.loads_this_frame += 1;
                    let tex = load_icon_image(path).map(|img| {
                        ui.ctx().load_texture(
                            format!("proc_icon:{path}"),
                            img,
                            TextureOptions::LINEAR,
                        )
                    });
                    self.entries.insert(path.to_owned(), tex);
                }

                if let Some(Some(tex)) = self.entries.get(path) {
                    ui.painter().image(
                        tex.id(),
                        rect,
                        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        Color32::WHITE,
                    );
                    return;
                }
            }
        }

        draw_placeholder(ui, rect, is_system);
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
fn load_icon_image(path: &str) -> Option<egui::ColorImage> {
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
                    Some(egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba))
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
fn load_icon_image(_path: &str) -> Option<egui::ColorImage> {
    // Future macOS (NSWorkspace) / Linux (xdg icon theme) hook.
    None
}
