#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use rust_task_storage::ui;

use std::ptr::null_mut;

use eframe::egui;
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

fn main() {
    let native_options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_title("rust-task-storage")
            .with_icon(std::sync::Arc::new(egui::IconData {
                rgba: include_bytes!("../assets/icon_64.rgba").to_vec(),
                width: 64,
                height: 64,
            }))
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([840.0, 520.0]),
        ..Default::default()
    };

    if let Err(err) = eframe::run_native(
        "rust-task-storage",
        native_options,
        Box::new(|cc| Ok(Box::new(ui::PerfMonApp::new(cc)))),
    ) {
        show_startup_error(&format!(
            "Failed to initialize OpenGL 2.0+ UI (eframe glow):\n\n{err}\n\nNote: If running inside a basic VM or RDP session without 3D acceleration, enable OpenGL/3D graphics."
        ));
    }
}

fn show_startup_error(msg: &str) {
    let title: Vec<u16> = "Performance Monitor - Startup Error"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let body: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `body` and `title` are NUL-terminated UTF-16 buffers valid for the duration of `MessageBoxW`.
    unsafe {
        MessageBoxW(
            null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}
