pub mod cards;
pub mod icons;
pub mod modals;
pub mod storage;
pub mod table;
pub mod theme;
pub mod treemap;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND,
};

use crate::model::{
    ActionOutcome, ActionToast, AppState, CulpritFilter, GroupMode, ProcessEntry, ProcessGroup,
    ProcessKey, PulseSeverity, SamplerCmd, TelemetrySnapshot, ViewMode,
};
use crate::telemetry::{start_sampler, SamplerHandle};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UiNavigation {
    None,
    JumpToProcessPid(u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum AppTab {
    #[default]
    Performance,
    Storage,
}

pub struct PerfMonApp {
    active_tab: AppTab,
    state: AppState,
    storage: storage::StorageTabController,
    sampler: SamplerHandle,
    hwnd: isize,
    search_focus_requested: bool,
    search_has_focus: bool,
    last_sent_selected: Option<ProcessKey>,
    was_frozen: bool,
}

impl PerfMonApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let hwnd = extract_win32_hwnd(cc);
        apply_win11_dwm_chrome(hwnd);
        configure_fonts_and_style(&cc.egui_ctx);

        let ctx_clone = cc.egui_ctx.clone();
        let sampler = start_sampler(Some(Box::new(move || {
            ctx_clone.request_repaint();
        })));

        Self {
            active_tab: AppTab::Performance,
            state: AppState::default(),
            storage: storage::StorageTabController::new(),
            sampler,
            hwnd,
            search_focus_requested: false,
            search_has_focus: false,
            last_sent_selected: None,
            was_frozen: false,
        }
    }

    pub fn jump_to_pid(&mut self, pid: u32, now: Instant) {
        self.active_tab = AppTab::Performance;
        self.state.view_mode = ViewMode::AllProcesses;
        self.state.group_mode = GroupMode::Flat;
        self.state.filter = CulpritFilter::All;
        self.state.search_query.clear();

        if let Some(found) = self
            .state
            .processes
            .iter()
            .find(|(k, p)| k.pid == pid && p.alive)
            .map(|(k, _)| *k)
        {
            self.state.selected = Some(found);
            self.state.freeze.modal_or_select_until = Some(now + Duration::from_secs(6));
            table::rebuild_display_order(&mut self.state);
        } else {
            table::rebuild_display_order(&mut self.state);
            self.state.toast = Some(ActionToast {
                message: format!("Process PID {pid} is no longer running or not yet sampled."),
                is_error: false,
                is_warning: true,
                show_admin_btn: false,
                expires_at: now + Duration::from_secs(5),
            });
        }
    }

    fn apply_snapshot(&mut self, snap: TelemetrySnapshot, now: Instant) {
        self.state.is_elevated = snap.is_elevated;
        self.state.pdh_available = snap.pdh_available;
        self.state.vitals = snap.vitals;
        self.state.pulse = snap.pulse;

        if let Some((wait_key, name, _deadline)) = &self.state.graceful_wait {
            if !snap.processes.iter().any(|p| p.key == *wait_key) {
                let msg = format!("{name} closed gracefully.");
                self.state.graceful_wait = None;
                self.state.toast = Some(ActionToast {
                    message: msg,
                    is_error: false,
                    is_warning: false,
                    show_admin_btn: false,
                    expires_at: now + Duration::from_secs(5),
                });
            }
        }

        if self.state.freeze.is_frozen(now) {
            let new_map: HashMap<_, ProcessEntry> =
                snap.processes.into_iter().map(|p| (p.key, p)).collect();
            let mut exited = 0usize;
            for (k, existing) in self.state.processes.iter_mut() {
                if let Some(fresh) = new_map.get(k) {
                    *existing = fresh.clone();
                } else {
                    existing.alive = false;
                    exited += 1;
                }
            }
            let pending_new = new_map
                .keys()
                .filter(|k| !self.state.processes.contains_key(k))
                .count();

            let new_groups: HashMap<u64, ProcessGroup> =
                snap.groups.into_iter().map(|g| (g.group_id, g)).collect();
            for (gid, existing) in self.state.groups.iter_mut() {
                if let Some(fresh) = new_groups.get(gid) {
                    *existing = fresh.clone();
                }
            }

            self.state.exited_count = exited;
            self.state.pending_new_count = pending_new;
        } else {
            self.state.processes = snap.processes.into_iter().map(|p| (p.key, p)).collect();
            self.state.groups = snap.groups.into_iter().map(|g| (g.group_id, g)).collect();
            self.state.exited_count = 0;
            self.state.pending_new_count = 0;
            table::rebuild_display_order(&mut self.state);
        }
    }

    fn handle_outcome(&mut self, ctx: &egui::Context, outcome: ActionOutcome, now: Instant) {
        let expires_at = now + Duration::from_secs(6);
        match outcome {
            ActionOutcome::ElevationLaunched => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ActionOutcome::Success(msg) => {
                self.state.toast = Some(ActionToast {
                    message: msg,
                    is_error: false,
                    is_warning: false,
                    show_admin_btn: false,
                    expires_at,
                });
            }
            ActionOutcome::RequiresAdmin(msg) => {
                self.state.toast = Some(ActionToast {
                    message: msg,
                    is_error: false,
                    is_warning: true,
                    show_admin_btn: true,
                    expires_at,
                });
            }
            ActionOutcome::ProtectedPpl(msg)
            | ActionOutcome::PartialEcoModeError(msg)
            | ActionOutcome::NoVisibleWindow(msg)
            | ActionOutcome::ElevationCanceledOrFailed(msg) => {
                self.state.toast = Some(ActionToast {
                    message: msg,
                    is_error: false,
                    is_warning: true,
                    show_admin_btn: false,
                    expires_at,
                });
            }
            ActionOutcome::PidMismatch(msg) | ActionOutcome::Error(msg) => {
                self.state.toast = Some(ActionToast {
                    message: msg,
                    is_error: true,
                    is_warning: false,
                    show_admin_btn: false,
                    expires_at,
                });
            }
        }
    }
}

impl eframe::App for PerfMonApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let now = Instant::now();

        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        if minimized != self.state.was_minimized {
            self.state.was_minimized = minimized;
            let _ = self
                .sampler
                .cmd_tx
                .send(SamplerCmd::SetMinimized(minimized));
        }

        if let Some(snap) = self
            .sampler
            .latest_snapshot
            .lock()
            .ok()
            .and_then(|mut g| g.take())
        {
            self.apply_snapshot(snap, now);
        }

        while let Ok(outcome) = self.sampler.outcome_rx.try_recv() {
            self.handle_outcome(&ctx, outcome, now);
        }

        if minimized {
            return;
        }

        // Keyboard shortcuts
        let (ctrl_f, space_pressed, esc_pressed) = ctx.input(|i| {
            (
                i.modifiers.ctrl && i.key_pressed(egui::Key::F),
                i.key_pressed(egui::Key::Space),
                i.key_pressed(egui::Key::Escape),
            )
        });

        if ctrl_f {
            self.search_focus_requested = true;
        }
        if space_pressed && !self.search_has_focus && self.state.pending_confirm.is_none() {
            self.state.freeze.manual_pinned = !self.state.freeze.manual_pinned;
            if !self.state.freeze.is_frozen(now) {
                let _ = self.sampler.cmd_tx.send(SamplerCmd::ForceRefresh);
            }
        }
        if esc_pressed {
            if self.state.pending_confirm.is_some() {
                self.state.pending_confirm = None;
            } else if self.state.selected.is_some() {
                self.state.selected = None;
            } else if !self.state.search_query.is_empty() {
                self.state.search_query.clear();
                table::rebuild_display_order(&mut self.state);
            }
        }

        // Expire or schedule short UI-only timers (never poll continuously).
        if let Some(until) = self.state.freeze.modal_or_select_until {
            if now >= until {
                self.state.freeze.modal_or_select_until = None;
            } else {
                ctx.request_repaint_after(until - now);
            }
        }
        if let Some((_, _, dl)) = &self.state.graceful_wait {
            if now < *dl {
                ctx.request_repaint_after(*dl - now);
            }
        }
        if let Some(toast) = &self.state.toast {
            if now >= toast.expires_at {
                self.state.toast = None;
            } else {
                ctx.request_repaint_after(toast.expires_at - now);
            }
        }

        // Top App Tab Bar (Win11 Dark Graphite with active underline)
        egui::Panel::top("app_tabs")
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_BASE)
                    .stroke(egui::Stroke::new(1.0, theme::BORDER_HAIRLINE))
                    .inner_margin(egui::Margin::symmetric(12, 4)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (tab, label) in [
                        (AppTab::Performance, "Performance Monitor"),
                        (AppTab::Storage, "Storage Management"),
                    ] {
                        let active = self.active_tab == tab;
                        let text_color = if active {
                            theme::TEXT_PRIMARY
                        } else {
                            theme::TEXT_SECONDARY
                        };
                        let resp = ui.add(
                            egui::Button::new(RichText::new(label).strong().color(text_color))
                                .frame(false),
                        );
                        if active {
                            let y = resp.rect.bottom() + 2.0;
                            ui.painter().line_segment(
                                [
                                    egui::pos2(resp.rect.left() + 2.0, y),
                                    egui::pos2(resp.rect.right() - 2.0, y),
                                ],
                                egui::Stroke::new(2.0, theme::ACCENT_BLUE),
                            );
                        }
                        if resp.clicked() {
                            self.active_tab = tab;
                        }
                        ui.add_space(10.0);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                                .small()
                                .color(theme::TEXT_SECONDARY),
                        );
                    });
                });
            });

        if self.active_tab == AppTab::Storage {
            match self.storage.render_tab(ui, self.state.is_elevated) {
                storage::StorageUiAction::None => {}
                storage::StorageUiAction::JumpToProcessPid(pid) => self.jump_to_pid(pid, now),
                storage::StorageUiAction::RequestAdminElevation => {
                    let _ = self
                        .sampler
                        .cmd_tx
                        .send(SamplerCmd::RestartAsAdmin(self.hwnd));
                }
            }
            return;
        }

        // Top System Pulse & Controls Bar
        egui::Panel::top("pulse_bar")
            .frame(
                egui::Frame::NONE
                    .fill(Color32::from_rgb(22, 25, 31))
                    .stroke(egui::Stroke::new(1.0, Color32::from_rgb(44, 49, 60)))
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let (dot_color, label_prefix) = match self.state.pulse.severity {
                        PulseSeverity::Healthy => (Color32::from_rgb(34, 197, 94), "HEALTHY"),
                        PulseSeverity::Elevated => (Color32::from_rgb(245, 158, 11), "ELEVATED"),
                        PulseSeverity::Sluggish => (Color32::from_rgb(239, 68, 68), "SLUGGISH"),
                    };
                    ui.label(RichText::new("●").color(dot_color).size(14.0));
                    ui.label(RichText::new(label_prefix).strong().color(dot_color));
                    ui.label(RichText::new(&self.state.pulse.headline).strong());

                    if let Some(jump) = self.state.pulse.jump_filter {
                        let jump_label = match jump {
                            CulpritFilter::Hung => "Show Hung",
                            CulpritFilter::Disk => "Show Disk",
                            CulpritFilter::Ram => "Show RAM",
                            CulpritFilter::Cpu => "Show CPU",
                            CulpritFilter::Gpu => "Show GPU",
                            _ => "Show",
                        };
                        if ui.small_button(jump_label).clicked() {
                            self.state.filter = jump;
                            table::rebuild_display_order(&mut self.state);
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !self.state.is_elevated
                            && ui
                                .button("Restart as Admin")
                                .on_hover_text("Relaunch elevated to manage all system services")
                                .clicked()
                        {
                            let _ = self
                                .sampler
                                .cmd_tx
                                .send(SamplerCmd::RestartAsAdmin(self.hwnd));
                        }

                        if ui.button("Refresh").clicked() {
                            let _ = self.sampler.cmd_tx.send(SamplerCmd::ForceRefresh);
                        }

                        for (ms, lbl) in [(2000u64, "2s"), (1000u64, "1s")] {
                            if ui
                                .selectable_label(
                                    !self.state.paused && self.state.interval_ms == ms,
                                    lbl,
                                )
                                .clicked()
                            {
                                self.state.paused = false;
                                self.state.interval_ms = ms;
                                let _ = self.sampler.cmd_tx.send(SamplerCmd::SetPaused(false));
                                let _ = self.sampler.cmd_tx.send(SamplerCmd::SetIntervalMs(ms));
                            }
                        }

                        if ui.selectable_label(self.state.paused, "Paused").clicked() {
                            self.state.paused = !self.state.paused;
                            let _ = self
                                .sampler
                                .cmd_tx
                                .send(SamplerCmd::SetPaused(self.state.paused));
                        }

                        let pin_lbl = if self.state.freeze.manual_pinned {
                            "Unpin Rows (Space)"
                        } else if self.state.freeze.is_frozen(now) {
                            "Frozen (Hover)"
                        } else {
                            "Pin Rows (Space)"
                        };
                        if ui
                            .selectable_label(self.state.freeze.is_frozen(now), pin_lbl)
                            .clicked()
                        {
                            self.state.freeze.manual_pinned = !self.state.freeze.manual_pinned;
                            if !self.state.freeze.is_frozen(now) {
                                table::rebuild_display_order(&mut self.state);
                            }
                        }

                        if self.state.pending_new_count > 0 || self.state.exited_count > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "(+{} new, {} exited)",
                                    self.state.pending_new_count, self.state.exited_count
                                ))
                                .small()
                                .color(Color32::from_rgb(160, 170, 185)),
                            );
                        }
                    });
                });
            });

        // Bottom Detail Drawer (if a process is selected)
        modals::render_detail_drawer(ui, &mut self.state, &self.sampler.cmd_tx);

        // Main Body: Optional Toast + 4 Vital Cards + Process Table
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(Color32::from_rgb(18, 20, 25))
                    .inner_margin(egui::Margin::same(10)),
            )
            .show(ui, |ui| {
                if let Some(toast) = self.state.toast.clone() {
                    let (bg, border) = if toast.is_error {
                        (
                            Color32::from_rgb(69, 24, 28),
                            Color32::from_rgb(220, 38, 38),
                        )
                    } else if toast.is_warning {
                        (
                            Color32::from_rgb(66, 46, 18),
                            Color32::from_rgb(217, 119, 6),
                        )
                    } else {
                        (
                            Color32::from_rgb(20, 56, 38),
                            Color32::from_rgb(22, 163, 74),
                        )
                    };
                    egui::Frame::NONE
                        .fill(bg)
                        .stroke(egui::Stroke::new(1.0, border))
                        .corner_radius(egui::CornerRadius::same(5))
                        .inner_margin(egui::Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&toast.message).color(Color32::WHITE));
                                if toast.show_admin_btn
                                    && ui.small_button("Restart as Admin").clicked()
                                {
                                    let _ = self
                                        .sampler
                                        .cmd_tx
                                        .send(SamplerCmd::RestartAsAdmin(self.hwnd));
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Dismiss").clicked() {
                                            self.state.toast = None;
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(6.0);
                }

                cards::render_vital_cards(ui, &self.state);
                ui.add_space(8.0);
                table::render_process_table(
                    ui,
                    &mut self.state,
                    &mut self.search_focus_requested,
                    &mut self.search_has_focus,
                    &self.sampler.cmd_tx,
                );
            });

        // Risk-tiered confirmation modal
        modals::render_confirm_modal(&ctx, &mut self.state, &self.sampler.cmd_tx);

        // Notify sampler when selected process changes so idle background processes still get metadata.
        if self.state.selected != self.last_sent_selected {
            self.last_sent_selected = self.state.selected;
            let _ = self
                .sampler
                .cmd_tx
                .send(SamplerCmd::SelectProcess(self.state.selected));
        }

        // Immediately unfreeze, prune [Exited] rows, and rebuild order when leaving freeze state.
        let now_frozen = self.state.freeze.is_frozen(now);
        if self.was_frozen && !now_frozen {
            self.state.processes.retain(|_, p| p.alive);
            self.state.exited_count = 0;
            self.state.pending_new_count = 0;
            table::rebuild_display_order(&mut self.state);
        }
        self.was_frozen = now_frozen;
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let _ = self.sampler.cmd_tx.send(SamplerCmd::Shutdown);
    }
}

fn extract_win32_hwnd(cc: &eframe::CreationContext<'_>) -> isize {
    if let Ok(handle) = cc.window_handle() {
        if let RawWindowHandle::Win32(win32) = handle.as_raw() {
            return win32.hwnd.get();
        }
    }
    0
}

fn apply_win11_dwm_chrome(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let dark: i32 = 1;
    let round: i32 = DWMWCP_ROUND;
    // SAFETY: `hwnd` is non-zero; `dark` and `round` are valid `i32` values matching `size_of::<i32>()`.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd as windows_sys::Win32::Foundation::HWND,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&dark as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd as windows_sys::Win32::Foundation::HWND,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&round as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

fn configure_fonts_and_style(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts.font_data.insert(
            "segoe_ui".to_owned(),
            std::sync::Arc::new(egui::FontData::from_owned(bytes)),
        );
        if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            fam.insert(0, "segoe_ui".to_owned());
        }
    }
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\consola.ttf") {
        fonts.font_data.insert(
            "consolas".to_owned(),
            std::sync::Arc::new(egui::FontData::from_owned(bytes)),
        );
        if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            fam.insert(0, "consolas".to_owned());
        }
    }
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeicons.ttf") {
        fonts.font_data.insert(
            "fluent_icons".to_owned(),
            std::sync::Arc::new(egui::FontData::from_owned(bytes)),
        );
        if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            fam.push("fluent_icons".to_owned());
        }
    }
    ctx.set_fonts(fonts);
    theme::apply_theme(ctx);
}
