use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Context, RichText};

use crate::model::{
    AccessState, AppState, ConfirmEndDialog, ConfirmKind, ProcessAction, ProcessEntry, SamplerCmd,
    TerminationPolicy,
};
use crate::ui::cards::{format_bps, format_bytes};

pub fn render_detail_drawer(ui: &mut egui::Ui, state: &mut AppState, cmd_tx: &Sender<SamplerCmd>) {
    let Some(selected_key) = state.selected else {
        return;
    };
    let Some(proc_entry) = state.processes.get(&selected_key).cloned() else {
        state.selected = None;
        return;
    };

    egui::Panel::bottom("detail_drawer")
        .resizable(false)
        .frame(
            egui::Frame::NONE
                .fill(crate::ui::theme::BG_SURFACE)
                .stroke(egui::Stroke::new(1.0, crate::ui::theme::BORDER_HAIRLINE))
                .corner_radius(egui::CornerRadius::ZERO)
                .inner_margin(egui::Margin::same(12)),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{} (PID {})", proc_entry.name, proc_entry.key.pid))
                        .strong()
                        .size(14.0),
                );
                if !proc_entry.alive {
                    ui.label(
                        RichText::new("[Exited]")
                            .color(Color32::from_rgb(239, 68, 68))
                            .strong(),
                    );
                }
                if proc_entry.access == AccessState::ProtectedPpl {
                    ui.label(
                        RichText::new("Protected (PPL) — Cannot modify")
                            .color(Color32::from_rgb(245, 158, 11)),
                    );
                } else if proc_entry.access == AccessState::NeedsElevation {
                    ui.label(
                        RichText::new("Requires Administrator")
                            .color(Color32::from_rgb(245, 158, 11)),
                    );
                }
                if proc_entry.policy == TerminationPolicy::Blocked {
                    ui.label(
                        RichText::new("Core OS Protected (Blocked)")
                            .color(Color32::from_rgb(239, 68, 68)),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close Drawer").clicked() {
                        state.selected = None;
                    }
                });
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "CPU: {:.1}% (1-core {:.0}%)  |  GPU: {:.1}% (VRAM {})  |  Private RAM: {}  |  I/O: {}  |  Faults/s: {:.0}",
                    proc_entry.cpu_pct,
                    proc_entry.single_core_pct,
                    proc_entry.gpu_pct,
                    format_bytes(proc_entry.gpu_vram_bytes),
                    format_bytes(proc_entry.private_ws_bytes),
                    format_bps(proc_entry.io_read_bps.saturating_add(proc_entry.io_write_bps)),
                    proc_entry.hard_faults_per_sec
                ));
                if let Some(title) = &proc_entry.window_title {
                    ui.label(
                        RichText::new(format!("Window: \"{title}\""))
                            .color(Color32::from_rgb(160, 175, 195)),
                    );
                }
            });

            if let Some(path) = &proc_entry.exe_path {
                ui.label(
                    RichText::new(format!("Path: {path}"))
                        .small()
                        .color(Color32::from_rgb(145, 155, 170)),
                );
            }

            if !proc_entry.reasons.is_empty() {
                ui.label(
                    RichText::new(format!("Why flagged: {}", proc_entry.reasons.join(" • ")))
                        .small()
                        .color(Color32::from_rgb(251, 191, 36)),
                );
            }

            ui.add_space(6.0);
            render_action_buttons(ui, state, &proc_entry, cmd_tx);
        });
}

fn render_action_buttons(
    ui: &mut egui::Ui,
    state: &mut AppState,
    p: &ProcessEntry,
    cmd_tx: &Sender<SamplerCmd>,
) {
    let blocked = p.policy == TerminationPolicy::Blocked || !p.alive;
    let ppl = p.access == AccessState::ProtectedPpl;
    let can_modify = !blocked && !ppl;
    let is_explorer = p.name.eq_ignore_ascii_case("explorer.exe");

    ui.horizontal(|ui| {
        let eco_on = p.eco_mode == Some(true);
        let eco_label = if eco_on {
            "Disable Efficiency Mode"
        } else {
            "Efficiency Mode"
        };
        if ui
            .add_enabled(can_modify, egui::Button::new(eco_label))
            .on_hover_text("Sets IDLE priority + Windows 11 EcoQoS throttling")
            .clicked()
        {
            state.freeze.modal_or_select_until = Some(Instant::now() + Duration::from_secs(2));
            let _ = cmd_tx.send(SamplerCmd::ExecuteAction(ProcessAction::ToggleEcoMode {
                key: p.key,
                enable: !eco_on,
            }));
        }

        if p.has_visible_window {
            if let Some(hwnd) = p.close_hwnd {
                if ui
                    .add_enabled(can_modify, egui::Button::new("Graceful Close"))
                    .on_hover_text("Sends WM_CLOSE so the app can save work before exiting")
                    .clicked()
                {
                    state.freeze.modal_or_select_until =
                        Some(Instant::now() + Duration::from_secs(2));
                    state.graceful_wait = Some((
                        p.key,
                        p.name.to_string(),
                        Instant::now() + Duration::from_secs(3),
                    ));
                    let _ = cmd_tx.send(SamplerCmd::ExecuteAction(ProcessAction::GracefulClose {
                        key: p.key,
                        hwnd,
                    }));
                }
            }
        }

        let show_force_prominent = p.is_hung
            || !p.has_visible_window
            || state
                .graceful_wait
                .as_ref()
                .is_some_and(|(k, _, dl)| *k == p.key && Instant::now() >= *dl);

        let force_btn = if show_force_prominent {
            egui::Button::new(RichText::new("Force Kill").color(crate::ui::theme::STATUS_ERR))
                .fill(crate::ui::theme::STATUS_ERR_BG)
        } else {
            egui::Button::new("Force Kill")
        };

        if ui
            .add_enabled(can_modify, force_btn)
            .on_hover_text("Immediately terminates process via TerminateProcess")
            .clicked()
        {
            state.pending_confirm = Some(ConfirmEndDialog {
                key: p.key,
                name: p.name.to_string(),
                window_title: p.window_title.as_ref().map(|s| s.to_string()),
                policy: p.policy,
                kind: if is_explorer {
                    ConfirmKind::RestartExplorer
                } else {
                    ConfirmKind::ForceKill
                },
            });
        }

        if ui
            .add_enabled(can_modify && !is_explorer, egui::Button::new("End Tree"))
            .on_hover_text("Terminates process and all CreateTime-verified descendants top-down")
            .clicked()
        {
            state.pending_confirm = Some(ConfirmEndDialog {
                key: p.key,
                name: p.name.to_string(),
                window_title: p.window_title.as_ref().map(|s| s.to_string()),
                policy: p.policy,
                kind: ConfirmKind::EndTree,
            });
        }

        if is_explorer
            && ui
                .add_enabled(can_modify, egui::Button::new("Restart Explorer"))
                .clicked()
        {
            state.pending_confirm = Some(ConfirmEndDialog {
                key: p.key,
                name: p.name.to_string(),
                window_title: p.window_title.as_ref().map(|s| s.to_string()),
                policy: p.policy,
                kind: ConfirmKind::RestartExplorer,
            });
        }

        if let Some(path) = &p.exe_path {
            if !path.starts_with("\\Device\\") && ui.button("Open Folder").clicked() {
                let _ = cmd_tx.send(SamplerCmd::ExecuteAction(ProcessAction::OpenFolder {
                    path: path.to_string(),
                }));
            }
        }
    });
}

pub fn render_confirm_modal(ctx: &Context, state: &mut AppState, cmd_tx: &Sender<SamplerCmd>) {
    let Some(dialog) = state.pending_confirm.clone() else {
        return;
    };

    let mut close_modal = false;
    egui::Window::new("Confirm Process Action")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_min_width(360.0);
            let action_label = match dialog.kind {
                ConfirmKind::ForceKill => "Force Kill",
                ConfirmKind::EndTree => "End Process Tree",
                ConfirmKind::RestartExplorer => "Restart Windows Explorer",
            };
            ui.label(
                RichText::new(format!(
                    "{action_label}: {} (PID {})",
                    dialog.name, dialog.key.pid
                ))
                .strong()
                .size(15.0),
            );
            if let Some(title) = &dialog.window_title {
                ui.label(format!("Window: \"{title}\""));
            }
            ui.add_space(6.0);

            if dialog.policy == TerminationPolicy::WarnStrong {
                let warn_msg = if dialog.name.eq_ignore_ascii_case("ApplicationFrameHost.exe") {
                    "Warning: Ending ApplicationFrameHost.exe closes all hosted UWP/Store app windows."
                } else {
                    "Warning: This is a core Windows shell/host process. Ending it may temporarily disrupt your desktop or session."
                };
                ui.label(
                    RichText::new(warn_msg).color(Color32::from_rgb(251, 191, 36)),
                );
            } else {
                ui.label("Unsaved work in this process may be lost immediately.");
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let cancel_btn = ui.button("Cancel");
                if cancel_btn.clicked() {
                    close_modal = true;
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let confirm_btn = egui::Button::new(
                        RichText::new(action_label).color(crate::ui::theme::STATUS_ERR),
                    )
                    .fill(crate::ui::theme::STATUS_ERR_BG);
                    if ui.add(confirm_btn).clicked() {
                        state.freeze.modal_or_select_until =
                            Some(Instant::now() + Duration::from_secs(2));
                        let action = match dialog.kind {
                            ConfirmKind::ForceKill => ProcessAction::ForceKill { key: dialog.key },
                            ConfirmKind::EndTree => ProcessAction::EndTree { key: dialog.key },
                            ConfirmKind::RestartExplorer => {
                                ProcessAction::RestartExplorer { key: dialog.key }
                            }
                        };
                        let _ = cmd_tx.send(SamplerCmd::ExecuteAction(action));
                        close_modal = true;
                    }
                });
            });
        });

    if close_modal {
        state.pending_confirm = None;
    }
}
