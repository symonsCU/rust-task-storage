use std::cmp::Ordering;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, Sense, Ui, Vec2};
use egui_extras::{Column, TableBuilder};

use crate::model::{
    AccessState, AppState, ConfirmEndDialog, ConfirmKind, CulpritFilter, CulpritFlags, GroupMode,
    ProcessAction, ProcessEntry, ProcessGroup, ProcessKey, RowId, SamplerCmd, SortColumn,
    TerminationPolicy, ViewMode,
};
use crate::ui::cards::{format_bps, format_bytes};

pub fn rebuild_display_order(state: &mut AppState) {
    let query = state.search_query.trim().to_ascii_lowercase();
    let mut rows = Vec::new();

    match state.group_mode {
        GroupMode::Flat => {
            let mut list: Vec<&ProcessEntry> = state
                .processes
                .values()
                .filter(|p| matches_filters(p, state.view_mode, state.filter, &query))
                .collect();

            list.sort_by(|a, b| compare_processes(a, b, state.sort_col, state.sort_desc));
            for p in list {
                rows.push(RowId::Process(p.key));
            }
        }
        GroupMode::AppTree => {
            let mut groups: Vec<&ProcessGroup> = state
                .groups
                .values()
                .filter(|g| group_matches_filters(g, state, &query))
                .collect();

            groups.sort_by(|a, b| compare_groups(a, b, state.sort_col, state.sort_desc));

            for g in groups {
                if g.children.len() <= 1 {
                    if let Some(&only_key) = g.children.first() {
                        rows.push(RowId::Process(only_key));
                    }
                } else {
                    rows.push(RowId::Group(g.group_id));
                    if state.expanded_groups.contains(&g.group_id) {
                        let mut child_procs: Vec<&ProcessEntry> = g
                            .children
                            .iter()
                            .filter_map(|k| state.processes.get(k))
                            .collect();
                        child_procs.sort_by(|a, b| {
                            compare_processes(a, b, state.sort_col, state.sort_desc)
                        });
                        for cp in child_procs {
                            rows.push(RowId::Process(cp.key));
                        }
                    }
                }
            }
        }
    }

    state.display_order = rows;
}

fn matches_filters(
    p: &ProcessEntry,
    view_mode: ViewMode,
    filter: CulpritFilter,
    query: &str,
) -> bool {
    if !query.is_empty() {
        let name_match = p.name.to_ascii_lowercase().contains(query);
        let title_match = p
            .window_title
            .as_ref()
            .is_some_and(|t| t.to_ascii_lowercase().contains(query));
        let pid_match = p.key.pid.to_string().contains(query);
        if !(name_match || title_match || pid_match) {
            return false;
        }
    }

    match filter {
        CulpritFilter::All => {}
        CulpritFilter::Hung => {
            if !p.is_hung {
                return false;
            }
        }
        CulpritFilter::Disk => {
            if !p.flags.contains(CulpritFlags::DISK_SPIKE) {
                return false;
            }
        }
        CulpritFilter::Ram => {
            if !p.flags.contains(CulpritFlags::RAM_PRESSURE) {
                return false;
            }
        }
        CulpritFilter::Cpu => {
            if !p.flags.contains(CulpritFlags::SUSTAINED_CPU) && p.cpu_pct < 10.0 {
                return false;
            }
        }
        CulpritFilter::Gpu => {
            if !p.flags.contains(CulpritFlags::HIGH_GPU) && p.gpu_pct < 5.0 {
                return false;
            }
        }
        CulpritFilter::Eco => {
            if p.eco_mode != Some(true) {
                return false;
            }
        }
    }

    if view_mode == ViewMode::Culprits && query.is_empty() && filter == CulpritFilter::All {
        return p.sluggish_score >= 5.0
            || p.is_hung
            || p.flags.any_culprit()
            || p.cpu_pct >= 5.0
            || p.gpu_pct >= 15.0
            || p.private_ws_bytes >= 250 * 1024 * 1024
            || p.io_read_bps.saturating_add(p.io_write_bps) >= 2 * 1024 * 1024;
    }

    true
}

fn group_matches_filters(g: &ProcessGroup, state: &AppState, query: &str) -> bool {
    if !query.is_empty() {
        let group_name = g.display_name.to_ascii_lowercase().contains(query);
        let any_child = g.children.iter().any(|k| {
            state
                .processes
                .get(k)
                .is_some_and(|p| matches_filters(p, ViewMode::AllProcesses, state.filter, query))
        });
        return group_name || any_child;
    }

    if state.filter != CulpritFilter::All {
        return g.children.iter().any(|k| {
            state
                .processes
                .get(k)
                .is_some_and(|p| matches_filters(p, ViewMode::AllProcesses, state.filter, ""))
        });
    }

    if state.view_mode == ViewMode::Culprits {
        return g.max_score >= 5.0
            || g.any_hung
            || g.combined_flags.any_culprit()
            || g.total_cpu_pct >= 5.0
            || g.total_gpu_pct >= 15.0
            || g.total_private_ws >= 300 * 1024 * 1024
            || g.total_io_bps >= 2 * 1024 * 1024;
    }

    true
}

#[inline]
fn cmp_ascii_ci(a: &str, b: &str) -> Ordering {
    for (ab, bb) in a.bytes().zip(b.bytes()) {
        let ord = ab.to_ascii_lowercase().cmp(&bb.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn compare_processes(a: &ProcessEntry, b: &ProcessEntry, col: SortColumn, desc: bool) -> Ordering {
    let ord = match col {
        SortColumn::Score => a
            .sluggish_score
            .total_cmp(&b.sluggish_score)
            .then_with(|| a.cpu_pct.total_cmp(&b.cpu_pct)),
        SortColumn::Name => cmp_ascii_ci(&a.name, &b.name),
        SortColumn::Cpu => a.cpu_pct.total_cmp(&b.cpu_pct),
        SortColumn::Ram => a.private_ws_bytes.cmp(&b.private_ws_bytes),
        SortColumn::Disk => a
            .io_read_bps
            .saturating_add(a.io_write_bps)
            .cmp(&b.io_read_bps.saturating_add(b.io_write_bps)),
        SortColumn::Gpu => a.gpu_pct.total_cmp(&b.gpu_pct),
    };
    if desc {
        ord.reverse()
    } else {
        ord
    }
}

fn compare_groups(a: &ProcessGroup, b: &ProcessGroup, col: SortColumn, desc: bool) -> Ordering {
    let ord = match col {
        SortColumn::Score => a
            .max_score
            .total_cmp(&b.max_score)
            .then_with(|| a.total_cpu_pct.total_cmp(&b.total_cpu_pct)),
        SortColumn::Name => cmp_ascii_ci(&a.display_name, &b.display_name),
        SortColumn::Cpu => a.total_cpu_pct.total_cmp(&b.total_cpu_pct),
        SortColumn::Ram => a.total_private_ws.cmp(&b.total_private_ws),
        SortColumn::Disk => a.total_io_bps.cmp(&b.total_io_bps),
        SortColumn::Gpu => a.total_gpu_pct.total_cmp(&b.total_gpu_pct),
    };
    if desc {
        ord.reverse()
    } else {
        ord
    }
}

pub fn render_process_table(
    ui: &mut Ui,
    state: &mut AppState,
    search_focus_requested: &mut bool,
    search_has_focus: &mut bool,
    cmd_tx: &Sender<SamplerCmd>,
) {
    let mut needs_rebuild = false;

    // Toolbar: View mode, Group mode, Filter chips, Search
    ui.horizontal_wrapped(|ui| {
        if ui
            .selectable_label(state.view_mode == ViewMode::Culprits, "Sluggish Culprits")
            .clicked()
        {
            state.view_mode = ViewMode::Culprits;
            needs_rebuild = true;
        }
        if ui
            .selectable_label(state.view_mode == ViewMode::AllProcesses, "All Processes")
            .clicked()
        {
            state.view_mode = ViewMode::AllProcesses;
            needs_rebuild = true;
        }

        ui.separator();

        if ui
            .selectable_label(state.group_mode == GroupMode::AppTree, "App Tree")
            .clicked()
        {
            state.group_mode = GroupMode::AppTree;
            needs_rebuild = true;
        }
        if ui
            .selectable_label(state.group_mode == GroupMode::Flat, "Flat List")
            .clicked()
        {
            state.group_mode = GroupMode::Flat;
            needs_rebuild = true;
        }

        ui.separator();

        for (f, label) in [
            (CulpritFilter::All, "All"),
            (CulpritFilter::Hung, "Hung"),
            (CulpritFilter::Disk, "Disk"),
            (CulpritFilter::Ram, "RAM"),
            (CulpritFilter::Cpu, "CPU"),
            (CulpritFilter::Gpu, "GPU"),
            (CulpritFilter::Eco, "Eco"),
        ] {
            if ui.selectable_label(state.filter == f, label).clicked() {
                state.filter = f;
                needs_rebuild = true;
            }
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !state.search_query.is_empty() && ui.button("Clear").clicked() {
                state.search_query.clear();
                needs_rebuild = true;
            }
            let te = ui.add(
                egui::TextEdit::singleline(&mut state.search_query)
                    .hint_text("Filter name, title, PID (Ctrl+F)")
                    .desired_width(210.0),
            );
            if *search_focus_requested {
                te.request_focus();
                *search_focus_requested = false;
            }
            *search_has_focus = te.has_focus();
            if te.changed() {
                needs_rebuild = true;
            }
        });
    });

    if needs_rebuild {
        rebuild_display_order(state);
    }

    ui.add_space(4.0);

    let table_rect = ui.available_rect_before_wrap();
    state.freeze.hover_frozen =
        ui.rect_contains_pointer(table_rect) || state.pending_confirm.is_some();

    let row_count = state.display_order.len();
    let mut toggle_group: Option<u64> = None;
    let mut select_key: Option<ProcessKey> = None;
    let mut confirm_req: Option<ConfirmEndDialog> = None;
    let mut close_req: Option<(ProcessKey, isize, String)> = None;
    let mut sort_click: Option<SortColumn> = None;

    let text_height = 24.0;
    TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::remainder().at_least(220.0)) // Process / App
        .column(Column::initial(175.0).at_least(130.0)) // Score & Badges
        .column(Column::initial(72.0).at_least(55.0)) // CPU
        .column(Column::initial(72.0).at_least(55.0)) // GPU
        .column(Column::initial(85.0).at_least(65.0)) // Private RAM
        .column(Column::initial(85.0).at_least(65.0)) // Disk I/O
        .column(Column::initial(110.0).at_least(95.0)) // Action
        .header(24.0, |mut header| {
            header.col(|ui| {
                if sort_header(ui, "Process / App", SortColumn::Name, state) {
                    sort_click = Some(SortColumn::Name);
                }
            });
            header.col(|ui| {
                if sort_header(ui, "Sluggish Score", SortColumn::Score, state) {
                    sort_click = Some(SortColumn::Score);
                }
            });
            header.col(|ui| {
                if sort_header(ui, "CPU %", SortColumn::Cpu, state) {
                    sort_click = Some(SortColumn::Cpu);
                }
            });
            header.col(|ui| {
                if sort_header(ui, "GPU %", SortColumn::Gpu, state) {
                    sort_click = Some(SortColumn::Gpu);
                }
            });
            header.col(|ui| {
                if sort_header(ui, "Private RAM", SortColumn::Ram, state) {
                    sort_click = Some(SortColumn::Ram);
                }
            });
            header.col(|ui| {
                if sort_header(ui, "Disk I/O", SortColumn::Disk, state) {
                    sort_click = Some(SortColumn::Disk);
                }
            });
            header.col(|ui| {
                ui.strong("Action");
            });
        })
        .body(|body| {
            body.rows(text_height, row_count, |mut row| {
                let row_id = state.display_order[row.index()];
                match row_id {
                    RowId::Group(gid) => {
                        let Some(g) = state.groups.get(&gid) else {
                            return;
                        };
                        let expanded = state.expanded_groups.contains(&gid);
                        row.col(|ui| {
                            if draw_expand_arrow(ui, expanded) {
                                toggle_group = Some(gid);
                            }
                            let label = format!("{} ({})", g.display_name, g.children.len());
                            if ui
                                .add(
                                    egui::Label::new(RichText::new(label).strong())
                                        .sense(Sense::click()),
                                )
                                .clicked()
                            {
                                toggle_group = Some(gid);
                            }
                        });
                        row.col(|ui| {
                            render_score_badges(ui, g.max_score, g.combined_flags, &[]);
                        });
                        row.col(|ui| {
                            ui.monospace(format!("{:.1}%", g.total_cpu_pct));
                        });
                        row.col(|ui| {
                            ui.monospace(format!("{:.1}%", g.total_gpu_pct));
                        });
                        row.col(|ui| {
                            ui.monospace(format_bytes(g.total_private_ws));
                        });
                        row.col(|ui| {
                            ui.monospace(format_bps(g.total_io_bps));
                        });
                        row.col(|ui| {
                            if let Some(rk) = g.root_key {
                                if ui.small_button("Inspect").clicked() {
                                    select_key = Some(rk);
                                }
                            } else if ui
                                .small_button(if expanded { "Collapse" } else { "Expand" })
                                .clicked()
                            {
                                toggle_group = Some(gid);
                            }
                        });
                    }
                    RowId::Process(key) => {
                        let Some(p) = state.processes.get(&key) else {
                            return;
                        };
                        let is_selected = state.selected == Some(key);
                        row.set_selected(is_selected);

                        let is_indented = state.group_mode == GroupMode::AppTree
                            && state.groups.values().any(|g| {
                                g.children.len() > 1
                                    && state.expanded_groups.contains(&g.group_id)
                                    && g.children.contains(&key)
                            });

                        row.col(|ui| {
                            if is_indented {
                                ui.add_space(18.0);
                            }
                            let mut text = if !p.alive {
                                RichText::new(format!("{} (PID {}) [Exited]", p.name, p.key.pid))
                                    .color(Color32::from_rgb(120, 125, 135))
                            } else if p.is_hung {
                                RichText::new(format!("{} ({})", p.name, p.key.pid))
                                    .color(Color32::from_rgb(248, 113, 113))
                                    .strong()
                            } else {
                                RichText::new(format!("{} ({})", p.name, p.key.pid))
                            };
                            if is_selected {
                                text = text.strong();
                            }
                            let name_resp = ui.add(egui::Label::new(text).sense(Sense::click()));
                            if name_resp.clicked() {
                                select_key = Some(key);
                            }
                            name_resp.context_menu(|ui| {
                                if ui.button("Inspect Details").clicked() {
                                    select_key = Some(key);
                                    ui.close();
                                }
                                if p.alive && p.policy != TerminationPolicy::Blocked {
                                    if let Some(hwnd) = p.close_hwnd {
                                        if ui.button("Graceful Close").clicked() {
                                            close_req = Some((p.key, hwnd, p.name.to_string()));
                                            ui.close();
                                        }
                                    }
                                    if ui.button("Force Kill...").clicked() {
                                        confirm_req = Some(ConfirmEndDialog {
                                            key: p.key,
                                            name: p.name.to_string(),
                                            window_title: p
                                                .window_title
                                                .as_ref()
                                                .map(|s| s.to_string()),
                                            policy: p.policy,
                                            kind: ConfirmKind::ForceKill,
                                        });
                                        ui.close();
                                    }
                                    if ui.button("End Process Tree...").clicked() {
                                        confirm_req = Some(ConfirmEndDialog {
                                            key: p.key,
                                            name: p.name.to_string(),
                                            window_title: p
                                                .window_title
                                                .as_ref()
                                                .map(|s| s.to_string()),
                                            policy: p.policy,
                                            kind: ConfirmKind::EndTree,
                                        });
                                        ui.close();
                                    }
                                }
                                if let Some(path) = &p.exe_path {
                                    if ui.button("Open File Location").clicked() {
                                        let _ = cmd_tx.send(SamplerCmd::ExecuteAction(
                                            ProcessAction::OpenFolder {
                                                path: path.to_string(),
                                            },
                                        ));
                                        ui.close();
                                    }
                                }
                            });
                            if let Some(title) = &p.window_title {
                                let short: String = title.chars().take(28).collect();
                                ui.label(
                                    RichText::new(format!("— {short}"))
                                        .small()
                                        .color(Color32::from_rgb(135, 145, 160)),
                                );
                            }
                        });

                        row.col(|ui| {
                            render_score_badges(ui, p.sluggish_score, p.flags, &p.reasons);
                        });

                        row.col(|ui| {
                            ui.monospace(format!("{:.1}%", p.cpu_pct));
                        });

                        row.col(|ui| {
                            ui.monospace(format!("{:.1}%", p.gpu_pct));
                        });

                        row.col(|ui| {
                            ui.monospace(format_bytes(p.private_ws_bytes));
                        });

                        row.col(|ui| {
                            ui.monospace(format_bps(p.io_read_bps.saturating_add(p.io_write_bps)));
                        });

                        row.col(|ui| {
                            if !p.alive {
                                ui.label(RichText::new("Exited").small().color(Color32::GRAY));
                            } else if p.policy == TerminationPolicy::Blocked {
                                ui.label(
                                    RichText::new("System")
                                        .small()
                                        .color(Color32::from_rgb(120, 130, 145)),
                                );
                            } else if p.access == AccessState::ProtectedPpl {
                                ui.label(
                                    RichText::new("PPL")
                                        .small()
                                        .color(Color32::from_rgb(245, 158, 11)),
                                );
                            } else if p.has_visible_window && !p.is_hung {
                                if let Some(hwnd) = p.close_hwnd {
                                    if ui.small_button("Close").clicked() {
                                        close_req = Some((p.key, hwnd, p.name.to_string()));
                                    }
                                }
                                if ui.small_button("Kill").clicked() {
                                    confirm_req = Some(ConfirmEndDialog {
                                        key: p.key,
                                        name: p.name.to_string(),
                                        window_title: p
                                            .window_title
                                            .as_ref()
                                            .map(|s| s.to_string()),
                                        policy: p.policy,
                                        kind: if p.name.eq_ignore_ascii_case("explorer.exe") {
                                            ConfirmKind::RestartExplorer
                                        } else {
                                            ConfirmKind::ForceKill
                                        },
                                    });
                                }
                            } else {
                                let kill_btn = if p.is_hung {
                                    egui::Button::new(
                                        RichText::new("Force Kill").small().color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(185, 28, 28))
                                } else {
                                    egui::Button::new(RichText::new("End").small())
                                };
                                if ui.add(kill_btn).clicked() {
                                    confirm_req = Some(ConfirmEndDialog {
                                        key: p.key,
                                        name: p.name.to_string(),
                                        window_title: p
                                            .window_title
                                            .as_ref()
                                            .map(|s| s.to_string()),
                                        policy: p.policy,
                                        kind: if p.name.eq_ignore_ascii_case("explorer.exe") {
                                            ConfirmKind::RestartExplorer
                                        } else {
                                            ConfirmKind::ForceKill
                                        },
                                    });
                                }
                            }
                        });
                    }
                }
            });
        });

    if row_count == 0 {
        ui.add_space(18.0);
        ui.vertical_centered(|ui| {
            let msg = if state.view_mode == ViewMode::Culprits
                && state.filter == CulpritFilter::All
                && state.search_query.trim().is_empty()
            {
                "No sluggish culprits detected right now — switch to \"All Processes\" to inspect all running tasks."
            } else {
                "No processes match the current filter or search query."
            };
            ui.label(RichText::new(msg).color(Color32::from_rgb(145, 155, 170)));
        });
    }

    if let Some(col) = sort_click {
        if state.sort_col == col {
            state.sort_desc = !state.sort_desc;
        } else {
            state.sort_col = col;
            state.sort_desc = col != SortColumn::Name;
        }
        rebuild_display_order(state);
    }

    if let Some(gid) = toggle_group {
        if !state.expanded_groups.remove(&gid) {
            state.expanded_groups.insert(gid);
        }
        rebuild_display_order(state);
    }

    if let Some(k) = select_key {
        state.selected = Some(k);
        state.freeze.modal_or_select_until = Some(Instant::now() + Duration::from_secs(2));
    }

    if let Some((k, hwnd, name)) = close_req {
        state.selected = Some(k);
        state.freeze.modal_or_select_until = Some(Instant::now() + Duration::from_secs(2));
        state.graceful_wait = Some((k, name, Instant::now() + Duration::from_secs(3)));
        let _ = cmd_tx.send(SamplerCmd::ExecuteAction(ProcessAction::GracefulClose {
            key: k,
            hwnd,
        }));
    }

    if let Some(dlg) = confirm_req {
        state.selected = Some(dlg.key);
        state.freeze.modal_or_select_until = Some(Instant::now() + Duration::from_secs(2));
        state.pending_confirm = Some(dlg);
    }
}

fn sort_header(ui: &mut Ui, label: &str, col: SortColumn, state: &AppState) -> bool {
    let arrow = if state.sort_col == col {
        if state.sort_desc {
            " v"
        } else {
            " ^"
        }
    } else {
        ""
    };
    ui.add(egui::Button::new(RichText::new(format!("{label}{arrow}")).strong()).frame(false))
        .clicked()
}

fn draw_expand_arrow(ui: &mut Ui, expanded: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
    let icon = if expanded {
        crate::ui::icons::UiIcon::ChevronDown
    } else {
        crate::ui::icons::UiIcon::ChevronRight
    };
    crate::ui::icons::paint_small_icon(ui.painter(), rect, icon, crate::ui::theme::TEXT_SECONDARY);
    resp.clicked()
}

fn render_score_badges(ui: &mut Ui, score: f32, flags: CulpritFlags, reasons: &[String]) {
    let score_color = if score >= 50.0 {
        Color32::from_rgb(239, 68, 68)
    } else if score >= 20.0 {
        Color32::from_rgb(245, 158, 11)
    } else {
        Color32::from_rgb(148, 163, 184)
    };

    let resp = ui
        .horizontal(|ui| {
            ui.label(
                RichText::new(format!("{score:2.0}"))
                    .strong()
                    .color(score_color),
            );
            if flags.contains(CulpritFlags::HUNG_UI) {
                pill(ui, "Hung", Color32::from_rgb(185, 28, 28));
            }
            if flags.contains(CulpritFlags::DISK_SPIKE) {
                pill(ui, "Disk", Color32::from_rgb(180, 83, 9));
            }
            if flags.contains(CulpritFlags::RAM_PRESSURE) {
                pill(ui, "RAM", Color32::from_rgb(126, 34, 206));
            }
            if flags.contains(CulpritFlags::SUSTAINED_CPU) {
                pill(ui, "CPU", Color32::from_rgb(29, 78, 216));
            }
            if flags.contains(CulpritFlags::HIGH_GPU) {
                pill(ui, "GPU", Color32::from_rgb(157, 23, 77));
            }
            if flags.contains(CulpritFlags::PRIORITY_INVERSION) {
                pill(ui, "Prio", Color32::from_rgb(190, 24, 93));
            }
            if flags.contains(CulpritFlags::ECO_MODE) {
                pill(ui, "Eco", Color32::from_rgb(21, 128, 61));
            }
        })
        .response;

    if !reasons.is_empty() {
        resp.on_hover_text(reasons.join("\n"));
    }
}

fn pill(ui: &mut Ui, text: &str, bg: Color32) {
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).color(Color32::WHITE));
        });
}
