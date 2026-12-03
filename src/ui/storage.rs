use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use eframe::egui::{self, Color32, RichText, Stroke};
use egui_extras::{Column, TableBuilder};

use rust_task_storage::storage::model::{
    ProgramEvent, ScanEvent, StorageConfirmAction, StorageConfirmModal, StorageState,
    StorageSubView,
};
use rust_task_storage::storage::{programs, scanner};

use super::cards::format_bytes;
use super::treemap::{render_treemap, TreemapAction, TreemapCache};

pub struct StorageTabController {
    pub state: StorageState,
    scan_tx: Sender<ScanEvent>,
    scan_rx: Receiver<ScanEvent>,
    prog_tx: Sender<ProgramEvent>,
    prog_rx: Receiver<ProgramEvent>,
    treemap_cache: Option<TreemapCache>,
    tree_gen: u64,
    visible_rows: Vec<(usize, usize)>,
    rows_dirty: bool,
    last_search: String,
}

impl StorageTabController {
    pub fn new() -> Self {
        let (scan_tx, scan_rx) = mpsc::channel();
        let (prog_tx, prog_rx) = mpsc::channel();
        let drives = scanner::enumerate_drives();
        let selected_path = drives
            .first()
            .map(|d| d.root.clone())
            .unwrap_or_else(|| String::from(r"C:\"));
        let state = StorageState {
            drives,
            selected_path,
            ..Default::default()
        };
        Self {
            state,
            scan_tx,
            scan_rx,
            prog_tx,
            prog_rx,
            treemap_cache: None,
            tree_gen: 0,
            visible_rows: Vec::new(),
            rows_dirty: true,
            last_search: String::new(),
        }
    }

    pub fn poll_events(&mut self) {
        while let Ok(ev) = self.scan_rx.try_recv() {
            match ev {
                ScanEvent::Progress(p) => {
                    self.state.scan_progress = Some(p);
                }
                ScanEvent::Completed(tree) => {
                    self.state.scanning = false;
                    self.state.scan_cancel = None;
                    self.state.scan_progress = None;
                    self.state.expanded.clear();
                    self.state.expanded.insert(0);
                    self.state.selected_node = tree.root_id();
                    self.state.treemap_root = 0;
                    self.state.selected_ext = None;
                    self.state.tree = Some(tree);
                    self.tree_gen = self.tree_gen.wrapping_add(1);
                    self.rows_dirty = true;
                }
                ScanEvent::Cancelled => {
                    self.state.scanning = false;
                    self.state.scan_cancel = None;
                    self.state.scan_progress = None;
                    self.state.status_message = Some(("Scan cancelled.".into(), false));
                }
                ScanEvent::Error(err) => {
                    self.state.scanning = false;
                    self.state.scan_cancel = None;
                    self.state.scan_progress = None;
                    self.state.status_message = Some((err, true));
                }
            }
        }

        while let Ok(ev) = self.prog_rx.try_recv() {
            match ev {
                ProgramEvent::Loaded(list) => {
                    self.state.programs = list;
                    self.state.programs_loaded = true;
                    self.state.programs_loading = false;
                }
                ProgramEvent::UninstallFinished { name, result } => match result {
                    Ok(()) => {
                        self.state.status_message =
                            Some((format!("Uninstaller finished for {name}."), false));
                    }
                    Err(e) => {
                        self.state.status_message = Some((format!("{name}: {e}"), true));
                    }
                },
            }
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.state.scanning {
            if let Some(cancel) = &self.state.scan_cancel {
                cancel.store(true, Ordering::Relaxed);
            }
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.state.scan_cancel = Some(Arc::clone(&cancel));
        self.state.scanning = true;
        self.state.status_message = None;
        let ctx_clone = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_clone.request_repaint());
        scanner::spawn_scan(
            self.state.selected_path.clone(),
            self.scan_tx.clone(),
            cancel,
            Some(repaint),
        );
    }

    fn ensure_programs_loaded(&mut self, ctx: &egui::Context) {
        if self.state.programs_loaded || self.state.programs_loading {
            return;
        }
        self.state.programs_loading = true;
        let ctx_clone = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_clone.request_repaint());
        programs::spawn_load_programs(self.prog_tx.clone(), Some(repaint));
    }

    fn rebuild_visible_rows(&mut self) {
        if !self.rows_dirty && self.last_search == self.state.search_query {
            return;
        }
        self.rows_dirty = false;
        self.last_search = self.state.search_query.clone();
        self.visible_rows.clear();

        let Some(tree) = &self.state.tree else {
            return;
        };
        if tree.nodes.is_empty() {
            return;
        }

        let query = self.state.search_query.trim().to_ascii_lowercase();
        if query.is_empty() {
            let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
            while let Some((nid, depth)) = stack.pop() {
                let Some(node) = tree.nodes.get(nid) else {
                    continue;
                };
                if node.removed {
                    continue;
                }
                self.visible_rows.push((nid, depth));
                if node.is_dir && self.state.expanded.contains(&nid) {
                    for &cid in node.children.iter().rev() {
                        stack.push((cid, depth + 1));
                    }
                }
            }
        } else {
            for node in &tree.nodes {
                if !node.removed && node.name.to_ascii_lowercase().contains(&query) {
                    self.visible_rows.push((node.id, 0));
                    if self.visible_rows.len() >= 2000 {
                        break;
                    }
                }
            }
        }
    }

    pub fn render(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.poll_events();

        if self.state.sub_view == StorageSubView::InstalledPrograms {
            self.ensure_programs_loaded(&ctx);
        }

        // Bottom Status Bar
        egui::Panel::bottom("storage_status_bar")
            .frame(
                egui::Frame::NONE
                    .fill(Color32::from_rgb(22, 25, 32))
                    .inner_margin(egui::Margin::symmetric(10, 4)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some((msg, is_err)) = &self.state.status_message {
                        let color = if *is_err {
                            Color32::from_rgb(248, 113, 113)
                        } else {
                            Color32::from_rgb(74, 222, 128)
                        };
                        ui.label(RichText::new(msg).small().color(color));
                        ui.separator();
                    }
                    if let (Some(tree), Some(sel)) = (&self.state.tree, self.state.selected_node) {
                        if let Some(node) = tree.nodes.get(sel) {
                            let path = tree.full_path(sel);
                            ui.label(
                                RichText::new(format!(
                                    "Selected: {} ({} items)  |  {}",
                                    format_bytes(node.size),
                                    node.items.max(1),
                                    path.display()
                                ))
                                .small()
                                .color(Color32::from_rgb(180, 190, 205)),
                            );
                        }
                    } else {
                        ui.label(
                            RichText::new("Select a drive or folder and click Scan.")
                                .small()
                                .color(Color32::from_rgb(148, 163, 184)),
                        );
                    }
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(Color32::from_rgb(18, 20, 25))
                    .inner_margin(egui::Margin::same(10)),
            )
            .show(ui, |ui| {
                self.render_top_bar(ui, &ctx);
                ui.add_space(6.0);
                self.render_subview_bar(ui, &ctx);
                ui.add_space(6.0);

                match self.state.sub_view {
                    StorageSubView::TreeView | StorageSubView::FileView => {
                        self.render_analyzer_views(ui);
                    }
                    StorageSubView::InstalledPrograms => {
                        self.render_programs_view(ui, &ctx);
                    }
                }
            });

        self.render_confirm_modal(&ctx);
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::Frame::NONE
            .fill(Color32::from_rgb(24, 28, 36))
            .stroke(Stroke::new(1.0, Color32::from_rgb(45, 52, 66)))
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Select:").strong());
                    let current_label = self
                        .state
                        .drives
                        .iter()
                        .find(|d| d.root.eq_ignore_ascii_case(&self.state.selected_path))
                        .map(|d| d.display_name())
                        .unwrap_or_else(|| self.state.selected_path.clone());

                    egui::ComboBox::from_id_salt("drive_selector")
                        .selected_text(current_label)
                        .width(210.0)
                        .show_ui(ui, |ui| {
                            for d in &self.state.drives {
                                let selected =
                                    d.root.eq_ignore_ascii_case(&self.state.selected_path);
                                if ui.selectable_label(selected, d.display_name()).clicked() {
                                    self.state.selected_path = d.root.clone();
                                }
                            }
                        });

                    ui.add(
                        egui::TextEdit::singleline(&mut self.state.selected_path)
                            .desired_width(180.0)
                            .hint_text(r"C:\ or folder path"),
                    );

                    let scan_btn_text = if self.state.scanning { "Stop" } else { "Scan" };
                    if ui
                        .button(RichText::new(scan_btn_text).strong())
                        .clicked()
                    {
                        self.start_scan(ctx);
                    }

                    if ui.small_button("Refresh Drives").clicked() {
                        self.state.drives = scanner::enumerate_drives();
                    }

                    ui.separator();

                    // Drive Space Summary (like WizTree top center)
                    if let Some(drive) = self
                        .state
                        .drives
                        .iter()
                        .find(|d| self.state.selected_path.to_ascii_uppercase().starts_with(&d.root.to_ascii_uppercase()))
                    {
                        let used = drive.used_bytes();
                        let used_pct = if drive.total_bytes > 0 {
                            used as f32 / drive.total_bytes as f32 * 100.0
                        } else {
                            0.0
                        };
                        let free_pct = 100.0 - used_pct;
                        ui.label(
                            RichText::new(format!(
                                "Total: {}  |  Used: {} ({used_pct:.1}%)  |  Free: {} ({free_pct:.1}%)",
                                format_bytes(drive.total_bytes),
                                format_bytes(used),
                                format_bytes(drive.free_bytes),
                            ))
                            .small()
                            .color(Color32::from_rgb(203, 213, 225)),
                        );
                    }
                });

                if self.state.scanning {
                    ui.add_space(4.0);
                    if let Some(p) = &self.state.scan_progress {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new(format!(
                                    "Scanning... {} files, {} folders ({}) — {:.1}s",
                                    p.files_scanned,
                                    p.folders_scanned,
                                    format_bytes(p.bytes_scanned),
                                    p.elapsed.as_secs_f32()
                                ))
                                .small()
                                .color(Color32::from_rgb(96, 165, 250)),
                            );
                        });
                    }
                } else if let Some(tree) = &self.state.tree {
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(format!(
                            "Scan complete in {:.2} seconds — {} ({} files)",
                            tree.scan_duration.as_secs_f32(),
                            format_bytes(tree.nodes.first().map(|n| n.size).unwrap_or(0)),
                            tree.nodes.first().map(|n| n.files).unwrap_or(0),
                        ))
                        .small()
                        .color(Color32::from_rgb(74, 222, 128)),
                    );
                }
            });
    }

    fn render_subview_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            for (view, label) in [
                (StorageSubView::TreeView, "Tree View"),
                (StorageSubView::FileView, "File View"),
                (StorageSubView::InstalledPrograms, "Installed Programs"),
            ] {
                if ui
                    .selectable_label(self.state.sub_view == view, RichText::new(label).strong())
                    .clicked()
                {
                    self.state.sub_view = view;
                    if view == StorageSubView::InstalledPrograms {
                        self.ensure_programs_loaded(ctx);
                    }
                }
            }

            ui.separator();
            ui.label("Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.state.search_query)
                    .desired_width(190.0)
                    .hint_text("Search files, folders, or programs..."),
            );
            if !self.state.search_query.is_empty() && ui.small_button("Clear").clicked() {
                self.state.search_query.clear();
            }

            if self.state.sub_view != StorageSubView::InstalledPrograms {
                if let (Some(tree), Some(sel)) = (&self.state.tree, self.state.selected_node) {
                    if let Some(node) = tree.nodes.get(sel) {
                        if !node.removed {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if sel != 0
                                    && ui
                                        .button(
                                            RichText::new("Delete Permanently")
                                                .color(Color32::from_rgb(248, 113, 113)),
                                        )
                                        .clicked()
                                {
                                    let path = tree.full_path(sel);
                                    self.state.confirm = Some(StorageConfirmModal {
                                        action: StorageConfirmAction::PermanentDeleteNode(sel),
                                        title: "Permanently Delete Item?".into(),
                                        target_label: node.name.clone(),
                                        detail: format!(
                                            "{} ({})",
                                            path.display(),
                                            format_bytes(node.size)
                                        ),
                                        is_critical_path: scanner::is_critical_windows_path(&path),
                                    });
                                }

                                if sel != 0 && ui.button("Move to Recycle Bin").clicked() {
                                    let path = tree.full_path(sel);
                                    self.state.confirm = Some(StorageConfirmModal {
                                        action: StorageConfirmAction::RecycleNode(sel),
                                        title: "Move to Recycle Bin?".into(),
                                        target_label: node.name.clone(),
                                        detail: format!(
                                            "{} ({})",
                                            path.display(),
                                            format_bytes(node.size)
                                        ),
                                        is_critical_path: scanner::is_critical_windows_path(&path),
                                    });
                                }

                                if ui.button("Open Folder").clicked() {
                                    let path = tree.full_path(sel);
                                    if let Err(e) = scanner::open_in_explorer(&path, node.is_dir) {
                                        self.state.status_message = Some((e, true));
                                    }
                                }
                            });
                        }
                    }
                }
            }
        });
    }

    fn render_analyzer_views(&mut self, ui: &mut egui::Ui) {
        if self.state.tree.is_none() {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("Choose a drive or folder above and click Scan to analyze disk usage.")
                        .color(Color32::from_rgb(148, 163, 184)),
                );
            });
            return;
        }

        self.rebuild_visible_rows();

        let total_avail_h = ui.available_height();
        let top_h = (total_avail_h * 0.56).max(180.0);

        // Top Split: Left (Tree/File Table) + Right (Extension Legend)
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), top_h),
            egui::Layout::left_to_right(egui::Align::Min),
            |ui| {
                let total_w = ui.available_width();
                let left_w = (total_w * 0.68).max(320.0);
                let right_w = (total_w - left_w - 8.0).max(200.0);

                ui.allocate_ui_with_layout(
                    egui::vec2(left_w, top_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        if self.state.sub_view == StorageSubView::TreeView {
                            self.render_tree_table(ui);
                        } else {
                            self.render_file_table(ui);
                        }
                    },
                );

                ui.add_space(8.0);

                ui.allocate_ui_with_layout(
                    egui::vec2(right_w, top_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        self.render_extension_table(ui);
                    },
                );
            },
        );

        ui.add_space(6.0);

        // Bottom: Breadcrumb + Interactive Cushion Treemap
        if let Some(tree) = &self.state.tree {
            ui.horizontal(|ui| {
                let can_up = tree
                    .nodes
                    .get(self.state.treemap_root)
                    .and_then(|n| n.parent)
                    .is_some();
                if ui
                    .add_enabled(can_up, egui::Button::new("Up"))
                    .clicked()
                {
                    if let Some(p) = tree
                        .nodes
                        .get(self.state.treemap_root)
                        .and_then(|n| n.parent)
                    {
                        self.state.treemap_root = p;
                    }
                }
                let root_path = tree.full_path(self.state.treemap_root);
                ui.label(
                    RichText::new(format!("Treemap: {}", root_path.display()))
                        .small()
                        .color(Color32::from_rgb(160, 170, 185)),
                );
                if self.state.selected_ext.is_some() && ui.small_button("Clear Ext Filter").clicked() {
                    self.state.selected_ext = None;
                }
            });

            if let Some(action) = render_treemap(
                ui,
                tree,
                self.state.treemap_root,
                self.state.selected_node,
                self.state.selected_ext.as_deref(),
                &mut self.treemap_cache,
                self.tree_gen,
            ) {
                match action {
                    TreemapAction::Select(nid) => {
                        self.state.selected_node = Some(nid);
                    }
                    TreemapAction::DrillDown(nid) => {
                        self.state.treemap_root = nid;
                        self.state.selected_node = Some(nid);
                        self.state.expanded.insert(nid);
                        self.rows_dirty = true;
                    }
                }
            }
        }
    }

    fn render_tree_table(&mut self, ui: &mut egui::Ui) {
        let Some(tree) = self.state.tree.as_ref() else {
            return;
        };
        let row_count = self.visible_rows.len();
        let mut toggle_expand: Option<usize> = None;
        let mut select_node: Option<usize> = None;
        let mut drill_node: Option<usize> = None;

        TableBuilder::new(ui)
            .id_salt("storage_tree_table")
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(260.0).at_least(140.0).clip(true))
            .column(Column::initial(110.0).at_least(80.0))
            .column(Column::initial(85.0).at_least(65.0))
            .column(Column::initial(70.0).at_least(50.0))
            .column(Column::initial(70.0).at_least(50.0))
            .column(Column::initial(70.0).at_least(50.0))
            .header(22.0, |mut header| {
                for h in ["Folder / File", "% of Parent", "Size", "Items", "Files", "Folders"] {
                    header.col(|ui| {
                        ui.strong(h);
                    });
                }
            })
            .body(|body| {
                body.rows(21.0, row_count, |mut row| {
                    let (nid, depth) = self.visible_rows[row.index()];
                    let node = &tree.nodes[nid];
                    let is_selected = self.state.selected_node == Some(nid);
                    row.set_selected(is_selected);

                    let parent_size = node
                        .parent
                        .and_then(|p| tree.nodes.get(p))
                        .map(|p| p.size)
                        .unwrap_or(node.size)
                        .max(1);
                    let pct = (node.size as f64 / parent_size as f64).clamp(0.0, 1.0) as f32;

                    row.col(|ui| {
                        ui.add_space((depth as f32) * 14.0);
                        if node.is_dir && !node.children.is_empty() {
                            let is_open = self.state.expanded.contains(&nid);
                            let arrow = if is_open { "v" } else { ">" };
                            if ui.small_button(arrow).clicked() {
                                toggle_expand = Some(nid);
                            }
                        } else {
                            ui.add_space(18.0);
                        }

                        let icon_color = if node.is_dir {
                            Color32::from_rgb(250, 204, 21)
                        } else {
                            Color32::from_rgb(148, 163, 184)
                        };
                        let resp = ui.selectable_label(
                            is_selected,
                            RichText::new(&node.name).color(icon_color),
                        );
                        if resp.clicked() {
                            select_node = Some(nid);
                        }
                        if resp.double_clicked() && node.is_dir {
                            drill_node = Some(nid);
                        }
                    });

                    row.col(|ui| {
                        let (bar_rect, _) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width().max(40.0), 14.0),
                            egui::Sense::hover(),
                        );
                        let painter = ui.painter_at(bar_rect);
                        painter.rect_filled(bar_rect, 2.0, Color32::from_rgb(30, 35, 45));
                        let fill_w = bar_rect.width() * pct;
                        let fill_rect = egui::Rect::from_min_size(
                            bar_rect.min,
                            egui::vec2(fill_w, bar_rect.height()),
                        );
                        painter.rect_filled(fill_rect, 2.0, Color32::from_rgb(99, 102, 241));
                        painter.text(
                            bar_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            format!("{:.1}%", pct * 100.0),
                            egui::FontId::proportional(11.0),
                            Color32::WHITE,
                        );
                    });

                    row.col(|ui| {
                        ui.label(format_bytes(node.size));
                    });
                    row.col(|ui| {
                        ui.label(node.items.to_string());
                    });
                    row.col(|ui| {
                        ui.label(node.files.to_string());
                    });
                    row.col(|ui| {
                        ui.label(node.folders.to_string());
                    });
                });
            });

        if let Some(nid) = toggle_expand {
            if !self.state.expanded.insert(nid) {
                self.state.expanded.remove(&nid);
            }
            self.rows_dirty = true;
        }
        if let Some(nid) = select_node {
            self.state.selected_node = Some(nid);
        }
        if let Some(nid) = drill_node {
            self.state.treemap_root = nid;
            self.state.expanded.insert(nid);
            self.rows_dirty = true;
        }
    }

    fn render_file_table(&mut self, ui: &mut egui::Ui) {
        let Some(tree) = self.state.tree.as_ref() else {
            return;
        };
        let query = self.state.search_query.trim().to_ascii_lowercase();
        let ext_filter = self.state.selected_ext.as_deref();
        let total_size = tree.nodes.first().map(|n| n.size).unwrap_or(1).max(1);

        let filtered: Vec<usize> = tree
            .top_files
            .iter()
            .copied()
            .filter(|&nid| {
                let n = &tree.nodes[nid];
                !n.removed
                    && ext_filter.is_none_or(|e| n.ext == e)
                    && (query.is_empty() || n.name.to_ascii_lowercase().contains(&query))
            })
            .collect();

        let mut select_node: Option<usize> = None;

        TableBuilder::new(ui)
            .id_salt("storage_file_table")
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(190.0).at_least(100.0).clip(true))
            .column(Column::initial(260.0).at_least(120.0).clip(true))
            .column(Column::initial(85.0).at_least(65.0))
            .column(Column::initial(70.0).at_least(55.0))
            .header(22.0, |mut header| {
                for h in ["File Name", "Path", "Size", "% Drive"] {
                    header.col(|ui| {
                        ui.strong(h);
                    });
                }
            })
            .body(|body| {
                body.rows(21.0, filtered.len(), |mut row| {
                    let nid = filtered[row.index()];
                    let node = &tree.nodes[nid];
                    let is_selected = self.state.selected_node == Some(nid);
                    row.set_selected(is_selected);

                    row.col(|ui| {
                        if ui.selectable_label(is_selected, &node.name).clicked() {
                            select_node = Some(nid);
                        }
                    });
                    row.col(|ui| {
                        let p = tree.full_path(nid);
                        ui.label(
                            RichText::new(p.to_string_lossy().as_ref())
                                .small()
                                .color(Color32::from_rgb(160, 170, 185)),
                        );
                    });
                    row.col(|ui| {
                        ui.label(format_bytes(node.size));
                    });
                    row.col(|ui| {
                        let pct = node.size as f64 / total_size as f64 * 100.0;
                        ui.label(format!("{pct:.2}%"));
                    });
                });
            });

        if let Some(nid) = select_node {
            self.state.selected_node = Some(nid);
        }
    }

    fn render_extension_table(&mut self, ui: &mut egui::Ui) {
        let Some(tree) = self.state.tree.as_ref() else {
            return;
        };
        let stats = &tree.ext_stats;
        let mut clicked_ext: Option<String> = None;

        TableBuilder::new(ui)
            .id_salt("storage_ext_table")
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(80.0).at_least(60.0).clip(true))
            .column(Column::initial(100.0).at_least(60.0).clip(true))
            .column(Column::initial(55.0).at_least(45.0))
            .column(Column::initial(75.0).at_least(55.0))
            .column(Column::initial(55.0).at_least(40.0))
            .header(22.0, |mut header| {
                for h in ["Ext", "File Type", "Percent", "Size", "Files"] {
                    header.col(|ui| {
                        ui.strong(h);
                    });
                }
            })
            .body(|body| {
                body.rows(21.0, stats.len(), |mut row| {
                    let st = &stats[row.index()];
                    let is_sel = self.state.selected_ext.as_deref() == Some(st.ext.as_str());
                    row.set_selected(is_sel);

                    row.col(|ui| {
                        let (swatch, _) =
                            ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                        ui.painter().rect_filled(
                            swatch,
                            2.0,
                            Color32::from_rgb(st.rgb[0], st.rgb[1], st.rgb[2]),
                        );
                        let lbl = if st.ext.is_empty() {
                            "(none)"
                        } else {
                            &st.ext
                        };
                        if ui.selectable_label(is_sel, lbl).clicked() {
                            clicked_ext = Some(st.ext.clone());
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&st.description).small());
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.1}%", st.percent));
                    });
                    row.col(|ui| {
                        ui.label(format_bytes(st.size));
                    });
                    row.col(|ui| {
                        ui.label(st.files.to_string());
                    });
                });
            });

        if let Some(ext) = clicked_ext {
            if self.state.selected_ext.as_deref() == Some(ext.as_str()) {
                self.state.selected_ext = None;
            } else {
                self.state.selected_ext = Some(ext);
            }
        }
    }

    fn render_programs_view(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            if self.state.programs_loading {
                ui.spinner();
                ui.label("Loading installed programs...");
            } else {
                ui.label(
                    RichText::new(format!(
                        "{} installed programs found",
                        self.state.programs.len()
                    ))
                    .small()
                    .color(Color32::from_rgb(160, 170, 185)),
                );
            }
            ui.checkbox(&mut self.state.show_system_components, "Show System Components");
            if ui.small_button("Refresh List").clicked() {
                self.state.programs_loaded = false;
                self.ensure_programs_loaded(ctx);
            }
        });
        ui.add_space(4.0);

        let query = self.state.search_query.trim().to_ascii_lowercase();
        let filtered: Vec<usize> = self
            .state
            .programs
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                (self.state.show_system_components || !p.is_system_component)
                    && (query.is_empty()
                        || p.name.to_ascii_lowercase().contains(&query)
                        || p.publisher.to_ascii_lowercase().contains(&query))
            })
            .map(|(i, _)| i)
            .collect();

        let mut confirm_uninstall: Option<usize> = None;
        let mut open_loc: Option<String> = None;

        TableBuilder::new(ui)
            .id_salt("installed_programs_table")
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(260.0).at_least(140.0).clip(true))
            .column(Column::initial(160.0).at_least(100.0).clip(true))
            .column(Column::initial(95.0).at_least(60.0).clip(true))
            .column(Column::initial(85.0).at_least(65.0))
            .column(Column::initial(100.0).at_least(70.0))
            .column(Column::initial(150.0).at_least(130.0))
            .header(22.0, |mut header| {
                for h in ["Program", "Publisher", "Version", "Est. Size", "Source", "Actions"] {
                    header.col(|ui| {
                        ui.strong(h);
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, filtered.len(), |mut row| {
                    let pidx = filtered[row.index()];
                    let p = &self.state.programs[pidx];

                    row.col(|ui| {
                        ui.label(RichText::new(&p.name).strong());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&p.publisher).small());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&p.version).small());
                    });
                    row.col(|ui| {
                        if p.estimated_size_kb > 0 {
                            ui.label(format_bytes(p.estimated_size_kb * 1024));
                        } else {
                            ui.label(
                                RichText::new("—")
                                    .small()
                                    .color(Color32::from_rgb(120, 130, 145)),
                            );
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(p.source).small());
                    });
                    row.col(|ui| {
                        if ui
                            .small_button(
                                RichText::new("Uninstall").color(Color32::from_rgb(248, 113, 113)),
                            )
                            .clicked()
                        {
                            confirm_uninstall = Some(pidx);
                        }
                        if !p.install_location.is_empty() && ui.small_button("Folder").clicked() {
                            open_loc = Some(p.install_location.clone());
                        }
                    });
                });
            });

        if let Some(pidx) = confirm_uninstall {
            if let Some(p) = self.state.programs.get(pidx) {
                let cmd = if !p.uninstall_cmd.is_empty() {
                    &p.uninstall_cmd
                } else {
                    &p.quiet_uninstall_cmd
                };
                self.state.confirm = Some(StorageConfirmModal {
                    action: StorageConfirmAction::UninstallProgram(pidx),
                    title: "Uninstall Program?".into(),
                    target_label: p.name.clone(),
                    detail: format!("Command: {cmd}"),
                    is_critical_path: false,
                });
            }
        }

        if let Some(loc) = open_loc {
            if let Err(e) = scanner::open_in_explorer(Path::new(&loc), true) {
                self.state.status_message = Some((e, true));
            }
        }
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context) {
        let Some(modal) = self.state.confirm.clone() else {
            return;
        };

        let mut close = false;
        let mut execute = false;

        egui::Window::new(modal.title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_min_width(380.0);
                ui.label(RichText::new(&modal.target_label).strong().size(15.0));
                ui.add_space(4.0);
                ui.label(
                    RichText::new(&modal.detail)
                        .small()
                        .color(Color32::from_rgb(180, 190, 205)),
                );

                if modal.is_critical_path {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "WARNING: This is inside a protected Windows system folder. Deleting it can break your OS or installed apps.",
                        )
                        .color(Color32::from_rgb(248, 113, 113))
                        .strong(),
                    );
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(
                                RichText::new("Confirm")
                                    .strong()
                                    .color(Color32::from_rgb(248, 113, 113)),
                            )
                            .clicked()
                        {
                            execute = true;
                            close = true;
                        }
                    });
                });
            });

        if execute {
            match modal.action {
                StorageConfirmAction::RecycleNode(nid) => {
                    if let Some(tree) = &mut self.state.tree {
                        let path = tree.full_path(nid);
                        match scanner::move_to_recycle_bin(&path) {
                            Ok(()) => {
                                tree.remove_node(nid);
                                self.state.selected_node = tree.nodes[nid].parent;
                                self.tree_gen = self.tree_gen.wrapping_add(1);
                                self.rows_dirty = true;
                                self.state.status_message = Some((
                                    format!("Moved {} to Recycle Bin.", path.display()),
                                    false,
                                ));
                            }
                            Err(e) => self.state.status_message = Some((e, true)),
                        }
                    }
                }
                StorageConfirmAction::PermanentDeleteNode(nid) => {
                    if let Some(tree) = &mut self.state.tree {
                        let path = tree.full_path(nid);
                        let is_dir = tree.nodes.get(nid).is_some_and(|n| n.is_dir);
                        match scanner::delete_permanently(&path, is_dir) {
                            Ok(()) => {
                                tree.remove_node(nid);
                                self.state.selected_node = tree.nodes[nid].parent;
                                self.tree_gen = self.tree_gen.wrapping_add(1);
                                self.rows_dirty = true;
                                self.state.status_message = Some((
                                    format!("Permanently deleted {}.", path.display()),
                                    false,
                                ));
                            }
                            Err(e) => self.state.status_message = Some((e, true)),
                        }
                    }
                }
                StorageConfirmAction::UninstallProgram(pidx) => {
                    if let Some(p) = self.state.programs.get(pidx) {
                        let cmd = if !p.uninstall_cmd.is_empty() {
                            p.uninstall_cmd.clone()
                        } else {
                            p.quiet_uninstall_cmd.clone()
                        };
                        let ctx_clone = ctx.clone();
                        let repaint: Arc<dyn Fn() + Send + Sync> =
                            Arc::new(move || ctx_clone.request_repaint());
                        programs::spawn_uninstall(
                            p.name.clone(),
                            cmd,
                            self.prog_tx.clone(),
                            Some(repaint),
                        );
                        self.state.status_message =
                            Some((format!("Launched uninstaller for {}...", p.name), false));
                    }
                }
            }
        }

        if close {
            self.state.confirm = None;
        }
    }
}

impl Default for StorageTabController {
    fn default() -> Self {
        Self::new()
    }
}
