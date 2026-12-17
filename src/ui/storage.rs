use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use eframe::egui::{self, Color32, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};

use crate::storage::model::{
    DupEvent, DupOptions, DupProgress, DuplicateGroup, FileLockOwner, ProgramEvent, ScanEvent,
    ScanSource, StorageConfirmAction, StorageConfirmModal, StorageState, StorageSubView,
    StorageWorkerEvent,
};
use crate::storage::{duplicates, locks, programs, scanner};

use super::cards::format_bytes;
use super::icons::{draw_icon, paint_small_icon, UiIcon};
use super::theme;
use super::treemap::{render_treemap, TreemapAction, TreemapCache};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StorageUiAction {
    None,
    JumpToProcessPid(u32),
    RequestAdminElevation,
}

pub struct StorageTabController {
    pub state: StorageState,
    scan_tx: Sender<ScanEvent>,
    scan_rx: Receiver<ScanEvent>,
    prog_tx: Sender<ProgramEvent>,
    prog_rx: Receiver<ProgramEvent>,
    worker_tx: Sender<StorageWorkerEvent>,
    worker_rx: Receiver<StorageWorkerEvent>,
    dup_tx: Sender<DupEvent>,
    dup_rx: Receiver<DupEvent>,
    dup_options: DupOptions,
    dup_scanning: bool,
    dup_cancel: Option<Arc<AtomicBool>>,
    dup_progress: Option<DupProgress>,
    dup_groups: Vec<DuplicateGroup>,
    treemap_cache: Option<TreemapCache>,
    tree_gen: u64,
    visible_rows: Vec<(usize, usize)>,
    rows_dirty: bool,
    last_search: String,
    drives_requested: bool,
    split_ratio: f32,
    lock_target: Option<String>,
    lock_checking: bool,
    lock_results: Option<Result<Vec<FileLockOwner>, String>>,
    pending_action: StorageUiAction,
}

impl StorageTabController {
    pub fn new() -> Self {
        let (scan_tx, scan_rx) = mpsc::channel();
        let (prog_tx, prog_rx) = mpsc::channel();
        let (worker_tx, worker_rx) = mpsc::channel();
        let (dup_tx, dup_rx) = mpsc::channel();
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
            worker_tx,
            worker_rx,
            dup_tx,
            dup_rx,
            dup_options: DupOptions::default(),
            dup_scanning: false,
            dup_cancel: None,
            dup_progress: None,
            dup_groups: Vec::new(),
            treemap_cache: None,
            tree_gen: 0,
            visible_rows: Vec::new(),
            rows_dirty: true,
            last_search: String::new(),
            drives_requested: true,
            split_ratio: 0.54,
            lock_target: None,
            lock_checking: false,
            lock_results: None,
            pending_action: StorageUiAction::None,
        }
    }

    pub fn poll_events(&mut self, ctx: &egui::Context) {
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

        while let Ok(ev) = self.worker_rx.try_recv() {
            match ev {
                StorageWorkerEvent::DrivesLoaded(drives) => {
                    if !drives.is_empty()
                        && !drives
                            .iter()
                            .any(|d| d.root.eq_ignore_ascii_case(&self.state.selected_path))
                    {
                        self.state.selected_path = drives[0].root.clone();
                    }
                    self.state.drives = drives;
                }
                StorageWorkerEvent::DeleteCompleted {
                    tree_gen,
                    node_id,
                    permanent,
                    result,
                } => match result {
                    Ok(msg) => {
                        if tree_gen == self.tree_gen {
                            if let Some(tree) = &mut self.state.tree {
                                if let Some(parent) = tree.nodes.get(node_id).and_then(|n| n.parent)
                                {
                                    tree.remove_node(node_id);
                                    self.state.selected_node = Some(parent);
                                    self.tree_gen = self.tree_gen.wrapping_add(1);
                                    self.rows_dirty = true;
                                }
                            }
                        }
                        self.state.status_message = Some((msg, false));
                    }
                    Err(err) => {
                        self.state.status_message = Some((err, true));
                        // Automatically probe file locks on delete failure to show blocking PIDs.
                        if tree_gen == self.tree_gen {
                            if let Some(tree) = &self.state.tree {
                                let path = tree.full_path(node_id);
                                if !permanent || path.exists() {
                                    self.trigger_lock_check(path, ctx);
                                }
                            }
                        }
                    }
                },
                StorageWorkerEvent::LocksChecked { target, result } => {
                    self.lock_checking = false;
                    self.lock_target = Some(target);
                    self.lock_results = Some(result);
                }
                StorageWorkerEvent::DupRecycleCompleted {
                    tree_gen,
                    group_hash,
                    recycled_node_ids,
                    failed_path,
                } => {
                    if tree_gen == self.tree_gen && !recycled_node_ids.is_empty() {
                        if let Some(tree) = &mut self.state.tree {
                            for &nid in &recycled_node_ids {
                                tree.remove_node(nid);
                            }
                            self.tree_gen = self.tree_gen.wrapping_add(1);
                            self.rows_dirty = true;
                        }
                    }
                    let rec_set: std::collections::HashSet<usize> =
                        recycled_node_ids.iter().copied().collect();
                    for g in &mut self.dup_groups {
                        if g.hash_hex == group_hash {
                            g.files.retain(|f| !rec_set.contains(&f.node_id));
                        }
                    }
                    self.dup_groups.retain(|g| g.files.len() >= 2);
                    if let Some((path, err)) = failed_path {
                        self.state.status_message = Some((err, true));
                        if path.exists() {
                            self.trigger_lock_check(path, ctx);
                        }
                    } else if !recycled_node_ids.is_empty() {
                        self.state.status_message = Some((
                            format!("Recycled {} duplicate file(s).", recycled_node_ids.len()),
                            false,
                        ));
                    }
                }
            }
        }

        while let Ok(ev) = self.dup_rx.try_recv() {
            match ev {
                DupEvent::Progress(p) => {
                    self.dup_progress = Some(p);
                }
                DupEvent::Completed(groups) => {
                    self.dup_scanning = false;
                    self.dup_cancel = None;
                    self.dup_progress = None;
                    self.dup_groups = groups;
                }
                DupEvent::Cancelled => {
                    self.dup_scanning = false;
                    self.dup_cancel = None;
                    self.dup_progress = None;
                    self.state.status_message = Some(("Duplicate scan cancelled.".into(), false));
                }
                DupEvent::Error(err) => {
                    self.dup_scanning = false;
                    self.dup_cancel = None;
                    self.dup_progress = None;
                    self.state.status_message = Some((err, true));
                }
            }
        }
    }

    fn trigger_lock_check(&mut self, path: PathBuf, ctx: &egui::Context) {
        self.lock_checking = true;
        self.lock_target = Some(path.to_string_lossy().into_owned());
        self.lock_results = None;
        let ctx_clone = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_clone.request_repaint());
        locks::spawn_check_locks(path, self.worker_tx.clone(), Some(repaint));
    }

    fn refresh_drives_async(&mut self, ctx: &egui::Context) {
        self.drives_requested = true;
        let ctx_clone = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_clone.request_repaint());
        scanner::spawn_enumerate_drives(self.worker_tx.clone(), Some(repaint));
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
        self.lock_target = None;
        self.lock_results = None;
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

    /// Backwards-compatible render entrypoint used by existing kittests.
    pub fn render(&mut self, ui: &mut egui::Ui) {
        let _ = self.render_tab(ui, false);
    }

    pub fn show_lock_results_for_test(
        &mut self,
        target: impl Into<String>,
        owners: Vec<FileLockOwner>,
    ) {
        self.lock_checking = false;
        self.lock_target = Some(target.into());
        self.lock_results = Some(Ok(owners));
    }

    pub fn show_dup_results_for_test(&mut self, groups: Vec<DuplicateGroup>) {
        self.dup_scanning = false;
        self.dup_progress = None;
        self.dup_groups = groups;
    }

    fn start_dup_scan(&mut self, ctx: &egui::Context) {
        if self.dup_scanning {
            if let Some(c) = &self.dup_cancel {
                c.store(true, Ordering::Relaxed);
            }
            return;
        }
        let Some(tree) = self.state.tree.clone() else {
            self.state.status_message = Some((
                "Scan a drive or folder first before finding duplicates.".into(),
                true,
            ));
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.dup_cancel = Some(Arc::clone(&cancel));
        self.dup_scanning = true;
        self.dup_progress = None;
        let ctx_clone = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_clone.request_repaint());
        duplicates::spawn_find_duplicates(
            tree,
            self.dup_options,
            self.dup_tx.clone(),
            cancel,
            Some(repaint),
        );
    }

    pub fn render_tab(&mut self, ui: &mut egui::Ui, is_elevated: bool) -> StorageUiAction {
        let ctx = ui.ctx().clone();
        self.pending_action = StorageUiAction::None;
        self.poll_events(&ctx);

        if !self.drives_requested {
            self.refresh_drives_async(&ctx);
        }

        if self.state.sub_view == StorageSubView::InstalledPrograms {
            self.ensure_programs_loaded(&ctx);
        }

        // Bottom Status Bar
        egui::Panel::bottom("storage_status_bar")
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_HEADER)
                    .stroke(Stroke::new(1.0, theme::BORDER_HAIRLINE))
                    .inner_margin(egui::Margin::symmetric(10, 4)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some((msg, is_err)) = &self.state.status_message {
                        let color = if *is_err {
                            theme::STATUS_ERR
                        } else {
                            theme::STATUS_OK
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
                                .monospace()
                                .color(theme::TEXT_SECONDARY),
                            );
                        }
                    } else {
                        ui.label(
                            RichText::new("Select a drive or folder and click Scan.")
                                .small()
                                .color(theme::TEXT_MUTED),
                        );
                    }
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_BASE)
                    .inner_margin(egui::Margin::same(10)),
            )
            .show(ui, |ui| {
                self.render_top_bar(ui, &ctx, is_elevated);
                ui.add_space(6.0);
                self.render_subview_bar(ui, &ctx);
                ui.add_space(6.0);

                match self.state.sub_view {
                    StorageSubView::TreeView | StorageSubView::FileView => {
                        self.render_analyzer_views(ui, &ctx);
                    }
                    StorageSubView::Duplicates => {
                        self.render_duplicates_view(ui, &ctx);
                    }
                    StorageSubView::InstalledPrograms => {
                        self.render_programs_view(ui, &ctx);
                    }
                }
            });

        self.render_confirm_modal(&ctx);
        self.pending_action
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, is_elevated: bool) {
        theme::panel_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                draw_icon(ui, UiIcon::Drive, theme::TEXT_SECONDARY, 14.0);

                let current_label = self
                    .state
                    .drives
                    .iter()
                    .find(|d| d.root.eq_ignore_ascii_case(&self.state.selected_path))
                    .map(|d| d.display_name())
                    .unwrap_or_else(|| self.state.selected_path.clone());

                egui::ComboBox::from_label("Drive")
                    .selected_text(current_label)
                    .width(200.0)
                    .show_ui(ui, |ui| {
                        for d in &self.state.drives {
                            let selected = d.root.eq_ignore_ascii_case(&self.state.selected_path);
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
                if ui.button(RichText::new(scan_btn_text).strong()).clicked() {
                    self.start_scan(ctx);
                }

                if !is_elevated
                    && ui
                        .button(
                            RichText::new("Scan with MFT (Admin)")
                                .small()
                                .color(theme::ACCENT_BLUE),
                        )
                        .on_hover_text("Relaunch elevated to unlock raw NTFS $MFT volume scanning")
                        .clicked()
                {
                    self.pending_action = StorageUiAction::RequestAdminElevation;
                }

                if ui.small_button("Refresh Drives").clicked() {
                    self.refresh_drives_async(ctx);
                }

                ui.separator();

                if let Some(drive) = self.state.drives.iter().find(|d| {
                    self.state
                        .selected_path
                        .to_ascii_uppercase()
                        .starts_with(&d.root.to_ascii_uppercase())
                }) {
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
                        .monospace()
                        .color(theme::TEXT_SECONDARY),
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
                            .monospace()
                            .color(theme::ACCENT_BLUE),
                        );
                    });
                }
            } else if let Some(tree) = &self.state.tree {
                let src_label = match tree.scan_source {
                    ScanSource::NtfsMft => "NTFS $MFT",
                    ScanSource::DirectoryWalk => "Win32 Walk",
                };
                let duration_secs = tree.scan_duration.as_secs_f32();
                let root_size = tree.nodes.first().map(|n| n.size).unwrap_or(0);
                let root_files = tree.nodes.first().map(|n| n.files).unwrap_or(0);
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Scan complete in {duration_secs:.2}s ({src_label}) — {} ({root_files} files)",
                            format_bytes(root_size),
                        ))
                        .small()
                        .monospace()
                        .color(theme::STATUS_OK),
                    );
                    ui.separator();
                    self.render_breadcrumbs(ui);
                });
            }
        });
    }

    fn render_breadcrumbs(&mut self, ui: &mut egui::Ui) {
        let Some(tree) = &self.state.tree else {
            return;
        };
        let mut chain = Vec::new();
        let mut cur = Some(self.state.treemap_root);
        while let Some(nid) = cur {
            if let Some(n) = tree.nodes.get(nid) {
                chain.push((nid, n.name.clone()));
                cur = n.parent;
            } else {
                break;
            }
        }
        chain.reverse();

        let mut clicked_seg: Option<usize> = None;
        ui.horizontal_wrapped(|ui| {
            for (idx, (nid, label)) in chain.iter().enumerate() {
                if idx > 0 {
                    ui.label(RichText::new(">").small().color(theme::TEXT_MUTED));
                }
                let is_last = idx + 1 == chain.len();
                let txt = RichText::new(label).small().color(if is_last {
                    theme::TEXT_PRIMARY
                } else {
                    theme::ACCENT_BLUE
                });
                if ui.add(egui::Button::new(txt).frame(false)).clicked() {
                    clicked_seg = Some(*nid);
                }
            }
        });

        if let Some(nid) = clicked_seg {
            self.state.treemap_root = nid;
            self.state.selected_node = Some(nid);
            self.state.expanded.insert(nid);
            self.rows_dirty = true;
        }
    }

    fn render_subview_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal_wrapped(|ui| {
            for (view, label) in [
                (StorageSubView::TreeView, "Tree View"),
                (StorageSubView::FileView, "File View"),
                (StorageSubView::Duplicates, "Duplicates"),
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
            draw_icon(ui, UiIcon::Search, theme::TEXT_MUTED, 13.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.state.search_query)
                    .desired_width(190.0)
                    .hint_text("Search files, folders, or programs..."),
            );
            if !self.state.search_query.is_empty() && ui.small_button("Clear").clicked() {
                self.state.search_query.clear();
            }

            if matches!(
                self.state.sub_view,
                StorageSubView::TreeView | StorageSubView::FileView
            ) {
                let sel_info = self
                    .state
                    .tree
                    .as_ref()
                    .zip(self.state.selected_node)
                    .and_then(|(tree, sel)| {
                        let node = tree.nodes.get(sel)?;
                        if node.removed {
                            None
                        } else {
                            Some((
                                sel,
                                node.name.clone(),
                                tree.full_path(sel),
                                node.size,
                                node.is_dir,
                            ))
                        }
                    });
                if let Some((sel, name, path, size, is_dir)) = sel_info {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if sel != 0
                            && ui
                                .button(
                                    RichText::new("Delete Permanently").color(theme::STATUS_ERR),
                                )
                                .clicked()
                        {
                            self.queue_confirm_delete(sel, &name, &path, size, true);
                        }

                        if sel != 0 && ui.button("Move to Recycle Bin").clicked() {
                            self.queue_confirm_delete(sel, &name, &path, size, false);
                        }

                        if ui.button("Open Folder").clicked() {
                            if let Err(e) = scanner::open_in_explorer(&path, is_dir) {
                                self.state.status_message = Some((e, true));
                            }
                        }

                        if ui.button("Check Locks").clicked() {
                            self.trigger_lock_check(path.clone(), ctx);
                        }
                    });
                }
            }
        });
    }

    fn queue_confirm_delete(
        &mut self,
        nid: usize,
        name: &str,
        path: &Path,
        size: u64,
        permanent: bool,
    ) {
        self.state.confirm = Some(StorageConfirmModal {
            action: if permanent {
                StorageConfirmAction::PermanentDeleteNode(nid)
            } else {
                StorageConfirmAction::RecycleNode(nid)
            },
            title: if permanent {
                "Permanently Delete Item?".into()
            } else {
                "Move to Recycle Bin?".into()
            },
            target_label: name.to_string(),
            detail: format!("{} ({})", path.display(), format_bytes(size)),
            is_critical_path: scanner::is_critical_windows_path(path),
        });
    }

    fn render_analyzer_views(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if self.state.tree.is_none() {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new(
                        "Choose a drive or folder above and click Scan to analyze disk usage.",
                    )
                    .color(theme::TEXT_MUTED),
                );
            });
            return;
        }

        self.rebuild_visible_rows();

        let total_avail_h = ui.available_height();
        let top_h =
            (total_avail_h * self.split_ratio).clamp(150.0, (total_avail_h - 140.0).max(150.0));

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
                            self.render_tree_table(ui, ctx);
                        } else {
                            self.render_file_table(ui, ctx);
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

        // Draggable Splitter
        let (sep_rect, sep_resp) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 8.0), Sense::drag());
        let hovered_sep = sep_resp.hovered() || sep_resp.dragged();
        let line_color = if hovered_sep {
            theme::ACCENT_BLUE
        } else {
            theme::BORDER_HAIRLINE
        };
        ui.painter().line_segment(
            [
                egui::pos2(sep_rect.left(), sep_rect.center().y),
                egui::pos2(sep_rect.right(), sep_rect.center().y),
            ],
            Stroke::new(if hovered_sep { 2.0 } else { 1.0 }, line_color),
        );
        if hovered_sep {
            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
        }
        if sep_resp.dragged() && total_avail_h > 1.0 {
            let delta = sep_resp.drag_delta().y / total_avail_h;
            self.split_ratio = (self.split_ratio + delta).clamp(0.25, 0.80);
        }

        // Bottom Split: Interactive Cushion Treemap (+ Lock Inspector when active)
        let show_locks = self.lock_checking || self.lock_target.is_some();
        let bottom_w = ui.available_width();
        let bottom_h = ui.available_height().max(120.0);

        if show_locks {
            ui.allocate_ui_with_layout(
                egui::vec2(bottom_w, bottom_h),
                egui::Layout::left_to_right(egui::Align::Min),
                |ui| {
                    let map_w = (bottom_w * 0.68).max(260.0);
                    let lock_w = (bottom_w - map_w - 8.0).max(200.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(map_w, bottom_h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| self.render_treemap_section(ui, ctx),
                    );
                    ui.add_space(8.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(lock_w, bottom_h),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| self.render_lock_inspector_pane(ui),
                    );
                },
            );
        } else {
            self.render_treemap_section(ui, ctx);
        }
    }

    fn render_treemap_section(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut pending_confirm: Option<(usize, String, PathBuf, u64, bool)> = None;
        let mut pending_lock: Option<PathBuf> = None;
        let mut pending_open: Option<(PathBuf, bool)> = None;
        let mut pending_copy: Option<String> = None;

        if let Some(tree) = &self.state.tree {
            ui.horizontal(|ui| {
                let can_up = tree
                    .nodes
                    .get(self.state.treemap_root)
                    .and_then(|n| n.parent)
                    .is_some();
                if ui.add_enabled(can_up, egui::Button::new("Up")).clicked() {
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
                        .color(theme::TEXT_SECONDARY),
                );
                if self.state.selected_ext.is_some()
                    && ui.small_button("Clear Ext Filter").clicked()
                {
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
                    TreemapAction::CheckLocks(nid) => {
                        pending_lock = Some(tree.full_path(nid));
                    }
                    TreemapAction::OpenFolder(nid) => {
                        if let Some(n) = tree.nodes.get(nid) {
                            pending_open = Some((tree.full_path(nid), n.is_dir));
                        }
                    }
                    TreemapAction::CopyPath(nid) => {
                        pending_copy = Some(tree.full_path(nid).to_string_lossy().into_owned());
                    }
                    TreemapAction::Recycle(nid) => {
                        if let Some(n) = tree.nodes.get(nid) {
                            pending_confirm =
                                Some((nid, n.name.clone(), tree.full_path(nid), n.size, false));
                        }
                    }
                    TreemapAction::PermanentDelete(nid) => {
                        if let Some(n) = tree.nodes.get(nid) {
                            pending_confirm =
                                Some((nid, n.name.clone(), tree.full_path(nid), n.size, true));
                        }
                    }
                }
            }
        }

        if let Some(p) = pending_lock {
            self.trigger_lock_check(p, ctx);
        }
        if let Some((p, is_dir)) = pending_open {
            if let Err(e) = scanner::open_in_explorer(&p, is_dir) {
                self.state.status_message = Some((e, true));
            }
        }
        if let Some(s) = pending_copy {
            ui.ctx().copy_text(s);
            self.state.status_message = Some(("Copied path to clipboard.".into(), false));
        }
        if let Some((nid, name, path, size, perm)) = pending_confirm {
            self.queue_confirm_delete(nid, &name, &path, size, perm);
        }
    }

    fn render_lock_inspector_pane(&mut self, ui: &mut egui::Ui) {
        theme::panel_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                draw_icon(ui, UiIcon::Lock, theme::STATUS_WARN, 14.0);
                ui.label(RichText::new("File Lock Inspector").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Dismiss Locks").clicked() {
                        self.lock_target = None;
                        self.lock_results = None;
                        self.lock_checking = false;
                    }
                });
            });

            if let Some(target) = &self.lock_target {
                ui.label(RichText::new(target).small().color(theme::TEXT_MUTED));
            }
            ui.separator();

            if self.lock_checking {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Querying Windows Restart Manager...");
                });
                return;
            }

            let mut jump_pid: Option<u32> = None;
            match &self.lock_results {
                Some(Ok(owners)) if owners.is_empty() => {
                    ui.label(
                        RichText::new("No active file locks reported by Restart Manager.")
                            .small()
                            .color(theme::STATUS_OK),
                    );
                }
                Some(Ok(owners)) => {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for owner in owners {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{} (PID {})",
                                        owner.app_name, owner.pid
                                    ))
                                    .strong(),
                                );
                                ui.label(
                                    RichText::new(&owner.process_type)
                                        .small()
                                        .color(theme::TEXT_MUTED),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Jump to Performance").clicked() {
                                            jump_pid = Some(owner.pid);
                                        }
                                    },
                                );
                            });
                        }
                    });
                }
                Some(Err(err)) => {
                    ui.label(RichText::new(err).small().color(theme::STATUS_ERR));
                }
                None => {}
            }

            if let Some(pid) = jump_pid {
                self.pending_action = StorageUiAction::JumpToProcessPid(pid);
            }
        });
    }

    fn render_tree_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(tree) = self.state.tree.as_ref() else {
            return;
        };
        let row_count = self.visible_rows.len();
        let mut toggle_expand: Option<usize> = None;
        let mut select_node: Option<usize> = None;
        let mut drill_node: Option<usize> = None;
        let mut lock_node: Option<PathBuf> = None;
        let mut open_node: Option<(PathBuf, bool)> = None;
        let mut copy_path: Option<String> = None;
        let mut confirm_del: Option<(usize, String, PathBuf, u64, bool)> = None;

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
                for h in [
                    "Folder / File",
                    "% of Parent",
                    "Size",
                    "Items",
                    "Files",
                    "Folders",
                ] {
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
                            let (chev_rect, chev_resp) =
                                ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
                            chev_resp.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::Role::Button,
                                    true,
                                    if is_open {
                                        "Collapse folder"
                                    } else {
                                        "Expand folder"
                                    },
                                )
                            });
                            paint_small_icon(
                                ui.painter(),
                                chev_rect,
                                if is_open {
                                    UiIcon::ChevronDown
                                } else {
                                    UiIcon::ChevronRight
                                },
                                theme::TEXT_SECONDARY,
                            );
                            if chev_resp.clicked() {
                                toggle_expand = Some(nid);
                            }
                        } else {
                            ui.add_space(16.0);
                        }

                        draw_icon(
                            ui,
                            if node.is_dir {
                                UiIcon::Folder
                            } else {
                                UiIcon::File
                            },
                            if node.is_dir {
                                theme::FOLDER_TINT
                            } else {
                                theme::FILE_TINT
                            },
                            12.0,
                        );

                        let name_color = if node.is_dir {
                            theme::TEXT_PRIMARY
                        } else {
                            theme::TEXT_SECONDARY
                        };
                        let resp = ui.selectable_label(
                            is_selected,
                            RichText::new(&node.name).color(name_color),
                        );
                        if resp.clicked() || resp.secondary_clicked() {
                            select_node = Some(nid);
                        }
                        if resp.double_clicked() && node.is_dir {
                            drill_node = Some(nid);
                        }
                        resp.context_menu(|ui| {
                            if node.is_dir && ui.button("Drill Down in Treemap").clicked() {
                                drill_node = Some(nid);
                                ui.close();
                            }
                            if ui.button("Check File Locks").clicked() {
                                lock_node = Some(tree.full_path(nid));
                                ui.close();
                            }
                            if ui.button("Open in Explorer").clicked() {
                                open_node = Some((tree.full_path(nid), node.is_dir));
                                ui.close();
                            }
                            if ui.button("Copy Path").clicked() {
                                copy_path =
                                    Some(tree.full_path(nid).to_string_lossy().into_owned());
                                ui.close();
                            }
                            if nid != 0 {
                                ui.separator();
                                if ui.button("Move to Recycle Bin...").clicked() {
                                    confirm_del = Some((
                                        nid,
                                        node.name.clone(),
                                        tree.full_path(nid),
                                        node.size,
                                        false,
                                    ));
                                    ui.close();
                                }
                                if ui
                                    .button(
                                        RichText::new("Delete Permanently...")
                                            .color(theme::STATUS_ERR),
                                    )
                                    .clicked()
                                {
                                    confirm_del = Some((
                                        nid,
                                        node.name.clone(),
                                        tree.full_path(nid),
                                        node.size,
                                        true,
                                    ));
                                    ui.close();
                                }
                            }
                        });
                    });

                    row.col(|ui| {
                        let (bar_rect, _) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width().max(40.0), 14.0),
                            Sense::hover(),
                        );
                        let painter = ui.painter_at(bar_rect);
                        painter.rect_filled(bar_rect, 2.0, theme::BG_HEADER);
                        let fill_w = bar_rect.width() * pct;
                        let fill_rect = egui::Rect::from_min_size(
                            bar_rect.min,
                            egui::vec2(fill_w, bar_rect.height()),
                        );
                        painter.rect_filled(fill_rect, 2.0, theme::ACCENT_SELECTION);
                        painter.text(
                            bar_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            format!("{:.1}%", pct * 100.0),
                            egui::FontId::monospace(10.5),
                            theme::TEXT_PRIMARY,
                        );
                    });

                    row.col(|ui| {
                        ui.monospace(format_bytes(node.size));
                    });
                    row.col(|ui| {
                        ui.monospace(node.items.to_string());
                    });
                    row.col(|ui| {
                        ui.monospace(node.files.to_string());
                    });
                    row.col(|ui| {
                        ui.monospace(node.folders.to_string());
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
        if let Some(p) = lock_node {
            self.trigger_lock_check(p, ctx);
        }
        if let Some((p, is_dir)) = open_node {
            if let Err(e) = scanner::open_in_explorer(&p, is_dir) {
                self.state.status_message = Some((e, true));
            }
        }
        if let Some(s) = copy_path {
            ui.ctx().copy_text(s);
            self.state.status_message = Some(("Copied path to clipboard.".into(), false));
        }
        if let Some((nid, name, path, size, perm)) = confirm_del {
            self.queue_confirm_delete(nid, &name, &path, size, perm);
        }
    }

    fn render_file_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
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
        let mut lock_node: Option<PathBuf> = None;
        let mut open_node: Option<PathBuf> = None;
        let mut copy_path: Option<String> = None;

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
                        draw_icon(ui, UiIcon::File, theme::FILE_TINT, 12.0);
                        let resp = ui.selectable_label(is_selected, &node.name);
                        if resp.clicked() || resp.secondary_clicked() {
                            select_node = Some(nid);
                        }
                        resp.context_menu(|ui| {
                            if ui.button("Check File Locks").clicked() {
                                lock_node = Some(tree.full_path(nid));
                                ui.close();
                            }
                            if ui.button("Open in Explorer").clicked() {
                                open_node = Some(tree.full_path(nid));
                                ui.close();
                            }
                            if ui.button("Copy Path").clicked() {
                                copy_path =
                                    Some(tree.full_path(nid).to_string_lossy().into_owned());
                                ui.close();
                            }
                        });
                    });
                    row.col(|ui| {
                        let p = tree.full_path(nid);
                        ui.label(
                            RichText::new(p.to_string_lossy().as_ref())
                                .small()
                                .color(theme::TEXT_MUTED),
                        );
                    });
                    row.col(|ui| {
                        ui.monospace(format_bytes(node.size));
                    });
                    row.col(|ui| {
                        let pct = node.size as f64 / total_size as f64 * 100.0;
                        ui.monospace(format!("{pct:.2}%"));
                    });
                });
            });

        if let Some(nid) = select_node {
            self.state.selected_node = Some(nid);
        }
        if let Some(p) = lock_node {
            self.trigger_lock_check(p, ctx);
        }
        if let Some(p) = open_node {
            if let Err(e) = scanner::open_in_explorer(&p, false) {
                self.state.status_message = Some((e, true));
            }
        }
        if let Some(s) = copy_path {
            ui.ctx().copy_text(s);
            self.state.status_message = Some(("Copied path to clipboard.".into(), false));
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
                            ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
                        ui.painter().rect_filled(
                            swatch,
                            2.0,
                            Color32::from_rgb(st.rgb[0], st.rgb[1], st.rgb[2]),
                        );
                        let lbl = if st.ext.is_empty() { "(none)" } else { &st.ext };
                        if ui.selectable_label(is_sel, lbl).clicked() {
                            clicked_ext = Some(st.ext.clone());
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&st.description).small());
                    });
                    row.col(|ui| {
                        ui.monospace(format!("{:.1}%", st.percent));
                    });
                    row.col(|ui| {
                        ui.monospace(format_bytes(st.size));
                    });
                    row.col(|ui| {
                        ui.monospace(st.files.to_string());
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

    fn render_duplicates_view(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal_wrapped(|ui| {
            let btn_lbl = if self.dup_scanning {
                "Stop Hashing"
            } else {
                "Find Duplicates"
            };
            if ui.button(RichText::new(btn_lbl).strong()).clicked() {
                self.start_dup_scan(ctx);
            }

            let min_lbl = match self.dup_options.min_bytes {
                102_400 => "100 KB",
                1_048_576 => "1 MB",
                10_485_760 => "10 MB",
                104_857_600 => "100 MB",
                other => {
                    let _ = other;
                    "Custom"
                }
            };
            egui::ComboBox::from_label("Min Size")
                .selected_text(min_lbl)
                .width(90.0)
                .show_ui(ui, |ui| {
                    for (bytes, lbl) in [
                        (102_400u64, "100 KB"),
                        (1_048_576u64, "1 MB"),
                        (10_485_760u64, "10 MB"),
                        (104_857_600u64, "100 MB"),
                    ] {
                        if ui
                            .selectable_label(self.dup_options.min_bytes == bytes, lbl)
                            .clicked()
                        {
                            self.dup_options.min_bytes = bytes;
                        }
                    }
                });

            ui.checkbox(
                &mut self.dup_options.include_system,
                "Include System Folders",
            );

            if self.dup_scanning {
                ui.spinner();
                if let Some(p) = &self.dup_progress {
                    ui.label(
                        RichText::new(format!(
                            "Hashing {}/{} ({})...",
                            p.hashed_files,
                            p.total_candidates,
                            format_bytes(p.bytes_hashed)
                        ))
                        .small()
                        .monospace()
                        .color(theme::ACCENT_BLUE),
                    );
                } else {
                    ui.label(
                        RichText::new("Bucketing sizes & partial fingerprints...")
                            .small()
                            .color(theme::ACCENT_BLUE),
                    );
                }
            } else if !self.dup_groups.is_empty() {
                let total_wasted: u64 = self.dup_groups.iter().map(|g| g.wasted_bytes()).sum();
                ui.label(
                    RichText::new(format!(
                        "{} duplicate groups — {} reclaimable",
                        self.dup_groups.len(),
                        format_bytes(total_wasted)
                    ))
                    .small()
                    .monospace()
                    .color(theme::STATUS_WARN),
                );
            }
        });

        ui.add_space(6.0);

        if self.state.tree.is_none() && self.dup_groups.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new(
                        "Scan a drive or folder first, then click Find Duplicates to hash size collisions.",
                    )
                    .color(theme::TEXT_MUTED),
                );
            });
            return;
        }

        if self.dup_groups.is_empty() && !self.dup_scanning {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("No duplicate groups found for the current filter.")
                        .color(theme::TEXT_MUTED),
                );
            });
            return;
        }

        let query = self.state.search_query.trim().to_ascii_lowercase();
        let mut recycle_group_idx: Option<usize> = None;
        let mut open_path: Option<PathBuf> = None;
        let mut check_lock_path: Option<PathBuf> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            for (gidx, group) in self.dup_groups.iter().enumerate() {
                if !query.is_empty()
                    && !group.files.iter().any(|f| {
                        f.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&query)
                    })
                {
                    continue;
                }

                theme::panel_frame().show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Wasted: {}",
                                format_bytes(group.wasted_bytes())
                            ))
                            .strong()
                            .monospace()
                            .color(theme::STATUS_WARN),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} x {} copies",
                                format_bytes(group.file_size),
                                group.files.len()
                            ))
                            .small()
                            .monospace()
                            .color(theme::TEXT_SECONDARY),
                        );
                        let short_hash: String = group.hash_hex.chars().take(12).collect();
                        ui.label(
                            RichText::new(format!("blake3:{short_hash}"))
                                .small()
                                .monospace()
                                .color(theme::TEXT_MUTED),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if group.files.len() >= 2
                                && ui
                                    .small_button(
                                        RichText::new("Recycle Extras (Keep Newest)")
                                            .color(theme::STATUS_ERR),
                                    )
                                    .clicked()
                            {
                                recycle_group_idx = Some(gidx);
                            }
                        });
                    });

                    ui.add_space(3.0);
                    for (fidx, file) in group.files.iter().enumerate() {
                        ui.horizontal(|ui| {
                            draw_icon(ui, UiIcon::File, theme::FILE_TINT, 12.0);
                            if fidx == 0 {
                                ui.label(
                                    RichText::new("[KEEP NEWEST]")
                                        .small()
                                        .monospace()
                                        .color(theme::STATUS_OK),
                                );
                            } else {
                                ui.label(
                                    RichText::new("[EXTRA]")
                                        .small()
                                        .monospace()
                                        .color(theme::TEXT_MUTED),
                                );
                            }
                            ui.label(
                                RichText::new(file.path.to_string_lossy().as_ref())
                                    .small()
                                    .color(theme::TEXT_PRIMARY),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Folder").clicked() {
                                        open_path = Some(file.path.clone());
                                    }
                                    if ui.small_button("Locks").clicked() {
                                        check_lock_path = Some(file.path.clone());
                                    }
                                },
                            );
                        });
                    }
                });
                ui.add_space(4.0);
            }
        });

        if let Some(gidx) = recycle_group_idx {
            if let Some(group) = self.dup_groups.get(gidx) {
                if group.files.len() >= 2 {
                    let extras = group.files.len() - 1;
                    let reclaim = format_bytes(group.wasted_bytes());
                    let keep_path = group.files[0].path.display().to_string();
                    self.state.confirm = Some(StorageConfirmModal {
                        action: StorageConfirmAction::RecycleDupExtras(gidx),
                        title: "Recycle Duplicate Copies?".into(),
                        target_label: format!("Keep newest: {keep_path}"),
                        detail: format!(
                            "Move {extras} older copy(ies) ({reclaim}) to Recycle Bin."
                        ),
                        is_critical_path: group.files[1..]
                            .iter()
                            .any(|f| scanner::is_critical_windows_path(&f.path)),
                    });
                }
            }
        }
        if let Some(p) = open_path {
            if let Err(e) = scanner::open_in_explorer(&p, false) {
                self.state.status_message = Some((e, true));
            }
        }
        if let Some(p) = check_lock_path {
            self.trigger_lock_check(p, ctx);
        }
    }

    fn render_programs_view(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            draw_icon(ui, UiIcon::App, theme::TEXT_SECONDARY, 14.0);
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
                    .color(theme::TEXT_SECONDARY),
                );
            }
            ui.checkbox(
                &mut self.state.show_system_components,
                "Show System Components",
            );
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
                for h in [
                    "Program",
                    "Publisher",
                    "Version",
                    "Est. Size",
                    "Source",
                    "Actions",
                ] {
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
                        ui.monospace(&p.version);
                    });
                    row.col(|ui| {
                        if p.estimated_size_kb > 0 {
                            ui.monospace(format_bytes(p.estimated_size_kb * 1024));
                        } else {
                            ui.label(RichText::new("—").small().color(theme::TEXT_MUTED));
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(p.source).small());
                    });
                    row.col(|ui| {
                        if ui
                            .small_button(RichText::new("Uninstall").color(theme::STATUS_ERR))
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
                        .color(theme::TEXT_SECONDARY),
                );

                if modal.is_critical_path {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "WARNING: This is inside a protected Windows system folder. Deleting it can break your OS or installed apps.",
                        )
                        .color(theme::STATUS_ERR)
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
                            .button(RichText::new("Confirm").strong().color(theme::STATUS_ERR))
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
                StorageConfirmAction::RecycleNode(nid)
                | StorageConfirmAction::PermanentDeleteNode(nid) => {
                    let permanent =
                        matches!(modal.action, StorageConfirmAction::PermanentDeleteNode(_));
                    if let Some(tree) = &self.state.tree {
                        let path = tree.full_path(nid);
                        let is_dir = tree.nodes.get(nid).is_some_and(|n| n.is_dir);
                        let ctx_clone = ctx.clone();
                        let repaint: Arc<dyn Fn() + Send + Sync> =
                            Arc::new(move || ctx_clone.request_repaint());
                        scanner::spawn_delete_or_recycle(
                            path,
                            permanent,
                            is_dir,
                            self.tree_gen,
                            nid,
                            self.worker_tx.clone(),
                            Some(repaint),
                        );
                        self.state.status_message = Some((
                            if permanent {
                                "Deleting item in background...".into()
                            } else {
                                "Moving item to Recycle Bin...".into()
                            },
                            false,
                        ));
                    }
                }
                StorageConfirmAction::RecycleDupExtras(gidx) => {
                    if let Some(group) = self.dup_groups.get(gidx) {
                        if group.files.len() >= 2 {
                            let items: Vec<(usize, PathBuf)> = group.files[1..]
                                .iter()
                                .map(|f| (f.node_id, f.path.clone()))
                                .collect();
                            let ctx_clone = ctx.clone();
                            let repaint: Arc<dyn Fn() + Send + Sync> =
                                Arc::new(move || ctx_clone.request_repaint());
                            duplicates::spawn_recycle_batch(
                                group.hash_hex.clone(),
                                items,
                                self.tree_gen,
                                self.worker_tx.clone(),
                                Some(repaint),
                            );
                            self.state.status_message = Some((
                                format!(
                                    "Recycling {} duplicate copy(ies)...",
                                    group.files.len() - 1
                                ),
                                false,
                            ));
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
