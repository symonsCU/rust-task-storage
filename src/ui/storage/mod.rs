mod analyzer;
mod duplicates;
mod locks;
mod modals;
mod programs;
mod toolbar;
mod treemap_pane;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, Color32, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};

use crate::storage::model::{
    DupEvent, DupOptions, DupProgress, DuplicateGroup, FileLockOwner, ProgramEvent, ScanEvent,
    ScanSource, StorageConfirmAction, StorageConfirmModal, StorageState, StorageSubView,
    StorageWorkerEvent,
};
use crate::storage::scanner;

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
                    self.state.tree = Some(Arc::new(tree));
                    self.tree_gen = self.tree_gen.wrapping_add(1);
                    self.rows_dirty = true;
                    self.discard_old_tree_references();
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

        // A finished delete edits the tree. While a starting duplicate scan still reads it, leave
        // the events in the channel instead of copying the whole tree. The scan lets go before it
        // touches the disk, which takes a fraction of a second even for a million files.
        while !self.tree_is_shared() {
            let Ok(ev) = self.worker_rx.try_recv() else {
                break;
            };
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
                                if let Some(parent) =
                                    tree.nodes.get(node_id).and_then(|n| n.parent_id())
                                {
                                    Arc::make_mut(tree).remove_node(node_id);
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
                            let tree = Arc::make_mut(tree);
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
                    let groups_before = self.dup_groups.len();
                    self.dup_groups.retain(|g| g.files.len() >= 2);
                    if self.dup_groups.len() != groups_before {
                        self.close_dup_confirm();
                    }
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

        if self.tree_is_shared() {
            ctx.request_repaint_after(Duration::from_millis(15));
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
                    self.close_dup_confirm();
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

    /// Drops everything that holds node IDs of the previous tree, where the same IDs now mean
    /// other files.
    fn discard_old_tree_references(&mut self) {
        if let Some(cancel) = self.dup_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        // The old scan may still send results before it stops. It keeps the old sender, so they
        // go nowhere.
        (self.dup_tx, self.dup_rx) = mpsc::channel();
        self.dup_scanning = false;
        self.dup_progress = None;
        self.dup_groups.clear();

        self.close_dup_confirm();
        if let Some(
            StorageConfirmAction::RecycleNode(_) | StorageConfirmAction::PermanentDeleteNode(_),
        ) = self.state.confirm.as_ref().map(|c| c.action)
        {
            self.state.confirm = None;
        }
    }

    /// The dialog refers to a duplicate group by its position, so it must not outlive a change to
    /// the list.
    fn close_dup_confirm(&mut self) {
        if let Some(StorageConfirmAction::RecycleDupExtras(_)) =
            self.state.confirm.as_ref().map(|c| c.action)
        {
            self.state.confirm = None;
        }
    }

    /// Only this thread creates new references, so once this is false it stays false until the
    /// next duplicate scan starts, and `Arc::make_mut` edits in place.
    fn tree_is_shared(&self) -> bool {
        self.state
            .tree
            .as_ref()
            .is_some_and(|tree| Arc::strong_count(tree) > 1)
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
            let mut children_buf: Vec<usize> = Vec::new();
            while let Some((nid, depth)) = stack.pop() {
                let Some(node) = tree.nodes.get(nid) else {
                    continue;
                };
                if node.is_removed() {
                    continue;
                }
                self.visible_rows.push((nid, depth));
                if node.is_dir() && self.state.expanded.contains(&nid) {
                    children_buf.clear();
                    children_buf.extend(tree.children(nid));
                    for &cid in children_buf.iter().rev() {
                        stack.push((cid, depth + 1));
                    }
                }
            }
        } else {
            for id in 0..tree.nodes.len() {
                let node = &tree.nodes[id];
                if !node.is_removed() && tree.node_name(id).to_ascii_lowercase().contains(&query) {
                    self.visible_rows.push((id, 0));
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
}

impl Default for StorageTabController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::model::{DupFile, StorageTree};

    fn tree_of(names: &[&str]) -> StorageTree {
        let mut tree = StorageTree {
            root_path: r"C:\Sample".into(),
            ..Default::default()
        };
        let root = tree.push_node(None, r"C:\Sample", true, 0, 0);
        for name in names {
            tree.push_node(Some(root), name, false, 10, 0);
        }
        tree.finalize();
        tree
    }

    fn group(hash: &str) -> DuplicateGroup {
        let file = |node_id: usize| DupFile {
            node_id,
            path: PathBuf::from(format!(r"C:\Sample\{hash}_{node_id}")),
            modified_unix_secs: 0,
        };
        DuplicateGroup {
            hash_hex: hash.into(),
            file_size: 10,
            files: vec![file(1), file(2)],
        }
    }

    fn confirm(action: StorageConfirmAction) -> Option<StorageConfirmModal> {
        Some(StorageConfirmModal {
            action,
            title: String::new(),
            target_label: String::new(),
            detail: String::new(),
            is_critical_path: false,
        })
    }

    #[test]
    fn rescan_drops_duplicate_results_of_the_old_tree() {
        let ctx = egui::Context::default();
        let mut ctrl = StorageTabController::new();
        ctrl.state.tree = Some(Arc::new(tree_of(&["a", "b"])));
        ctrl.dup_groups = vec![group("shown")];
        let cancel = Arc::new(AtomicBool::new(false));
        ctrl.dup_scanning = true;
        ctrl.dup_cancel = Some(Arc::clone(&cancel));
        let old_scan = ctrl.dup_tx.clone();

        ctrl.scan_tx
            .send(ScanEvent::Completed(tree_of(&["c", "d"])))
            .unwrap();
        ctrl.poll_events(&ctx);
        assert!(ctrl.dup_groups.is_empty());
        assert!(!ctrl.dup_scanning);
        assert!(cancel.load(Ordering::Relaxed));

        // The old scan may finish before it notices the cancel, even after a new one has started.
        ctrl.dup_scanning = true;
        let _ = old_scan.send(DupEvent::Completed(vec![group("late")]));
        ctrl.poll_events(&ctx);
        assert!(ctrl.dup_groups.is_empty());
        assert!(ctrl.dup_scanning);

        ctrl.dup_tx
            .send(DupEvent::Completed(vec![group("new")]))
            .unwrap();
        ctrl.poll_events(&ctx);
        assert_eq!(ctrl.dup_groups[0].hash_hex, "new");
    }

    #[test]
    fn rescan_closes_dialogs_that_refer_to_the_old_tree() {
        let ctx = egui::Context::default();
        for (action, stays_open) in [
            (StorageConfirmAction::RecycleNode(1), false),
            (StorageConfirmAction::PermanentDeleteNode(1), false),
            (StorageConfirmAction::RecycleDupExtras(0), false),
            (StorageConfirmAction::UninstallProgram(0), true),
        ] {
            let mut ctrl = StorageTabController::new();
            ctrl.state.tree = Some(Arc::new(tree_of(&["a", "b"])));
            ctrl.state.confirm = confirm(action);
            ctrl.scan_tx
                .send(ScanEvent::Completed(tree_of(&["c", "d"])))
                .unwrap();
            ctrl.poll_events(&ctx);
            assert_eq!(ctrl.state.confirm.is_some(), stays_open, "{action:?}");
        }
    }

    #[test]
    fn recycle_dialog_closes_when_the_group_list_changes() {
        let ctx = egui::Context::default();
        let mut ctrl = StorageTabController::new();
        ctrl.state.tree = Some(Arc::new(tree_of(&["a", "b"])));

        // Recycling the first group finishes while the dialog for the second one is open.
        ctrl.dup_groups = vec![group("first"), group("second"), group("third")];
        ctrl.state.confirm = confirm(StorageConfirmAction::RecycleDupExtras(1));
        ctrl.worker_tx
            .send(StorageWorkerEvent::DupRecycleCompleted {
                tree_gen: ctrl.tree_gen,
                group_hash: "first".into(),
                recycled_node_ids: vec![2],
                failed_path: None,
            })
            .unwrap();
        ctrl.poll_events(&ctx);
        assert_eq!(ctrl.dup_groups.len(), 2);
        assert!(ctrl.state.confirm.is_none());

        // A new duplicate scan replaces the list. A file dialog does not depend on it.
        for (action, stays_open) in [
            (StorageConfirmAction::RecycleDupExtras(0), false),
            (StorageConfirmAction::RecycleNode(1), true),
        ] {
            ctrl.state.confirm = confirm(action);
            ctrl.dup_tx
                .send(DupEvent::Completed(vec![group("other")]))
                .unwrap();
            ctrl.poll_events(&ctx);
            assert_eq!(ctrl.state.confirm.is_some(), stays_open, "{action:?}");
        }
    }

    #[test]
    fn delete_during_duplicate_scan_start_waits_and_never_copies_the_tree() {
        let mut tree = StorageTree {
            root_path: r"C:\Sample".into(),
            ..Default::default()
        };
        let root = tree.push_node(None, r"C:\Sample", true, 0, 0);
        let first = tree.push_node(Some(root), "a.bin", false, 10, 0);
        let second = tree.push_node(Some(root), "b.bin", false, 20, 0);
        tree.finalize();

        let ctx = egui::Context::default();
        let mut ctrl = StorageTabController::new();
        ctrl.state.tree = Some(Arc::new(tree));
        let original = Arc::as_ptr(ctrl.state.tree.as_ref().unwrap());
        let gen = ctrl.tree_gen;
        let deleted = |node_id| StorageWorkerEvent::DeleteCompleted {
            tree_gen: gen,
            node_id,
            permanent: true,
            result: Ok("Deleted.".into()),
        };

        // Stands in for the worker's reference while it lists candidates.
        let worker_ref = Arc::clone(ctrl.state.tree.as_ref().unwrap());
        ctrl.worker_tx.send(deleted(first)).unwrap();
        ctrl.poll_events(&ctx);
        assert_eq!(ctrl.tree_gen, gen);
        assert!(!ctrl.state.tree.as_ref().unwrap().nodes[first].is_removed());

        drop(worker_ref);
        ctrl.poll_events(&ctx);
        let tree = ctrl.state.tree.as_ref().unwrap();
        assert!(tree.nodes[first].is_removed());
        assert_eq!(tree.nodes[root].size, 20);
        assert_eq!(Arc::as_ptr(tree), original);
        assert_eq!(ctrl.tree_gen, gen.wrapping_add(1));

        // A result that carries an older generation is still ignored.
        ctrl.worker_tx.send(deleted(second)).unwrap();
        ctrl.poll_events(&ctx);
        assert!(!ctrl.state.tree.as_ref().unwrap().nodes[second].is_removed());
    }
}
