use super::*;

impl StorageTabController {
    pub(super) fn render_treemap_section(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut pending_confirm: Option<(usize, String, PathBuf, u64, bool)> = None;
        let mut pending_lock: Option<PathBuf> = None;
        let mut pending_open: Option<(PathBuf, bool)> = None;
        let mut pending_copy: Option<String> = None;

        if let Some(tree) = &self.state.tree {
            ui.horizontal(|ui| {
                let can_up = tree
                    .nodes
                    .get(self.state.treemap_root)
                    .and_then(|n| n.parent_id())
                    .is_some();
                if ui.add_enabled(can_up, egui::Button::new("Up")).clicked() {
                    if let Some(p) = tree
                        .nodes
                        .get(self.state.treemap_root)
                        .and_then(|n| n.parent_id())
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
                            pending_open = Some((tree.full_path(nid), n.is_dir()));
                        }
                    }
                    TreemapAction::CopyPath(nid) => {
                        pending_copy = Some(tree.full_path(nid).to_string_lossy().into_owned());
                    }
                    TreemapAction::Recycle(nid) => {
                        if let Some(n) = tree.nodes.get(nid) {
                            pending_confirm = Some((
                                nid,
                                tree.node_name(nid).to_owned(),
                                tree.full_path(nid),
                                n.size,
                                false,
                            ));
                        }
                    }
                    TreemapAction::PermanentDelete(nid) => {
                        if let Some(n) = tree.nodes.get(nid) {
                            pending_confirm = Some((
                                nid,
                                tree.node_name(nid).to_owned(),
                                tree.full_path(nid),
                                n.size,
                                true,
                            ));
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
}
