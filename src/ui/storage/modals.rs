use super::*;

impl StorageTabController {
    pub(super) fn queue_confirm_delete(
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

    pub(super) fn render_confirm_modal(&mut self, ctx: &egui::Context) {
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
                        let is_dir = tree.nodes.get(nid).is_some_and(|n| n.is_dir());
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
                            crate::storage::duplicates::spawn_recycle_batch(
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
                        crate::storage::programs::spawn_uninstall(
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
