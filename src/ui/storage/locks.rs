use super::*;

impl StorageTabController {
    pub(super) fn trigger_lock_check(&mut self, path: PathBuf, ctx: &egui::Context) {
        self.lock_checking = true;
        self.lock_target = Some(path.to_string_lossy().into_owned());
        self.lock_results = None;
        let ctx_clone = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_clone.request_repaint());
        crate::storage::locks::spawn_check_locks(path, self.worker_tx.clone(), Some(repaint));
    }

    pub(super) fn render_lock_inspector_pane(&mut self, ui: &mut egui::Ui) {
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
}
