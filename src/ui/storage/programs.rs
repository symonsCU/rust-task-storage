use super::*;

impl StorageTabController {
    pub(super) fn ensure_programs_loaded(&mut self, ctx: &egui::Context) {
        if self.state.programs_loaded || self.state.programs_loading {
            return;
        }
        self.state.programs_loading = true;
        let ctx_clone = ctx.clone();
        let repaint: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx_clone.request_repaint());
        crate::storage::programs::spawn_load_programs(self.prog_tx.clone(), Some(repaint));
    }

    pub(super) fn render_programs_view(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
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
}
