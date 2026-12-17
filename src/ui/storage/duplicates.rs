use super::*;

impl StorageTabController {
    pub(super) fn start_dup_scan(&mut self, ctx: &egui::Context) {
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
        crate::storage::duplicates::spawn_find_duplicates(
            tree,
            self.dup_options,
            self.dup_tx.clone(),
            cancel,
            Some(repaint),
        );
    }

    pub(super) fn render_duplicates_view(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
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
}
