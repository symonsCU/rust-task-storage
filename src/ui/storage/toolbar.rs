use super::*;

impl StorageTabController {
    pub(super) fn render_top_bar(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        is_elevated: bool,
    ) {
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

    pub(super) fn render_breadcrumbs(&mut self, ui: &mut egui::Ui) {
        let Some(tree) = &self.state.tree else {
            return;
        };
        let mut chain = Vec::new();
        let mut cur = Some(self.state.treemap_root);
        while let Some(nid) = cur {
            if let Some(n) = tree.nodes.get(nid) {
                chain.push((nid, tree.node_name(nid).to_owned()));
                cur = n.parent_id();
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

    pub(super) fn render_subview_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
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
                        if node.is_removed() {
                            None
                        } else {
                            Some((
                                sel,
                                tree.node_name(sel).to_owned(),
                                tree.full_path(sel),
                                node.size,
                                node.is_dir(),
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
}
