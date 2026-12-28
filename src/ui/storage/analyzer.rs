use super::*;

impl StorageTabController {
    pub(super) fn render_analyzer_views(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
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

    pub(super) fn render_tree_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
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
                        .parent_id()
                        .and_then(|p| tree.nodes.get(p))
                        .map(|p| p.size)
                        .unwrap_or(node.size)
                        .max(1);
                    let pct = (node.size as f64 / parent_size as f64).clamp(0.0, 1.0) as f32;
                    let node_name = tree.node_name(nid);

                    row.col(|ui| {
                        ui.add_space((depth as f32) * 14.0);
                        if node.is_dir() && node.has_children() {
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
                            if node.is_dir() {
                                UiIcon::Folder
                            } else {
                                UiIcon::File
                            },
                            if node.is_dir() {
                                theme::FOLDER_TINT
                            } else {
                                theme::FILE_TINT
                            },
                            12.0,
                        );

                        let name_color = if node.is_dir() {
                            theme::TEXT_PRIMARY
                        } else {
                            theme::TEXT_SECONDARY
                        };
                        let resp = ui.selectable_label(
                            is_selected,
                            RichText::new(node_name).color(name_color),
                        );
                        if resp.clicked() || resp.secondary_clicked() {
                            select_node = Some(nid);
                        }
                        if resp.double_clicked() && node.is_dir() {
                            drill_node = Some(nid);
                        }
                        resp.context_menu(|ui| {
                            if node.is_dir() && ui.button("Drill Down in Treemap").clicked() {
                                drill_node = Some(nid);
                                ui.close();
                            }
                            if ui.button("Check File Locks").clicked() {
                                lock_node = Some(tree.full_path(nid));
                                ui.close();
                            }
                            if ui.button("Open in Explorer").clicked() {
                                open_node = Some((tree.full_path(nid), node.is_dir()));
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
                                        node_name.to_owned(),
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
                                        node_name.to_owned(),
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

    pub(super) fn render_file_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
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
                !n.is_removed()
                    && ext_filter.is_none_or(|e| tree.node_ext_matches(nid, e))
                    && (query.is_empty()
                        || tree.node_name(nid).to_ascii_lowercase().contains(&query))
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
                        let resp = ui.selectable_label(is_selected, tree.node_name(nid));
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

    pub(super) fn render_extension_table(&mut self, ui: &mut egui::Ui) {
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
}
