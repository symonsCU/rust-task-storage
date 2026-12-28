use crate::storage::model::{ext_color_and_desc, StorageTree};
use eframe::egui::{self, Color32, Pos2, Rect, Sense, Stroke, Vec2};

#[derive(Clone, Debug)]
pub struct TreemapLeaf {
    pub node_id: usize,
    pub rect: Rect,
    pub color: Color32,
}

#[derive(Clone, Debug)]
pub struct TreemapCache {
    pub root_id: usize,
    pub canvas_size: Vec2,
    pub tree_gen: u64,
    pub leaves: Vec<TreemapLeaf>,
}

pub fn build_treemap_leaves(tree: &StorageTree, root_id: usize, bounds: Rect) -> Vec<TreemapLeaf> {
    let mut leaves = Vec::with_capacity(512);
    if bounds.width() < 2.0 || bounds.height() < 2.0 {
        return leaves;
    }
    layout_node(tree, root_id, bounds, 0, &mut leaves);
    leaves
}

fn layout_node(
    tree: &StorageTree,
    node_id: usize,
    bounds: Rect,
    depth: usize,
    out: &mut Vec<TreemapLeaf>,
) {
    if out.len() >= 4000 || bounds.width() < 3.0 || bounds.height() < 3.0 {
        return;
    }
    let Some(node) = tree.nodes.get(node_id) else {
        return;
    };
    if node.is_removed() || node.size == 0 {
        return;
    }

    if !node.is_dir() || !node.has_children() || depth >= 5 {
        let (rgb, _) = if node.is_dir() {
            ([71, 85, 105], "Folder")
        } else {
            let mut ext_buf = [0u8; 32];
            let raw = tree.node_ext_raw(node_id);
            let lower = if raw.len() <= ext_buf.len() {
                for (i, b) in raw.bytes().enumerate() {
                    ext_buf[i] = b.to_ascii_lowercase();
                }
                std::str::from_utf8(&ext_buf[..raw.len()]).unwrap_or("")
            } else {
                raw
            };
            ext_color_and_desc(lower)
        };
        out.push(TreemapLeaf {
            node_id,
            rect: bounds,
            color: Color32::from_rgb(rgb[0], rgb[1], rgb[2]),
        });
        return;
    }

    let items: Vec<(usize, u64)> = tree
        .children(node_id)
        .filter_map(|cid| {
            let c = tree.nodes.get(cid)?;
            if !c.is_removed() && c.size > 0 {
                Some((cid, c.size))
            } else {
                None
            }
        })
        .collect();

    if items.is_empty() {
        return;
    }

    let mut rects = Vec::with_capacity(items.len());
    squarify(&items, bounds, &mut rects);

    for (cid, child_rect) in rects {
        if child_rect.width() < 3.0 || child_rect.height() < 3.0 {
            continue;
        }
        let Some(c) = tree.nodes.get(cid) else {
            continue;
        };
        if c.is_dir()
            && c.has_children()
            && depth + 1 < 5
            && child_rect.width() >= 8.0
            && child_rect.height() >= 8.0
        {
            layout_node(tree, cid, child_rect, depth + 1, out);
        } else {
            let (rgb, _) = if c.is_dir() {
                ([90, 105, 130], "Folder")
            } else {
                let mut ext_buf = [0u8; 32];
                let raw = tree.node_ext_raw(cid);
                let lower = if raw.len() <= ext_buf.len() {
                    for (i, b) in raw.bytes().enumerate() {
                        ext_buf[i] = b.to_ascii_lowercase();
                    }
                    std::str::from_utf8(&ext_buf[..raw.len()]).unwrap_or("")
                } else {
                    raw
                };
                ext_color_and_desc(lower)
            };
            out.push(TreemapLeaf {
                node_id: cid,
                rect: child_rect,
                color: Color32::from_rgb(rgb[0], rgb[1], rgb[2]),
            });
        }
    }
}

/// Standard Bruls-Huizing-van Wijk squarified treemap layout.
pub fn squarify(items: &[(usize, u64)], bounds: Rect, out: &mut Vec<(usize, Rect)>) {
    let total: f64 = items.iter().map(|(_, s)| *s as f64).sum();
    if total <= 0.0 || bounds.width() <= 0.0 || bounds.height() <= 0.0 {
        return;
    }

    let total_area = (bounds.width() as f64) * (bounds.height() as f64);
    let mut scaled: Vec<(usize, f64)> = items
        .iter()
        .filter(|(_, s)| *s > 0)
        .map(|(id, s)| (*id, (*s as f64) / total * total_area))
        .collect();

    let mut rem = bounds;
    let mut row: Vec<(usize, f64)> = Vec::new();
    let mut idx = 0usize;

    while idx < scaled.len() {
        let w = rem.width().min(rem.height()) as f64;
        if w <= 0.5 {
            break;
        }
        let next = scaled[idx];
        if row.is_empty() {
            row.push(next);
            idx += 1;
            continue;
        }

        let cur_worst = worst_aspect(&row, w);
        row.push(next);
        let new_worst = worst_aspect(&row, w);
        if new_worst <= cur_worst {
            idx += 1;
        } else {
            row.pop();
            rem = layout_row(&row, rem, out);
            row.clear();
        }
    }

    if !row.is_empty() {
        let _ = layout_row(&row, rem, out);
    }
    let _ = &mut scaled;
}

fn worst_aspect(row: &[(usize, f64)], side: f64) -> f64 {
    let sum: f64 = row.iter().map(|(_, a)| *a).sum();
    if sum <= 0.0 || side <= 0.0 {
        return f64::INFINITY;
    }
    let side_sq = side * side;
    let sum_sq = sum * sum;
    let mut max_r = 0.0f64;
    for &(_, a) in row {
        if a <= 0.0 {
            continue;
        }
        let r1 = (side_sq * a) / sum_sq;
        let r2 = sum_sq / (side_sq * a);
        max_r = max_r.max(r1.max(r2));
    }
    max_r
}

fn layout_row(row: &[(usize, f64)], bounds: Rect, out: &mut Vec<(usize, Rect)>) -> Rect {
    let sum: f64 = row.iter().map(|(_, a)| *a).sum();
    if sum <= 0.0 {
        return bounds;
    }

    let horizontal = bounds.width() >= bounds.height();
    if horizontal {
        let row_w = ((sum / bounds.height() as f64) as f32).min(bounds.width());
        let mut y = bounds.top();
        for &(id, area) in row {
            let h = ((area / (row_w.max(0.01) as f64)) as f32).min(bounds.bottom() - y);
            let r = Rect::from_min_max(
                Pos2::new(bounds.left(), y),
                Pos2::new(bounds.left() + row_w, y + h),
            );
            out.push((id, r));
            y += h;
        }
        Rect::from_min_max(Pos2::new(bounds.left() + row_w, bounds.top()), bounds.max)
    } else {
        let row_h = ((sum / bounds.width() as f64) as f32).min(bounds.height());
        let mut x = bounds.left();
        for &(id, area) in row {
            let w = ((area / (row_h.max(0.01) as f64)) as f32).min(bounds.right() - x);
            let r = Rect::from_min_max(
                Pos2::new(x, bounds.top()),
                Pos2::new(x + w, bounds.top() + row_h),
            );
            out.push((id, r));
            x += w;
        }
        Rect::from_min_max(Pos2::new(bounds.left(), bounds.top() + row_h), bounds.max)
    }
}

pub enum TreemapAction {
    Select(usize),
    DrillDown(usize),
    CheckLocks(usize),
    OpenFolder(usize),
    CopyPath(usize),
    Recycle(usize),
    PermanentDelete(usize),
}

pub fn render_treemap(
    ui: &mut egui::Ui,
    tree: &StorageTree,
    treemap_root: usize,
    selected_node: Option<usize>,
    selected_ext: Option<&str>,
    cache: &mut Option<TreemapCache>,
    tree_gen: u64,
) -> Option<TreemapAction> {
    let avail = ui.available_size();
    let (rect, response) = ui.allocate_exact_size(
        Vec2::new(avail.x.max(100.0), avail.y.max(120.0)),
        Sense::click(),
    );

    let needs_rebuild = match cache {
        Some(c) => {
            c.root_id != treemap_root
                || c.tree_gen != tree_gen
                || (c.canvas_size - rect.size()).length_sq() > 4.0
        }
        None => true,
    };
    if needs_rebuild {
        let leaves = build_treemap_leaves(tree, treemap_root, rect);
        *cache = Some(TreemapCache {
            root_id: treemap_root,
            canvas_size: rect.size(),
            tree_gen,
            leaves,
        });
    }

    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 2.0, Color32::from_rgb(14, 16, 21));

    let leaves = &cache.as_ref().expect("cache populated").leaves;
    let mut hovered_leaf: Option<&TreemapLeaf> = None;
    let hover_pos = response.hover_pos();

    for leaf in leaves {
        let dimmed = selected_ext.is_some_and(|ext| !tree.node_ext_matches(leaf.node_id, ext));
        let fill = if dimmed {
            Color32::from_rgb(leaf.color.r() / 3, leaf.color.g() / 3, leaf.color.b() / 3)
        } else {
            leaf.color
        };

        painter.rect_filled(leaf.rect, 0.0, fill);

        // Cushion bevel highlight (top/left) & shadow (bottom/right)
        if leaf.rect.width() >= 4.0 && leaf.rect.height() >= 4.0 {
            let hi = Color32::from_rgba_unmultiplied(255, 255, 255, if dimmed { 18 } else { 52 });
            let lo = Color32::from_rgba_unmultiplied(0, 0, 0, 120);
            painter.line_segment(
                [leaf.rect.left_top(), leaf.rect.right_top()],
                Stroke::new(1.0, hi),
            );
            painter.line_segment(
                [leaf.rect.left_top(), leaf.rect.left_bottom()],
                Stroke::new(1.0, hi),
            );
            painter.line_segment(
                [leaf.rect.left_bottom(), leaf.rect.right_bottom()],
                Stroke::new(1.0, lo),
            );
            painter.line_segment(
                [leaf.rect.right_top(), leaf.rect.right_bottom()],
                Stroke::new(1.0, lo),
            );
        }

        if let Some(pos) = hover_pos {
            if leaf.rect.contains(pos) {
                hovered_leaf = Some(leaf);
            }
        }
    }

    // Highlight selected node
    if let Some(sel) = selected_node {
        for leaf in leaves {
            if leaf.node_id == sel {
                painter.rect_stroke(
                    leaf.rect.shrink(0.5),
                    0.0,
                    Stroke::new(2.0, Color32::WHITE),
                    egui::StrokeKind::Inside,
                );
            }
        }
    }

    let mut action = None;
    if let Some(leaf) = hovered_leaf {
        if let Some(node) = tree.nodes.get(leaf.node_id) {
            let parent_size = node
                .parent_id()
                .and_then(|p| tree.nodes.get(p))
                .map(|p| p.size)
                .unwrap_or(node.size)
                .max(1);
            let pct = node.size as f64 / parent_size as f64 * 100.0;
            let full_path = tree.full_path(leaf.node_id);
            let leaf_name = tree.node_name(leaf.node_id);

            response.clone().on_hover_ui(|ui| {
                ui.label(egui::RichText::new(leaf_name).strong());
                ui.label(
                    egui::RichText::new(full_path.to_string_lossy().as_ref())
                        .small()
                        .color(Color32::from_rgb(160, 170, 185)),
                );
                ui.label(format!(
                    "{} ({pct:.1}% of parent)",
                    super::cards::format_bytes(node.size)
                ));
            });

            if response.double_clicked() && node.is_dir() {
                action = Some(TreemapAction::DrillDown(leaf.node_id));
            } else if response.clicked() || response.secondary_clicked() {
                action = Some(TreemapAction::Select(leaf.node_id));
            }
        }
    }

    if let Some(sel) = selected_node {
        if let Some(node) = tree.nodes.get(sel) {
            if !node.is_removed() {
                let sel_name = tree.node_name(sel);
                response.context_menu(|ui| {
                    ui.label(egui::RichText::new(sel_name).strong());
                    ui.separator();
                    if node.is_dir() && ui.button("Drill Down in Treemap").clicked() {
                        action = Some(TreemapAction::DrillDown(sel));
                        ui.close();
                    }
                    if ui.button("Check File Locks").clicked() {
                        action = Some(TreemapAction::CheckLocks(sel));
                        ui.close();
                    }
                    if ui.button("Open in Explorer").clicked() {
                        action = Some(TreemapAction::OpenFolder(sel));
                        ui.close();
                    }
                    if ui.button("Copy Path").clicked() {
                        action = Some(TreemapAction::CopyPath(sel));
                        ui.close();
                    }
                    if sel != 0 {
                        ui.separator();
                        if ui.button("Move to Recycle Bin...").clicked() {
                            action = Some(TreemapAction::Recycle(sel));
                            ui.close();
                        }
                        if ui
                            .button(
                                egui::RichText::new("Delete Permanently...")
                                    .color(crate::ui::theme::STATUS_ERR),
                            )
                            .clicked()
                        {
                            action = Some(TreemapAction::PermanentDelete(sel));
                            ui.close();
                        }
                    }
                });
            }
        }
    }

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn squarify_partitions_bounds_without_overflow() {
        let bounds = Rect::from_min_max(Pos2::new(0.0, 0.0), Pos2::new(400.0, 200.0));
        let items = vec![(1, 500), (2, 300), (3, 150), (4, 50)];
        let mut out = Vec::new();
        squarify(&items, bounds, &mut out);
        assert_eq!(out.len(), 4);
        for (_, r) in &out {
            assert!(r.width() > 0.0 && r.height() > 0.0);
            assert!(r.left() >= bounds.left() - 0.1 && r.right() <= bounds.right() + 0.1);
            assert!(r.top() >= bounds.top() - 0.1 && r.bottom() <= bounds.bottom() + 0.1);
        }
    }
}
