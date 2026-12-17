use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, Stroke, Vec2};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiIcon {
    Folder,
    File,
    ChevronRight,
    ChevronDown,
    Lock,
    Drive,
    Refresh,
    Search,
    Trash,
    App,
    Shield,
}

impl UiIcon {
    pub fn accessible_name(self) -> &'static str {
        match self {
            UiIcon::Folder => "Folder",
            UiIcon::File => "File",
            UiIcon::ChevronRight => "Expand",
            UiIcon::ChevronDown => "Collapse",
            UiIcon::Lock => "Locked",
            UiIcon::Drive => "Drive",
            UiIcon::Refresh => "Refresh",
            UiIcon::Search => "Search",
            UiIcon::Trash => "Delete",
            UiIcon::App => "Program",
            UiIcon::Shield => "Elevated",
        }
    }
}

/// Allocates a crisp `size x size` canvas and paints a DPI-independent vector icon.
pub fn draw_icon(ui: &mut egui::Ui, icon: UiIcon, color: Color32, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_small_icon(ui.painter(), rect, icon, color);
    }
    resp
}

pub fn paint_small_icon(painter: &egui::Painter, rect: Rect, icon: UiIcon, color: Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height()) * 0.36;
    let stroke = Stroke::new(1.4, color);

    match icon {
        UiIcon::ChevronRight => {
            painter.line_segment(
                [
                    Pos2::new(c.x - s * 0.4, c.y - s * 0.75),
                    Pos2::new(c.x + s * 0.45, c.y),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + s * 0.45, c.y),
                    Pos2::new(c.x - s * 0.4, c.y + s * 0.75),
                ],
                stroke,
            );
        }
        UiIcon::ChevronDown => {
            painter.line_segment(
                [
                    Pos2::new(c.x - s * 0.75, c.y - s * 0.4),
                    Pos2::new(c.x, c.y + s * 0.45),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x, c.y + s * 0.45),
                    Pos2::new(c.x + s * 0.75, c.y - s * 0.4),
                ],
                stroke,
            );
        }
        UiIcon::Folder => {
            let tab = Rect::from_min_max(
                Pos2::new(c.x - s * 1.0, c.y - s * 0.8),
                Pos2::new(c.x - s * 0.1, c.y - s * 0.3),
            );
            let body = Rect::from_min_max(
                Pos2::new(c.x - s * 1.0, c.y - s * 0.45),
                Pos2::new(c.x + s * 1.0, c.y + s * 0.8),
            );
            painter.rect_filled(tab, CornerRadius::same(1), color);
            painter.rect_filled(body, CornerRadius::same(2), color);
        }
        UiIcon::File => {
            let doc = Rect::from_min_max(
                Pos2::new(c.x - s * 0.7, c.y - s * 0.95),
                Pos2::new(c.x + s * 0.7, c.y + s * 0.95),
            );
            painter.rect_stroke(doc, CornerRadius::same(1), stroke, egui::StrokeKind::Inside);
            painter.line_segment(
                [
                    Pos2::new(c.x - s * 0.4, c.y - s * 0.2),
                    Pos2::new(c.x + s * 0.4, c.y - s * 0.2),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - s * 0.4, c.y + s * 0.25),
                    Pos2::new(c.x + s * 0.4, c.y + s * 0.25),
                ],
                stroke,
            );
        }
        UiIcon::Lock => {
            let body = Rect::from_min_max(
                Pos2::new(c.x - s * 0.7, c.y - s * 0.1),
                Pos2::new(c.x + s * 0.7, c.y + s * 0.9),
            );
            painter.rect_filled(body, CornerRadius::same(2), color);
            let shackle = Rect::from_min_max(
                Pos2::new(c.x - s * 0.42, c.y - s * 0.85),
                Pos2::new(c.x + s * 0.42, c.y - s * 0.05),
            );
            painter.rect_stroke(
                shackle,
                CornerRadius::same(3),
                stroke,
                egui::StrokeKind::Inside,
            );
        }
        UiIcon::Drive => {
            let box_r = Rect::from_min_max(
                Pos2::new(c.x - s * 0.95, c.y - s * 0.55),
                Pos2::new(c.x + s * 0.95, c.y + s * 0.55),
            );
            painter.rect_stroke(
                box_r,
                CornerRadius::same(2),
                stroke,
                egui::StrokeKind::Inside,
            );
            painter.circle_filled(Pos2::new(c.x + s * 0.5, c.y), 1.5, color);
        }
        UiIcon::Search => {
            let ring_c = Pos2::new(c.x - s * 0.2, c.y - s * 0.2);
            painter.circle_stroke(ring_c, s * 0.6, stroke);
            painter.line_segment(
                [
                    Pos2::new(ring_c.x + s * 0.42, ring_c.y + s * 0.42),
                    Pos2::new(c.x + s * 0.9, c.y + s * 0.9),
                ],
                stroke,
            );
        }
        UiIcon::Trash => {
            painter.line_segment(
                [
                    Pos2::new(c.x - s * 0.8, c.y - s * 0.55),
                    Pos2::new(c.x + s * 0.8, c.y - s * 0.55),
                ],
                stroke,
            );
            let bin = Rect::from_min_max(
                Pos2::new(c.x - s * 0.6, c.y - s * 0.45),
                Pos2::new(c.x + s * 0.6, c.y + s * 0.85),
            );
            painter.rect_stroke(bin, CornerRadius::same(1), stroke, egui::StrokeKind::Inside);
        }
        UiIcon::Shield => {
            let r = Rect::from_center_size(c, Vec2::new(s * 1.4, s * 1.7));
            painter.rect_stroke(r, CornerRadius::same(3), stroke, egui::StrokeKind::Inside);
        }
        UiIcon::Refresh => {
            painter.circle_stroke(c, s * 0.72, stroke);
        }
        UiIcon::App => {
            let r = Rect::from_center_size(c, Vec2::splat(s * 1.5));
            painter.rect_stroke(r, CornerRadius::same(2), stroke, egui::StrokeKind::Inside);
        }
    }
}
