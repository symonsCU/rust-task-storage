use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Ui};

// Architectural Slate — cross-platform, sharp (0px), monochrome-first design tokens.
// Color is earned only by genuine warning/error states or subtle active focus.
pub const BG_BASE: Color32 = Color32::from_rgb(14, 15, 17);
pub const BG_SURFACE: Color32 = Color32::from_rgb(21, 23, 26);
pub const BG_ELEVATED: Color32 = Color32::from_rgb(29, 32, 37);
pub const BG_HEADER: Color32 = Color32::from_rgb(17, 19, 22);

pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(36, 40, 46);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(62, 68, 78);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(232, 235, 240);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(142, 149, 161);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(98, 105, 118);

// Kept neutral so the UI has its own calm cross-platform identity.
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(220, 224, 230);
pub const ACCENT_SELECTION: Color32 = Color32::from_rgb(34, 38, 46);
pub const SERIES_NEUTRAL: Color32 = Color32::from_rgb(126, 134, 146);

// Semantic tones — muted, never neon. Only used when state warrants attention.
pub const STATUS_OK: Color32 = Color32::from_rgb(92, 154, 114);
pub const STATUS_WARN: Color32 = Color32::from_rgb(212, 160, 84);
pub const STATUS_ERR: Color32 = Color32::from_rgb(207, 107, 107);
pub const STATUS_ERR_BG: Color32 = Color32::from_rgb(64, 28, 28);

pub const FOLDER_TINT: Color32 = Color32::from_rgb(190, 174, 132);
pub const FILE_TINT: Color32 = Color32::from_rgb(142, 149, 161);

pub fn panel_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0, BORDER_HAIRLINE))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(12, 8))
}

/// Flat notice frame with a quiet 2px left-edge accent stripe (used for toasts/alerts).
pub fn notice_frame(accent: Color32) -> egui::Frame {
    let _ = accent;
    egui::Frame::NONE
        .fill(BG_SURFACE)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(12, 7))
}

/// Paints a sharp 2px vertical stripe along the left edge of a rect (for quiet alerts/notices).
pub fn paint_left_stripe(ui: &Ui, rect: egui::Rect, color: Color32) {
    ui.painter().line_segment(
        [rect.left_top(), rect.left_bottom()],
        Stroke::new(2.0, color),
    );
}

/// Flat underline toggle replacing rounded pill buttons across tabs, filters, and view modes.
pub fn ui_toggle(ui: &mut Ui, selected: bool, label: &str) -> egui::Response {
    let color = if selected {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };
    let text = if selected {
        RichText::new(label).color(color).strong()
    } else {
        RichText::new(label).color(color)
    };
    let resp = ui.add(egui::Button::new(text).frame(false));
    if selected {
        let y = resp.rect.bottom() + 2.0;
        ui.painter().line_segment(
            [
                egui::pos2(resp.rect.left() + 1.0, y),
                egui::pos2(resp.rect.right() - 1.0, y),
            ],
            Stroke::new(1.5, TEXT_PRIMARY),
        );
    } else if resp.hovered() {
        let y = resp.rect.bottom() + 2.0;
        ui.painter().line_segment(
            [
                egui::pos2(resp.rect.left() + 1.0, y),
                egui::pos2(resp.rect.right() - 1.0, y),
            ],
            Stroke::new(1.0, BORDER_STRONG),
        );
    }
    resp
}

/// Compact underline toggle used in secondary toolbars (filters, intervals).
pub fn ui_toggle_small(ui: &mut Ui, selected: bool, label: &str) -> egui::Response {
    let color = if selected {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };
    let text = if selected {
        RichText::new(label).size(12.0).color(color).strong()
    } else {
        RichText::new(label).size(12.0).color(color)
    };
    let resp = ui.add(egui::Button::new(text).frame(false));
    if selected {
        let y = resp.rect.bottom() + 1.0;
        ui.painter().line_segment(
            [
                egui::pos2(resp.rect.left() + 1.0, y),
                egui::pos2(resp.rect.right() - 1.0, y),
            ],
            Stroke::new(1.5, TEXT_PRIMARY),
        );
    }
    resp
}

pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_SURFACE;
    visuals.panel_fill = BG_BASE;
    visuals.faint_bg_color = BG_HEADER;
    visuals.extreme_bg_color = Color32::from_rgb(11, 12, 14);
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.hyperlink_color = TEXT_PRIMARY;

    visuals.window_corner_radius = CornerRadius::ZERO;
    visuals.menu_corner_radius = CornerRadius::ZERO;
    visuals.window_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
    visuals.window_shadow = egui::Shadow::NONE;
    visuals.popup_shadow = egui::Shadow::NONE;

    visuals.selection.bg_fill = ACCENT_SELECTION;
    visuals.selection.stroke = Stroke::new(1.0, BORDER_STRONG);

    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_SECONDARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::ZERO;

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::ZERO;

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(38, 42, 49);
    visuals.widgets.hovered.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::ZERO;

    visuals.widgets.active.bg_fill = ACCENT_SELECTION;
    visuals.widgets.active.weak_bg_fill = ACCENT_SELECTION;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::ZERO;

    visuals.widgets.open.bg_fill = BG_ELEVATED;
    visuals.widgets.open.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.open.corner_radius = CornerRadius::ZERO;

    visuals.striped = true;
    ctx.set_visuals(visuals);

    // Tight, disciplined spacing tokens.
    let mut style = (*ctx.global_style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 5.0);
    style.spacing.button_padding = egui::vec2(8.0, 3.0);
    style.spacing.window_margin = Margin::same(12);
    ctx.set_global_style(style);
}
