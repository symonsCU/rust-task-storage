use eframe::egui::{self, Color32, CornerRadius, Margin, Stroke};

// Win11 Dark Graphite surface hierarchy (Sysinternals / WizTree-inspired neutral tones)
pub const BG_BASE: Color32 = Color32::from_rgb(20, 22, 26);
pub const BG_SURFACE: Color32 = Color32::from_rgb(28, 31, 38);
pub const BG_ELEVATED: Color32 = Color32::from_rgb(35, 39, 47);
pub const BG_HEADER: Color32 = Color32::from_rgb(24, 27, 33);

pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(45, 50, 61);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(66, 74, 90);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(235, 238, 244);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(174, 182, 196);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(122, 130, 145);

pub const ACCENT_BLUE: Color32 = Color32::from_rgb(96, 165, 250);
pub const ACCENT_SELECTION: Color32 = Color32::from_rgb(38, 79, 120);

pub const STATUS_OK: Color32 = Color32::from_rgb(74, 222, 128);
pub const STATUS_WARN: Color32 = Color32::from_rgb(251, 191, 36);
pub const STATUS_ERR: Color32 = Color32::from_rgb(248, 113, 113);

pub const FOLDER_TINT: Color32 = Color32::from_rgb(234, 197, 94);
pub const FILE_TINT: Color32 = Color32::from_rgb(165, 174, 190);

pub fn panel_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0, BORDER_HAIRLINE))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(10, 7))
}

pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_SURFACE;
    visuals.panel_fill = BG_BASE;
    visuals.faint_bg_color = BG_HEADER;
    visuals.extreme_bg_color = Color32::from_rgb(15, 17, 20);
    visuals.selection.bg_fill = ACCENT_SELECTION;
    visuals.selection.stroke = Stroke::new(1.0, ACCENT_BLUE);

    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_SECONDARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(3);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(3);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(46, 52, 63);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(3);

    visuals.widgets.active.bg_fill = ACCENT_SELECTION;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(3);

    ctx.set_visuals(visuals);
}
