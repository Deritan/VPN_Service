use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle,
    Visuals,
};
use std::path::{Path, PathBuf};

// Базовые фоны (Omarchy Mechanoonna)
pub const BG_MAIN: Color32 = Color32::from_rgb(0x1c, 0x1b, 0x19);
pub const BG_SURFACE: Color32 = Color32::from_rgb(0x24, 0x22, 0x1f);
pub const BG_EXTREME: Color32 = Color32::from_rgb(0x16, 0x15, 0x13);
pub const BG_WIDGET: Color32 = Color32::from_rgb(0x2a, 0x27, 0x23);
pub const BG_HOVER: Color32 = Color32::from_rgb(0x34, 0x30, 0x2b);
pub const BG_ACTIVE: Color32 = Color32::from_rgb(0x3d, 0x37, 0x2e);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(0x46, 0x41, 0x3b);

// Текст
pub const FG_PRIMARY: Color32 = Color32::from_rgb(0xf0, 0xe4, 0xc5);
pub const FG_MUTED: Color32 = Color32::from_rgb(0xa8, 0x99, 0x84);
#[allow(dead_code)]
pub const FG_DIM: Color32 = Color32::from_rgb(0x90, 0x8d, 0x88);

// Семантические цвета
pub const ACCENT: Color32 = Color32::from_rgb(0xd4, 0xbd, 0x99);
pub const ACCENT_BRIGHT: Color32 = Color32::from_rgb(0xe7, 0xc0, 0x7c);
pub const STATUS_OK: Color32 = Color32::from_rgb(0xc2, 0xa5, 0x71);
#[allow(dead_code)]
pub const STATUS_OK_MUTED: Color32 = Color32::from_rgb(0xa8, 0x99, 0x84);
pub const WARNING: Color32 = Color32::from_rgb(0xf7, 0xdf, 0x97);
#[allow(dead_code)]
pub const WARNING_SOFT: Color32 = Color32::from_rgb(0xeb, 0xdb, 0xb2);
pub const ERROR: Color32 = Color32::from_rgb(0xc5, 0x56, 0x4a);
pub const ERROR_BRIGHT: Color32 = Color32::from_rgb(0xd9, 0x4e, 0x38);

// Фоны баннеров
pub const BANNER_ERROR_BG: Color32 = Color32::from_rgb(0x2d, 0x1b, 0x19);
pub const BANNER_WARNING_BG: Color32 = Color32::from_rgb(0x2b, 0x24, 0x16);
pub const BANNER_SUCCESS_BG: Color32 = Color32::from_rgb(0x27, 0x24, 0x19);

const RADIUS: CornerRadius = CornerRadius::same(2);

pub fn apply(ctx: &egui::Context) {
    ctx.set_fonts(build_fonts());
    ctx.set_theme(egui::Theme::Dark);

    let mut style = (*ctx.style_of(egui::Theme::Dark)).clone();
    style.text_styles = [
        (TextStyle::Heading, FontId::new(19.0, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(15.5, FontFamily::Proportional)),
        (TextStyle::Button, FontId::new(15.0, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(14.0, FontFamily::Monospace)),
        (TextStyle::Small, FontId::new(13.0, FontFamily::Proportional)),
    ]
    .into();

    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.handle_min_length = 24.0;

    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.weak_text_color = Some(FG_MUTED);
    visuals.panel_fill = BG_MAIN;
    visuals.window_fill = BG_SURFACE;
    visuals.faint_bg_color = BG_SURFACE;
    visuals.extreme_bg_color = BG_EXTREME;
    visuals.warn_fg_color = WARNING;
    visuals.error_fg_color = ERROR_BRIGHT;
    visuals.hyperlink_color = ACCENT_BRIGHT;

    visuals.window_corner_radius = RADIUS;
    visuals.menu_corner_radius = RADIUS;
    visuals.window_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.window_shadow = egui::epaint::Shadow::NONE;
    visuals.popup_shadow = egui::epaint::Shadow::NONE;

    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = Stroke::new(1.0, BG_MAIN);

    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, FG_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = RADIUS;

    visuals.widgets.inactive.bg_fill = BG_WIDGET;
    visuals.widgets.inactive.weak_bg_fill = BG_WIDGET;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, FG_PRIMARY);
    visuals.widgets.inactive.corner_radius = RADIUS;

    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, FG_PRIMARY);
    visuals.widgets.hovered.corner_radius = RADIUS;
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = BG_ACTIVE;
    visuals.widgets.active.weak_bg_fill = BG_ACTIVE;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, FG_PRIMARY);
    visuals.widgets.active.corner_radius = RADIUS;
    visuals.widgets.active.expansion = 0.0;

    visuals.widgets.open.bg_fill = BG_ACTIVE;
    visuals.widgets.open.weak_bg_fill = BG_ACTIVE;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, FG_PRIMARY);
    visuals.widgets.open.corner_radius = RADIUS;

    style.visuals = visuals;
    ctx.set_style_of(egui::Theme::Dark, style);
}

fn build_fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let exe_fonts_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("fonts")));

    let mut proportional_candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = &exe_fonts_dir {
        proportional_candidates.push(dir.join("IBMPlexSans-Regular.ttf"));
        proportional_candidates.push(dir.join("Inter-Regular.ttf"));
    }
    proportional_candidates.push(PathBuf::from(r"C:\Windows\Fonts\segoeui.ttf"));

    if let Some(bytes) = load_first_existing(&proportional_candidates) {
        fonts
            .font_data
            .insert("ui_proportional".to_owned(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "ui_proportional".to_owned());
    }

    let mut mono_candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = &exe_fonts_dir {
        mono_candidates.push(dir.join("JetBrainsMono-Regular.ttf"));
    }
    mono_candidates.push(PathBuf::from(r"C:\Windows\Fonts\consola.ttf"));

    if let Some(bytes) = load_first_existing(&mono_candidates) {
        fonts
            .font_data
            .insert("ui_monospace".to_owned(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "ui_monospace".to_owned());
    }

    fonts
}

fn load_first_existing(paths: &[PathBuf]) -> Option<Vec<u8>> {
    for path in paths {
        if Path::new(path).is_file()
            && let Ok(bytes) = std::fs::read(path)
        {
            return Some(bytes);
        }
    }
    None
}
