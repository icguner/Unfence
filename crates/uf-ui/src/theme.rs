//! The panel's look, taken from the logo: navy ground, fence slats with a
//! slanted top and the orange arrow that passes them. Light and dark follow
//! the system; fonts and icons are Windows' own. Also the few widgets the
//! pages share.

use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::epaint::text::VariationCoords;
use eframe::egui::{
    self, Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, FontTweak,
    Layout, Margin, Mesh, Painter, Pos2, Rect, Response, RichText, Sense, Shape, Stroke,
    StrokeKind, TextStyle, Theme, ThemePreference, Ui, UiBuilder, Vec2, pos2, vec2,
};

#[derive(Clone, Copy)]
pub struct Palette {
    pub ground: Color32,
    pub surface: Color32,
    pub raised: Color32,
    pub line: Color32,
    pub slat: Color32,
    pub text: Color32,
    pub soft: Color32,
    /// Switches and segments that are on, and what is drawn on them.
    pub on: Color32,
    pub on_text: Color32,
    /// Outlines of controls, and switches that are off.
    pub off: Color32,
    pub field: Color32,
    pub red: Color32,
    dark: bool,
}

pub const ACCENT: Color32 = Color32::from_rgb(0xFF, 0x4F, 0x0A);
/// Text on the accent; white would be too faint there.
pub const ON_ACCENT: Color32 = Color32::from_rgb(0x12, 0x14, 0x1D);
/// Text on a slat, which is dark in both themes.
pub const ON_SLAT: Color32 = Color32::from_rgb(0xF1, 0xF3, 0xF8);

const LIGHT: Palette = Palette {
    ground: Color32::from_rgb(0xEE, 0xF0, 0xF6),
    surface: Color32::WHITE,
    raised: Color32::from_rgb(0xDD, 0xE1, 0xEC),
    line: Color32::from_rgb(0xD3, 0xD8, 0xE5),
    slat: Color32::from_rgb(0x1B, 0x1F, 0x2E),
    text: Color32::from_rgb(0x1B, 0x1F, 0x2E),
    soft: Color32::from_rgb(0x55, 0x5C, 0x73),
    on: Color32::from_rgb(0x1B, 0x1F, 0x2E),
    on_text: Color32::WHITE,
    off: Color32::from_rgb(0x7A, 0x81, 0x97),
    field: Color32::WHITE,
    red: Color32::from_rgb(0xB4, 0x23, 0x18),
    dark: false,
};

const DARK: Palette = Palette {
    ground: Color32::from_rgb(0x12, 0x14, 0x1D),
    surface: Color32::from_rgb(0x1B, 0x1F, 0x2E),
    raised: Color32::from_rgb(0x27, 0x2C, 0x3F),
    line: Color32::from_rgb(0x2E, 0x34, 0x49),
    slat: Color32::from_rgb(0x3A, 0x41, 0x60),
    text: Color32::from_rgb(0xF1, 0xF3, 0xF8),
    soft: Color32::from_rgb(0xA6, 0xAC, 0xBF),
    on: Color32::from_rgb(0xF1, 0xF3, 0xF8),
    on_text: Color32::from_rgb(0x1B, 0x1F, 0x2E),
    off: Color32::from_rgb(0x7C, 0x83, 0x9B),
    field: Color32::from_rgb(0x0D, 0x0F, 0x16),
    red: Color32::from_rgb(0xFF, 0x8A, 0x7A),
    dark: true,
};

pub fn palette(ui: &Ui) -> Palette {
    if ui.visuals().dark_mode { DARK } else { LIGHT }
}

/// Segoe Fluent Icons code points (Windows 11; empty when the font is absent).
pub mod icon {
    pub const HOME: &str = "\u{E80F}";
    pub const APPS: &str = "\u{E71D}";
    pub const DOCUMENT: &str = "\u{E8A5}";
    pub const REMOVE: &str = "\u{E711}"; // Cancel
    pub const BLOCKED: &str = "\u{E733}";
    pub const GLOBE: &str = "\u{E774}";
    pub const LINK: &str = "\u{E71B}";
}

pub const SIDEBAR_WIDTH: f32 = 212.0;
pub const CONTENT_MAX_WIDTH: f32 = 1100.0;
pub const WINDOW_SIZE: Vec2 = vec2(1180.0, 800.0);

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn icons(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("icons".into()))
}

/// Loads Windows' UI fonts (falling back to egui's) and the light/dark styles.
pub fn install(ctx: &egui::Context) {
    let fonts_dir = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("Fonts"))
        .unwrap_or_else(|| PathBuf::from("C:\\Windows\\Fonts"));
    let mut fonts = FontDefinitions::default();
    let defaults = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let mut load = |name: &str, files: &[&str]| -> bool {
        for file in files {
            if let Ok(bytes) = std::fs::read(fonts_dir.join(file)) {
                let mut data = FontData::from_owned(bytes);
                if name == "ui-semibold" && *file == VARIABLE_FONT {
                    data = data.tweak(FontTweak {
                        coords: VariationCoords::new([(b"wght", 600.0), (b"opsz", 36.0)]),
                        ..FontTweak::default()
                    });
                }
                fonts.font_data.insert(name.into(), Arc::new(data));
                return true;
            }
        }
        false
    };
    let regular = load("ui", &[VARIABLE_FONT, "segoeui.ttf"]);
    let bold = load(
        "ui-semibold",
        &[VARIABLE_FONT, "seguisb.ttf", "segoeuib.ttf"],
    );
    let mono = load("mono", &["consola.ttf", "CascadiaMono.ttf"]);
    let glyphs = load("fluent", &["SegoeIcons.ttf", "segmdl2.ttf"]);

    let with = |first: Option<&str>| -> Vec<String> {
        first
            .map(String::from)
            .into_iter()
            .chain(defaults.iter().cloned())
            .collect()
    };
    fonts
        .families
        .insert(FontFamily::Proportional, with(regular.then_some("ui")));
    fonts.families.insert(
        FontFamily::Name("semibold".into()),
        with(bold.then_some("ui-semibold").or(regular.then_some("ui"))),
    );
    fonts.families.insert(
        FontFamily::Name("icons".into()),
        with(glyphs.then_some("fluent")),
    );
    if mono {
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "mono".into());
    }
    ctx.set_fonts(fonts);

    ctx.set_theme(ThemePreference::System);
    ctx.set_style_of(Theme::Light, style(&LIGHT));
    ctx.set_style_of(Theme::Dark, style(&DARK));
}

const VARIABLE_FONT: &str = "SegUIVar.ttf";

fn style(p: &Palette) -> egui::Style {
    let mut style = egui::Style {
        text_styles: [
            (TextStyle::Small, FontId::proportional(13.0)),
            (TextStyle::Body, FontId::proportional(15.0)),
            (TextStyle::Button, FontId::proportional(15.0)),
            (TextStyle::Heading, semibold(28.0)),
            (TextStyle::Monospace, FontId::monospace(14.0)),
        ]
        .into(),
        ..Default::default()
    };
    style.spacing.item_spacing = vec2(10.0, 8.0);
    style.spacing.button_padding = vec2(16.0, 8.0);
    style.spacing.interact_size.y = 38.0;

    let mut visuals = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = p.ground;
    visuals.window_fill = p.surface;
    visuals.extreme_bg_color = p.field;
    visuals.faint_bg_color = p.surface;
    visuals.override_text_color = Some(p.text);
    visuals.weak_text_color = Some(p.soft);
    visuals.hyperlink_color = p.text;
    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.35);
    // Also the outline of a focused text field.
    visuals.selection.stroke = Stroke::new(1.5, ACCENT);
    // Buttons and fields: an outline on the page's own ground.
    for (widget, fill) in [
        (&mut visuals.widgets.inactive, Color32::TRANSPARENT),
        (&mut visuals.widgets.hovered, p.raised),
        (&mut visuals.widgets.active, p.line),
        (&mut visuals.widgets.open, p.raised),
    ] {
        widget.corner_radius = CornerRadius::same(6);
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.bg_stroke = Stroke::new(1.0, p.off);
        widget.fg_stroke = Stroke::new(1.0, p.text);
        widget.expansion = 0.0;
    }
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.line);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    style.visuals = visuals;
    style
}

// ---- layout ----------------------------------------------------------------

/// Adds widgets inside `rect`, which the caller has already made room for.
pub fn at<R>(ui: &mut Ui, rect: Rect, layout: Layout, add: impl FnOnce(&mut Ui) -> R) -> R {
    add(&mut ui.new_child(UiBuilder::new().max_rect(rect).layout(layout)))
}

/// Columns side by side, as wide as their `weights` say.
pub fn split(ui: &mut Ui, gap: f32, weights: &[f32], add: impl FnOnce(&mut [Ui])) {
    let top = ui.cursor().min;
    let room = ui.available_width() - gap * (weights.len() as f32 - 1.0);
    let sum: f32 = weights.iter().sum();
    let mut left = top.x;
    let mut columns: Vec<Ui> = Vec::with_capacity(weights.len());
    for weight in weights {
        let width = room * weight / sum;
        let rect = Rect::from_min_size(pos2(left, top.y), vec2(width, f32::INFINITY));
        let mut column = ui.new_child(
            UiBuilder::new()
                .max_rect(rect)
                .layout(Layout::top_down(Align::LEFT)),
        );
        column.set_width(width);
        columns.push(column);
        left += width + gap;
    }
    add(&mut columns);
    let height = columns
        .iter()
        .map(|c| c.min_size().y)
        .fold(0.0_f32, f32::max);
    ui.advance_cursor_after_rect(Rect::from_min_size(top, vec2(ui.available_width(), height)));
}

/// One line: `right` at the right edge, `left` in the room before it.
pub fn bar(ui: &mut Ui, height: f32, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui)) {
    let rect = Rect::from_min_size(ui.cursor().min, vec2(ui.available_width(), height));
    let mut end = ui.new_child(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::right_to_left(Align::Center)),
    );
    right(&mut end);
    let mut before = rect;
    before.max.x = (end.min_rect().left() - 12.0).max(rect.left());
    at(ui, before, Layout::left_to_right(Align::Center), left);
    ui.advance_cursor_after_rect(rect);
}

/// A `bar` with a hairline above it: one entry of a list.
pub fn list_row(ui: &mut Ui, height: f32, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui)) {
    hairline(ui);
    bar(ui, height, left, right);
    join_next(ui);
}

/// Takes back the spacing after a list entry: the next one follows at once.
fn join_next(ui: &mut Ui) {
    ui.add_space(-ui.spacing().item_spacing.y);
}

fn hairline(ui: &Ui) {
    let top = ui.cursor().min;
    let line = Stroke::new(1.0, palette(ui).line);
    ui.painter()
        .hline(top.x..=top.x + ui.available_width(), top.y, line);
}

/// A flat block that carries a page's picture or its controls.
pub fn surface<R>(ui: &mut Ui, margin: Margin, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(palette(ui).surface)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(margin)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

// ---- text ------------------------------------------------------------------

pub fn page_header(ui: &mut Ui, title: &str, subtitle: &str, right: impl FnOnce(&mut Ui)) {
    let rect = Rect::from_min_size(ui.cursor().min, vec2(ui.available_width(), 68.0));
    let mut end = ui.new_child(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::right_to_left(Align::Center)),
    );
    right(&mut end);
    let mut before = rect;
    before.max.x = (end.min_rect().left() - 24.0).max(rect.left() + 200.0);
    let used = at(ui, before, Layout::top_down(Align::LEFT), |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.label(RichText::new(title).font(semibold(34.0)));
        soft(ui, subtitle);
        ui.min_rect()
    });
    ui.advance_cursor_after_rect(rect.union(used));
    ui.add_space(12.0);
}

pub fn section_title(ui: &mut Ui, title: &str, right: impl FnOnce(&mut Ui)) {
    bar(
        ui,
        40.0,
        |ui| {
            ui.label(RichText::new(title).font(semibold(18.0)));
        },
        right,
    );
}

pub fn soft(ui: &mut Ui, text: impl Into<String>) {
    let color = palette(ui).soft;
    ui.label(RichText::new(text.into()).color(color));
}

// ---- controls --------------------------------------------------------------

/// Buttons with their own colours lose egui's focus outline; this is theirs.
pub fn with_ring(ui: &Ui, response: Response) -> Response {
    focus_ring(ui, &response, response.rect);
    response
}

fn focus_ring(ui: &Ui, response: &Response, rect: Rect) {
    if response.has_focus() {
        let ring = Stroke::new(2.0, ACCENT);
        ui.painter()
            .rect_stroke(rect.expand(3.0), 8.0, ring, StrokeKind::Outside);
    }
}

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let channel = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(
        channel(a.r(), b.r()),
        channel(a.g(), b.g()),
        channel(a.b(), b.b()),
    )
}

/// A square switch; announced to screen readers as a labelled switch.
pub fn switch(ui: &mut Ui, on: &mut bool, label: &str) -> Response {
    let p = palette(ui);
    let (rect, mut response) = ui.allocate_exact_size(vec2(46.0, 26.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let enabled = ui.is_enabled();
    let state = *on;
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Switch, enabled, state, label));
    let t = ui.ctx().animate_bool_responsive(response.id, *on);
    if ui.is_rect_visible(rect) {
        ui.painter().rect(
            rect,
            7.0,
            p.on.gamma_multiply(t),
            Stroke::new(2.0, mix(p.off, p.on, t)),
            StrokeKind::Inside,
        );
        let x = egui::lerp((rect.left() + 13.0)..=(rect.right() - 13.0), t);
        let knob = Rect::from_center_size(pos2(x, rect.center().y), Vec2::splat(16.0));
        ui.painter()
            .rect_filled(knob, 4.0, mix(p.off, p.on_text, t));
        focus_ring(ui, &response, rect);
    }
    response
}

pub fn primary_button(ui: &mut Ui, text: &str) -> Response {
    let button = egui::Button::new(RichText::new(text).color(ON_ACCENT).font(semibold(15.0)))
        .fill(ACCENT)
        .stroke(Stroke::NONE)
        .min_size(vec2(0.0, 42.0));
    let response = ui.add(button);
    with_ring(ui, response)
}

pub fn button(ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Button::new(text).min_size(vec2(0.0, 42.0)))
}

/// An underlined text button, for the small actions at the end of a line.
pub fn link(ui: &mut Ui, text: &str) -> Response {
    let color = palette(ui).soft;
    let button = egui::Button::new(RichText::new(text).size(14.0).color(color).underline())
        .frame(false)
        .min_size(vec2(0.0, 32.0));
    let response = ui.add(button);
    with_ring(ui, response)
}

/// A sidebar entry: icon + label, filled when selected.
pub fn nav_item(ui: &mut Ui, glyph: &str, label: &str, selected: bool) -> Response {
    let p = palette(ui);
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 44.0), Sense::click());
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Tab, true, selected, label));
    if ui.is_rect_visible(rect) {
        let fill = if selected {
            p.raised
        } else if response.hovered() {
            p.surface
        } else {
            Color32::TRANSPARENT
        };
        ui.painter().rect_filled(rect, 6.0, fill);
        ui.painter().text(
            rect.left_center() + vec2(12.0, 0.0),
            egui::Align2::LEFT_CENTER,
            glyph,
            icons(18.0),
            if selected { ACCENT } else { p.soft },
        );
        ui.painter().text(
            rect.left_center() + vec2(44.0, 0.0),
            egui::Align2::LEFT_CENTER,
            label,
            FontId::proportional(15.0),
            if selected { p.text } else { p.soft },
        );
        focus_ring(ui, &response, rect.shrink(3.0));
    }
    response
}

/// Title, description and a switch, with a hairline above.
pub fn feature_row(ui: &mut Ui, on: &mut bool, title: &str, description: &str) {
    hairline(ui);
    let top = ui.cursor().min;
    let width = ui.available_width();
    let text = Rect::from_min_size(top + vec2(0.0, 11.0), vec2(width - 70.0, f32::INFINITY));
    let bottom = at(ui, text, Layout::top_down(Align::LEFT), |ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.label(RichText::new(title).size(16.0));
        let color = palette(ui).soft;
        ui.label(RichText::new(description).size(14.0).color(color));
        ui.min_rect().bottom() + 11.0
    });
    let row = Rect::from_min_max(top, pos2(top.x + width, bottom));
    at(ui, row, Layout::right_to_left(Align::Center), |ui| {
        switch(ui, on, title);
    });
    ui.advance_cursor_after_rect(row);
    join_next(ui);
}

/// A segmented control; returns true when the choice changed.
pub fn segmented(ui: &mut Ui, selected: &mut usize, labels: &[&str]) -> bool {
    let p = palette(ui);
    // Measured first: inside a right-aligned line it must not take the rest.
    let font = TextStyle::Button.resolve(ui.style());
    let width: f32 = labels
        .iter()
        .map(|label| {
            let text = (*label).to_owned();
            let galley = ui.painter().layout_no_wrap(text, font.clone(), p.text);
            galley.size().x.ceil() + 2.0 * ui.spacing().button_padding.x + 4.0
        })
        .sum();
    let (rect, _) = ui.allocate_exact_size(vec2(width + 4.0, 42.0), Sense::hover());
    ui.painter().rect_filled(rect, 8.0, p.surface);
    let mut changed = false;
    let inner = rect.shrink(4.0);
    at(ui, inner, Layout::left_to_right(Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for (index, label) in labels.iter().enumerate() {
            let active = *selected == index;
            let text = RichText::new(*label).color(if active { p.on_text } else { p.soft });
            let button = egui::Button::new(text)
                .fill(if active { p.on } else { Color32::TRANSPARENT })
                .stroke(Stroke::NONE)
                .min_size(vec2(0.0, 34.0))
                .wrap_mode(egui::TextWrapMode::Extend)
                .selected(active);
            let response = ui.add(button);
            if with_ring(ui, response).clicked() && !active {
                *selected = index;
                changed = true;
            }
        }
    });
    changed
}

/// One choice drawn as a fence slat; the chosen one is orange. `column` is
/// what can be clicked, `slat` the part that is drawn.
pub fn slat_choice(ui: &Ui, column: Rect, slat: Rect, selected: bool, label: &str) -> Response {
    let p = palette(ui);
    let response = ui.interact(column, ui.scope_id().with(label), Sense::click());
    let enabled = ui.is_enabled();
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::RadioButton, enabled, selected, label)
    });
    let color = match (selected && enabled, response.hovered()) {
        (true, _) => ACCENT,
        (false, true) => mix(p.slat, p.off, 0.35),
        (false, false) => p.slat,
    };
    draw_slat(ui.painter(), slat, slat.width() * 0.09 + 5.0, color);
    focus_ring(ui, &response, column);
    response
}

pub fn text_field(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> Response {
    ui.add(
        egui::TextEdit::singleline(value)
            // Its place shifts as names are added above; the focus must stay.
            .id_salt(hint)
            .hint_text(hint)
            .desired_width(width)
            .margin(Margin::symmetric(12, 11)),
    )
}

/// The field under a list of names: Enter or "Ekle" adds what was typed.
pub fn add_field(ui: &mut Ui, items: &mut Vec<String>, draft: &mut String, hint: &str) {
    let mut field = None;
    let mut clicked = false;
    bar(
        ui,
        42.0,
        |ui| field = Some(text_field(ui, draft, hint, ui.available_width())),
        |ui| clicked = button(ui, "Ekle").clicked(),
    );
    let Some(field) = field else { return };
    let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    let value = draft.trim().to_string();
    if (clicked || entered) && !value.is_empty() {
        if !items.contains(&value) {
            items.push(value);
        }
        draft.clear();
        if entered {
            field.request_focus();
        }
    }
}

/// Names as tags with a cross; returns the one whose cross was clicked.
pub fn tags(ui: &mut Ui, items: &[String]) -> Option<usize> {
    let p = palette(ui);
    let mut remove = None;
    if items.is_empty() {
        return remove;
    }
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
        for (index, item) in items.iter().enumerate() {
            let galley =
                ui.painter()
                    .layout_no_wrap(item.clone(), FontId::proportional(15.0), p.text);
            let size = vec2(galley.size().x + 52.0, 40.0);
            let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
            response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, item));
            ui.painter().rect_filled(rect, 6.0, p.raised);
            let text = pos2(rect.left() + 14.0, rect.center().y - galley.size().y / 2.0);
            ui.painter().galley(text, galley, p.text);
            let mut cross = rect;
            cross.min.x = rect.right() - 36.0;
            let button = ui.interact(cross, response.id.with("remove"), Sense::click());
            let label = format!("{item} iznini kaldır");
            button.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &label));
            let color = if button.hovered() { p.text } else { p.soft };
            ui.painter().text(
                cross.center(),
                egui::Align2::CENTER_CENTER,
                icon::REMOVE,
                icons(11.0),
                color,
            );
            focus_ring(ui, &button, cross.shrink(5.0));
            if button.clicked() {
                remove = Some(index);
            }
        }
    });
    remove
}

// ---- the logo's shapes -----------------------------------------------------

/// The arrow in the logo's 128-unit box: both edges of its shaft from tail to
/// head (cubic curves), then the head. The logo's file draws the same points.
const SHAFT_TOP: [[f32; 2]; 4] = [[2.0, 71.0], [34.0, 61.0], [34.0, 36.0], [83.0, 29.0]];
const SHAFT_BOTTOM: [[f32; 2]; 4] = [[2.0, 71.0], [44.0, 76.0], [50.0, 46.0], [88.0, 47.0]];
const HEAD: [[f32; 2]; 5] = [
    [83.0, 29.0],
    [78.0, 14.0],
    [123.0, 28.0],
    [92.0, 64.0],
    [88.0, 47.0],
];
/// The logo's bars, straight where the file curves by less than a pixel.
const BARS: [[[f32; 2]; 4]; 5] = [
    [[12.0, 64.0], [12.0, 33.0], [31.0, 23.0], [31.0, 48.0]],
    [[40.0, 39.0], [40.0, 18.0], [59.0, 8.0], [59.0, 28.0]],
    [[12.0, 86.0], [12.0, 80.0], [31.0, 75.0], [31.0, 96.0]],
    [[40.0, 101.0], [40.0, 71.0], [59.0, 60.0], [59.0, 111.0]],
    [[69.0, 106.0], [69.0, 56.0], [88.0, 53.0], [88.0, 96.0]],
];

fn curve(c: &[[f32; 2]; 4], t: f32) -> [f32; 2] {
    let u = 1.0 - t;
    let weights = [u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t];
    [0, 1].map(|axis| (0..4).map(|i| weights[i] * c[i][axis]).sum())
}

/// `place` maps the logo's units to the screen. `halo` keeps that many points
/// around the arrow clear, as the gaps in the logo do.
fn draw_arrow(painter: &Painter, place: impl Fn([f32; 2]) -> Pos2, halo: Option<(f32, Color32)>) {
    const STEPS: usize = 32;
    let edge = |c| -> Vec<Pos2> {
        (0..=STEPS)
            .map(|i| place(curve(c, i as f32 / STEPS as f32)))
            .collect()
    };
    let (top, bottom) = (edge(&SHAFT_TOP), edge(&SHAFT_BOTTOM));
    let head = HEAD.map(&place);
    let mut outline = top.clone();
    outline.extend(&head[1..]);
    outline.extend(bottom[1..STEPS].iter().rev());
    if let Some((width, color)) = halo {
        painter.add(Shape::closed_line(
            outline.clone(),
            Stroke::new(2.0 * width, color),
        ));
        for corner in head {
            painter.circle_filled(corner, width, color);
        }
    }
    let mut mesh = Mesh::default();
    for point in top.iter().chain(&bottom).chain(&head) {
        mesh.colored_vertex(*point, ACCENT);
    }
    let below = STEPS as u32 + 1;
    for i in 0..STEPS as u32 {
        mesh.add_triangle(i, i + 1, below + i);
        mesh.add_triangle(below + i, i + 1, below + i + 1);
    }
    let tip = 2 * below;
    for i in 1..4 {
        mesh.add_triangle(tip, tip + i, tip + i + 1);
    }
    painter.add(mesh);
    // A mesh has hard edges; a thin line in the same colour smooths them.
    painter.add(Shape::closed_line(outline, Stroke::new(0.8, ACCENT)));
}

pub fn draw_slat(painter: &Painter, rect: Rect, slant: f32, color: Color32) {
    painter.add(Shape::convex_polygon(
        vec![
            rect.left_top() + vec2(0.0, slant),
            rect.right_top(),
            rect.right_bottom(),
            rect.left_bottom(),
        ],
        color,
        Stroke::NONE,
    ));
}

/// The logo, for the side bar.
pub fn logo(ui: &mut Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let scale = size / 128.0;
    let place = |[x, y]: [f32; 2]| rect.min + vec2(x + 2.0, y + 4.0) * scale;
    let color = palette(ui).text;
    for bar in BARS {
        let points = bar.map(place).to_vec();
        ui.painter()
            .add(Shape::convex_polygon(points, color, Stroke::NONE));
    }
    draw_arrow(ui.painter(), place, None);
}

/// The state as a picture: an open fence the arrow passes, or a closed one.
pub fn fence(ui: &Ui, rect: Rect, open: bool) {
    let p = palette(ui);
    let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    // The whole arrow must fit in a narrow window too; the fence stands on the edge.
    let scale = (rect.height() / 272.0).min(rect.width() / 560.0);
    let place = |x: f32, y: f32| rect.right_bottom() - vec2(x, 272.0 - y) * scale;
    let step = if open { 70.0 } else { 53.0 };
    let mut x = 4.0;
    while place(x, 0.0).x > rect.left() {
        let slat = Rect::from_min_max(place(x + 48.0, 58.0), place(x, 300.0));
        draw_slat(&painter, slat, 26.0 * scale, p.slat);
        x += step;
    }
    if open {
        draw_arrow(
            &painter,
            |[x, y]| place(554.0 - 3.9 * x, 3.9 * y - 38.0),
            Some((13.0 * scale, p.surface)),
        );
    }
}
