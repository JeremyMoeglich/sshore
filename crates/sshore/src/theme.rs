//! sshore's look: colors, the embedded font, and the few widgets the window is built from,
//! drawn directly instead of with egui's stock buttons and lists.

use egui::{
    Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Label, Layout, Margin, Rect, Response, RichText,
    Sense, Shadow, Stroke, TextEdit, TextStyle, Theme, Ui, Vec2, epaint::text::FontTweak, epaint::text::VariationCoords, vec2,
};

use crate::icons::Icon;

pub struct Palette {
    /// The details pane.
    pub background: Color32,
    /// The sidebar and the header above it.
    pub sidebar: Color32,
    /// Cards, dialogs, menus, notifications.
    pub surface: Color32,
    pub input: Color32,
    pub border: Color32,
    pub hover: Color32,
    pub selected: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub faint: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub on_accent: Color32,
    pub danger: Color32,
    /// Something that does not apply as written.
    pub warning: Color32,
}

const DARK: Palette = Palette {
    background: Color32::from_rgb(0x1b, 0x1c, 0x1f),
    sidebar: Color32::from_rgb(0x15, 0x16, 0x18),
    surface: Color32::from_rgb(0x22, 0x23, 0x27),
    input: Color32::from_rgb(0x12, 0x13, 0x15),
    border: Color32::from_rgb(0x2e, 0x30, 0x35),
    hover: Color32::from_rgb(0x25, 0x27, 0x2b),
    selected: Color32::from_rgb(0x2c, 0x2f, 0x36),
    text: Color32::from_rgb(0xe8, 0xe9, 0xec),
    muted: Color32::from_rgb(0x9a, 0x9d, 0xa6),
    faint: Color32::from_rgb(0x6a, 0x6d, 0x76),
    accent: Color32::from_rgb(0x3d, 0x7b, 0xf2),
    accent_hover: Color32::from_rgb(0x55, 0x8c, 0xf5),
    on_accent: Color32::WHITE,
    danger: Color32::from_rgb(0xf2, 0x6d, 0x6d),
    warning: Color32::from_rgb(0xe3, 0xb3, 0x4f),
};

const LIGHT: Palette = Palette {
    background: Color32::from_rgb(0xff, 0xff, 0xff),
    sidebar: Color32::from_rgb(0xf5, 0xf5, 0xf7),
    surface: Color32::from_rgb(0xfa, 0xfa, 0xfb),
    input: Color32::from_rgb(0xff, 0xff, 0xff),
    border: Color32::from_rgb(0xe0, 0xe1, 0xe5),
    hover: Color32::from_rgb(0xea, 0xeb, 0xee),
    selected: Color32::from_rgb(0xe0, 0xe6, 0xf3),
    text: Color32::from_rgb(0x1d, 0x1e, 0x22),
    muted: Color32::from_rgb(0x62, 0x65, 0x6e),
    faint: Color32::from_rgb(0x9a, 0x9d, 0xa5),
    accent: Color32::from_rgb(0x2f, 0x6b, 0xe6),
    accent_hover: Color32::from_rgb(0x1f, 0x5a, 0xd4),
    on_accent: Color32::WHITE,
    danger: Color32::from_rgb(0xd0, 0x3b, 0x3b),
    warning: Color32::from_rgb(0xa3, 0x66, 0x00),
};

pub fn palette(ui: &Ui) -> &'static Palette {
    if ui.visuals().dark_mode { &DARK } else { &LIGHT }
}

pub const RADIUS: u8 = 6;
pub const CONTROL_HEIGHT: f32 = 32.0;

/// Adwaita Sans (an Inter derivative), subset to Latin, Greek and Cyrillic; one variable font
/// for both weights.
const FONT: &[u8] = include_bytes!("../assets/AdwaitaSans.ttf");

fn medium_family() -> FontFamily {
    FontFamily::Name("medium".into())
}

pub fn medium(size: f32) -> FontId {
    FontId::new(size, medium_family())
}

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::empty();
    let weight = |weight: f32| FontTweak { coords: VariationCoords::new([("wght", weight)]), ..FontTweak::default() };
    fonts.font_data.insert("regular".into(), FontData::from_static(FONT).tweak(weight(400.0)).into());
    fonts.font_data.insert("medium".into(), FontData::from_static(FONT).tweak(weight(560.0)).into());
    fonts.families.insert(FontFamily::Proportional, vec!["regular".into()]);
    fonts.families.insert(FontFamily::Monospace, vec!["regular".into()]);
    fonts.families.insert(medium_family(), vec!["medium".into()]);
    ctx.set_fonts(fonts);
    ctx.set_style_of(Theme::Dark, style(&DARK, egui::Visuals::dark()));
    ctx.set_style_of(Theme::Light, style(&LIGHT, egui::Visuals::light()));
}

fn style(palette: &Palette, mut visuals: egui::Visuals) -> egui::Style {
    let text_styles = [
        (TextStyle::Small, FontId::proportional(12.0)),
        (TextStyle::Body, FontId::proportional(14.0)),
        (TextStyle::Monospace, FontId::monospace(13.0)),
        (TextStyle::Button, medium(14.0)),
        (TextStyle::Heading, medium(18.0)),
    ]
    .into();
    let mut style = egui::Style { text_styles, ..egui::Style::default() };
    let spacing = &mut style.spacing;
    spacing.item_spacing = vec2(8.0, 8.0);
    spacing.button_padding = vec2(12.0, 6.0);
    spacing.interact_size = vec2(40.0, CONTROL_HEIGHT);
    spacing.combo_height = 320.0;
    spacing.menu_margin = Margin::same(6);
    spacing.window_margin = Margin::same(20);

    let radius = CornerRadius::same(RADIUS);
    let border = Stroke::new(1.0, palette.border);
    let widget = |fill: Color32, stroke: Stroke, text: Color32| egui::style::WidgetVisuals {
        bg_fill: fill,
        weak_bg_fill: fill,
        bg_stroke: stroke,
        corner_radius: radius,
        fg_stroke: Stroke::new(1.0, text),
        expansion: 0.0,
    };
    visuals.widgets.noninteractive = widget(palette.background, border, palette.text);
    visuals.widgets.inactive = widget(palette.input, border, palette.text);
    visuals.widgets.hovered = widget(palette.hover, Stroke::new(1.0, palette.faint), palette.text);
    visuals.widgets.active = widget(palette.selected, Stroke::new(1.0, palette.accent), palette.text);
    visuals.widgets.open = widget(palette.selected, border, palette.text);
    visuals.selection.bg_fill = palette.accent.gamma_multiply(0.35);
    visuals.selection.stroke = Stroke::new(1.0, palette.accent);
    visuals.text_cursor.stroke = Stroke::new(1.5, palette.text);
    // also the placeholder text of inputs
    visuals.weak_text_color = Some(palette.faint);
    visuals.hyperlink_color = palette.accent;
    visuals.error_fg_color = palette.danger;
    visuals.extreme_bg_color = palette.input;
    visuals.text_edit_bg_color = Some(palette.input);
    visuals.faint_bg_color = palette.surface;
    visuals.panel_fill = palette.background;
    visuals.window_fill = palette.surface;
    visuals.window_stroke = border;
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);
    let shadow = Shadow { offset: [0, 8], blur: 24, spread: 0, color: Color32::from_black_alpha(if visuals.dark_mode { 110 } else { 40 }) };
    visuals.window_shadow = shadow;
    visuals.popup_shadow = shadow;
    style.visuals = visuals;
    style
}

/// A square button showing only `icon`, highlighted under the pointer.
pub fn icon_button(ui: &mut Ui, icon: Icon, tip: &str) -> Response {
    icon_button_turned(ui, icon, tip, 0.0)
}

/// An icon button whose icon is turned by `angle` (radians), for a short spin as feedback.
pub fn icon_button_turned(ui: &mut Ui, icon: Icon, tip: &str, angle: f32) -> Response {
    let size = Vec2::splat(28.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    paint_icon_button(ui, rect, &response, icon, false, angle);
    response.on_hover_text(tip)
}

/// The look of an icon button in `rect`; `quiet` draws it fainter until hovered.
pub fn paint_icon_button(ui: &Ui, rect: Rect, response: &Response, icon: Icon, quiet: bool, angle: f32) {
    let palette = palette(ui);
    let painter = ui.painter();
    if response.hovered() || response.has_focus() {
        let fill = if response.is_pointer_button_down_on() { palette.selected } else { palette.hover };
        painter.rect_filled(rect, RADIUS, fill);
    }
    if response.has_focus() {
        painter.rect_stroke(rect, RADIUS, Stroke::new(1.0, palette.accent), egui::StrokeKind::Inside);
    }
    let color = if response.hovered() {
        palette.text
    } else if quiet {
        palette.faint
    } else {
        palette.muted
    };
    icon.paint_turned(painter, Rect::from_center_size(rect.center(), Vec2::splat(16.0)), color, angle);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Primary,
    Secondary,
    /// Confirms something that cannot be undone here.
    Danger,
}

/// A text button, optionally with a leading icon.
pub fn button(ui: &mut Ui, kind: Kind, icon: Option<Icon>, label: &str) -> Response {
    button_enabled(ui, true, kind, icon, label)
}

pub fn button_enabled(ui: &mut Ui, enabled: bool, kind: Kind, icon: Option<Icon>, label: &str) -> Response {
    let palette = palette(ui);
    let text_color = match kind {
        Kind::Primary | Kind::Danger => palette.on_accent,
        Kind::Secondary => palette.text,
    };
    let galley = ui.painter().layout_no_wrap(label.to_string(), medium(14.0), text_color);
    let icon_width = if icon.is_some() { 16.0 + 7.0 } else { 0.0 };
    let width = 14.0 * 2.0 + icon_width + galley.size().x;
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(vec2(width, CONTROL_HEIGHT), sense);
    let hovered = enabled && response.hovered();
    let (fill, stroke) = match kind {
        Kind::Primary => (if hovered { palette.accent_hover } else { palette.accent }, Stroke::NONE),
        Kind::Secondary => (if hovered { palette.hover } else { palette.surface }, Stroke::new(1.0, palette.border)),
        Kind::Danger => (if hovered { palette.danger.gamma_multiply(0.85) } else { palette.danger }, Stroke::NONE),
    };
    let painter = ui.painter().with_clip_rect(ui.clip_rect());
    let opacity = if enabled { 1.0 } else { 0.5 };
    painter.rect(rect, RADIUS, fill.gamma_multiply(opacity), stroke, egui::StrokeKind::Inside);
    if response.has_focus() {
        painter.rect_stroke(rect.expand(2.0), RADIUS + 2, Stroke::new(1.5, palette.accent), egui::StrokeKind::Inside);
    }
    let mut x = rect.left() + 14.0;
    if let Some(icon) = icon {
        icon.paint(&painter, Rect::from_center_size(egui::pos2(x + 8.0, rect.center().y), Vec2::splat(16.0)), text_color.gamma_multiply(opacity));
        x += icon_width;
    }
    let text_pos = egui::pos2(x, rect.center().y - galley.size().y / 2.0);
    painter.galley(text_pos, galley, text_color.gamma_multiply(opacity));
    response
}

/// A single-line text field `CONTROL_HEIGHT` tall, optionally with an icon inside on the left.
pub fn text_input(ui: &mut Ui, text: &mut String, hint: &str, icon: Option<Icon>, width: f32) -> egui::Response {
    let hint = RichText::new(hint).color(palette(ui).faint);
    text_edit(ui, TextEdit::singleline(text).hint_text(hint), icon, width)
}

pub fn text_edit(ui: &mut Ui, edit: TextEdit<'_>, icon: Option<Icon>, width: f32) -> Response {
    text_edit_with(ui, edit, icon, None, width).0
}

/// A text field with an optional icon inside on the left and a button inside on the right;
/// returns the field's response and whether the button was clicked.
pub fn text_edit_with(ui: &mut Ui, edit: TextEdit<'_>, icon: Option<Icon>, action: Option<(Icon, &str)>, width: f32) -> (Response, bool) {
    let left = if icon.is_some() { 32 } else { 10 };
    let right = if action.is_some() { 38 } else { 10 };
    let edit = edit.margin(Margin { left, right, top: 7, bottom: 7 }).min_size(vec2(width, CONTROL_HEIGHT)).desired_width(width);
    let response = ui.add(edit);
    let palette = palette(ui);
    if let Some(icon) = icon {
        let center = egui::pos2(response.rect.left() + 17.0, response.rect.center().y);
        icon.paint(ui.painter(), Rect::from_center_size(center, Vec2::splat(15.0)), palette.faint);
    }
    let clicked = action.is_some_and(|(icon, tip)| {
        let rect = Rect::from_center_size(egui::pos2(response.rect.right() - 18.0, response.rect.center().y), Vec2::splat(26.0));
        let button = ui.interact(rect, response.id.with("action"), Sense::CLICK).on_hover_text(tip);
        paint_icon_button(ui, rect, &button, icon, true, 0.0);
        button.clicked()
    });
    (response, clicked)
}

/// A sidebar entry: icon, text, and an action button shown while the pointer is on the entry
/// or it is selected. Returns the entry's response and whether the action was clicked.
pub struct ListRow<'a> {
    pub selected: bool,
    pub icon: Icon,
    pub text: &'a str,
    pub font: FontId,
    pub text_color: Color32,
    pub indent: f32,
    pub action: (Icon, &'a str),
}

impl ListRow<'_> {
    pub fn show(self, ui: &mut Ui) -> (Response, bool) {
        let palette = palette(ui);
        // not focusable: the list is navigated with the arrow keys, not Tab
        let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::CLICK);
        let action_rect = Rect::from_center_size(egui::pos2(rect.right() - 16.0, rect.center().y), Vec2::splat(24.0));
        let action = ui.interact(action_rect, response.id.with("action"), Sense::CLICK).on_hover_text(self.action.1);
        let hovered = response.hovered() || action.hovered();
        let painter = ui.painter();
        if self.selected {
            painter.rect_filled(rect, RADIUS, palette.selected);
        } else if hovered {
            painter.rect_filled(rect, RADIUS, palette.hover);
        }
        let icon_rect = Rect::from_center_size(egui::pos2(rect.left() + 10.0 + self.indent + 8.0, rect.center().y), Vec2::splat(15.0));
        let icon_color = if self.selected { palette.muted } else { palette.faint };
        self.icon.paint(painter, icon_rect, icon_color);
        let text_left = icon_rect.right() + 9.0;
        let text_right = if hovered || self.selected { action_rect.left() - 4.0 } else { rect.right() - 8.0 };
        let galley = elided(ui, self.text, self.font, self.text_color, text_right - text_left);
        painter.galley(egui::pos2(text_left, rect.center().y - galley.size().y / 2.0), galley, self.text_color);
        if hovered || self.selected {
            paint_icon_button(ui, action_rect, &action, self.action.0, !action.hovered(), 0.0);
        }
        (response, action.clicked())
    }
}

/// `text` on one line, cut with an ellipsis to fit `width`.
fn elided(ui: &Ui, text: &str, font: FontId, color: Color32, width: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(0.0));
    ui.painter().layout_job(job)
}

/// A bordered box grouping related rows.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let palette = palette(ui);
    Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0, palette.border))
        .corner_radius(8)
        .inner_margin(Margin::symmetric(16, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// A small heading above a card.
pub fn section(ui: &mut Ui, title: &str) {
    ui.add_space(14.0);
    ui.label(RichText::new(title).font(medium(13.0)).color(palette(ui).muted));
    ui.add_space(2.0);
}

/// Key/value rows, separated by lines, inside a card.
pub fn properties(ui: &mut Ui, items: &[(impl AsRef<str>, String)]) {
    let items: Vec<Property> = items.iter().map(|(key, value)| Property::new(key.as_ref(), value.clone())).collect();
    property_rows(ui, &items);
}

/// A row of [`property_rows`]: a key and one or more lines of value.
pub struct Property {
    pub key: String,
    /// The key can be clicked (something to go to).
    pub key_link: bool,
    pub lines: Vec<ValueLine>,
}

impl Property {
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self { key: key.into(), key_link: false, lines: vec![ValueLine { text: value.into(), muted: false, source: None, link: false }] }
    }
}

/// One line of a value, with where it comes from at the right.
pub struct ValueLine {
    pub text: String,
    /// Secondary, e.g. a value that applies only under a condition.
    pub muted: bool,
    pub source: Option<String>,
    /// The source can be clicked (a line to go to).
    pub link: bool,
}

/// Key/value rows, separated by lines, inside a card. Returns the row whose key (`None`) or line
/// source (`Some(line)`) was clicked.
pub fn property_rows(ui: &mut Ui, items: &[Property]) -> Option<(usize, Option<usize>)> {
    const KEY_WIDTH: f32 = 140.0;
    let palette = palette(ui);
    let mut clicked = None;
    card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for (index, item) in items.iter().enumerate() {
            if index > 0 {
                let y = ui.cursor().top();
                ui.painter().hline(ui.max_rect().x_range(), y, Stroke::new(1.0, palette.border));
            }
            ui.add_space(9.0);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                ui.allocate_ui_with_layout(vec2(KEY_WIDTH, 18.0), Layout::left_to_right(Align::Min), |ui| {
                    ui.set_min_width(KEY_WIDTH);
                    ui.set_max_width(KEY_WIDTH);
                    if item.key_link {
                        let key = ui.add(Label::new(RichText::new(&item.key).color(palette.text)).truncate().sense(Sense::click()));
                        if key.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            clicked = Some((index, None));
                        }
                    } else {
                        ui.label(RichText::new(&item.key).color(palette.muted));
                    }
                });
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    for (number, line) in item.lines.iter().enumerate() {
                        if value_line(ui, line) {
                            clicked = Some((index, Some(number)));
                        }
                    }
                });
            });
            ui.add_space(9.0);
        }
    });
    clicked
}

/// Draws `line`; returns whether its source was clicked.
fn value_line(ui: &mut Ui, line: &ValueLine) -> bool {
    let palette = palette(ui);
    let source = line.source.as_ref().map(|source| ui.painter().layout_no_wrap(source.clone(), FontId::proportional(12.0), Color32::PLACEHOLDER));
    let gap = if source.is_some() { 12.0 } else { 0.0 };
    let width = (ui.available_width() - source.as_ref().map_or(0.0, |galley| galley.size().x) - gap).max(40.0);
    let mut clicked = false;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(width);
            let color = if line.muted { palette.muted } else { palette.text };
            ui.add(Label::new(RichText::new(&line.text).color(color)).wrap());
        });
        if let Some(galley) = source {
            // the smaller text sits on the same baseline as the value
            let size = galley.size() + vec2(0.0, 2.0);
            let (rect, response) = ui.allocate_exact_size(size, if line.link { Sense::click() } else { Sense::hover() });
            let color = if line.link && response.hovered() { palette.muted } else { palette.faint };
            ui.painter().galley(rect.min + vec2(0.0, 2.0), galley, color);
            if line.link {
                clicked = response.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Show where this is").clicked();
            }
        }
    });
    clicked
}

/// A labelled row of a form card: the label on the left, `add`'s inputs on the right. Rows after
/// the first are separated by a line.
pub fn form_row<R>(ui: &mut Ui, first: bool, label: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    const KEY_WIDTH: f32 = 140.0;
    let palette = palette(ui);
    if !first {
        let y = ui.cursor().top();
        ui.painter().hline(ui.max_rect().x_range(), y, Stroke::new(1.0, palette.border));
    }
    ui.add_space(8.0);
    let inner = ui
        .horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            ui.allocate_ui_with_layout(vec2(KEY_WIDTH, CONTROL_HEIGHT), Layout::left_to_right(Align::Center), |ui| {
                ui.set_min_width(KEY_WIDTH);
                ui.label(RichText::new(label).color(palette.muted));
            });
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                add(ui)
            })
            .inner
        })
        .inner;
    ui.add_space(8.0);
    inner
}

/// A small line of text under an input.
pub fn note(ui: &mut Ui, text: &str, color: Color32) {
    ui.add(Label::new(RichText::new(text).size(12.0).color(color)).wrap());
}

/// Buttons joined into one control, the one for `value` selected.
pub fn segmented<T: Copy + PartialEq>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let palette = palette(ui);
    let mut changed = false;
    let galleys: Vec<_> =
        options.iter().map(|(_, label)| ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(13.5), Color32::PLACEHOLDER)).collect();
    let widths: Vec<f32> = galleys.iter().map(|galley| galley.size().x + 24.0).collect();
    let (rect, _) = ui.allocate_exact_size(vec2(widths.iter().sum::<f32>() + 4.0, CONTROL_HEIGHT), Sense::hover());
    ui.painter().rect(rect, RADIUS, palette.input, Stroke::new(1.0, palette.border), egui::StrokeKind::Inside);
    let mut x = rect.left() + 2.0;
    for (((option, label), galley), width) in options.iter().zip(galleys).zip(widths) {
        let button = Rect::from_min_size(egui::pos2(x, rect.top() + 2.0), vec2(width, rect.height() - 4.0));
        let response = ui.interact(button, ui.make_persistent_id(("segment", *label)), Sense::click());
        let selected = *value == *option;
        if selected {
            ui.painter().rect_filled(button, RADIUS - 2, palette.selected);
        } else if response.hovered() {
            ui.painter().rect_filled(button, RADIUS - 2, palette.hover);
        }
        let color = if selected { palette.text } else { palette.muted };
        ui.painter().galley(button.center() - galley.size() / 2.0, galley, color);
        if response.clicked() && !selected {
            *value = *option;
            changed = true;
        }
        x += width;
    }
    changed
}

/// The frame of dialogs.
pub fn dialog_frame(ctx: &egui::Context) -> Frame {
    let style = ctx.style_of(ctx.theme());
    Frame::new()
        .fill(style.visuals.window_fill)
        .stroke(style.visuals.window_stroke)
        .corner_radius(12)
        .inner_margin(Margin::same(22))
        .shadow(style.visuals.window_shadow)
}

/// A dialog's title with a close button; returns whether the close button was clicked.
pub fn dialog_title(ui: &mut Ui, title: &str) -> bool {
    let closed = ui
        .horizontal(|ui| {
            ui.label(RichText::new(title).font(medium(17.0)).color(palette(ui).text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| icon_button(ui, Icon::Close, "Close").clicked()).inner
        })
        .inner;
    ui.add_space(10.0);
    closed
}

/// A labelled input with its description below.
pub fn field(ui: &mut Ui, label: &str, description: &str, add: impl FnOnce(&mut Ui)) {
    let palette = palette(ui);
    ui.label(RichText::new(label).font(medium(13.0)).color(palette.text));
    ui.add_space(-2.0);
    add(ui);
    if !description.is_empty() {
        ui.add_space(-2.0);
        ui.label(RichText::new(description).size(12.0).color(palette.muted));
    }
    ui.add_space(6.0);
}

/// Buttons laid out from the right, as at the bottom of a dialog.
pub fn footer<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.add_space(6.0);
    let size = vec2(ui.available_width(), CONTROL_HEIGHT);
    ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), add).inner
}
