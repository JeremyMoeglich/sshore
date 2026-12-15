//! sshore's look: colors, the embedded font, and the few widgets the window is built from,
//! drawn directly instead of with egui's stock buttons and lists.

use egui::{
    Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Label, Layout, Margin, Rect, Response, RichText, Sense, Shadow, Stroke,
    TextEdit, TextStyle, Theme, Ui, Vec2, epaint::text::FontTweak, epaint::text::VariationCoords, vec2,
};

use crate::icons::Icon;

pub struct Palette {
    pub lilac: Color32,
    pub toolbar: Color32,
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

pub const DARK: Palette = Palette {
    background: Color32::from_rgb(0x18, 0x1a, 0x28),
    sidebar: Color32::from_rgb(0x11, 0x13, 0x20),
    toolbar: Color32::from_rgb(0x16, 0x18, 0x25),
    surface: Color32::from_rgb(0x20, 0x22, 0x34),
    input: Color32::from_rgb(0x12, 0x14, 0x20),
    border: Color32::from_rgb(0x36, 0x39, 0x4d),
    hover: Color32::from_rgb(0x29, 0x2c, 0x40),
    selected: Color32::from_rgb(0x35, 0x32, 0x57),
    text: Color32::from_rgb(0xf6, 0xf5, 0xfc),
    muted: Color32::from_rgb(0xc2, 0xc6, 0xd9),
    faint: Color32::from_rgb(0x9d, 0xa2, 0xbc),
    accent: Color32::from_rgb(0xff, 0xad, 0x84),
    accent_hover: Color32::from_rgb(0xff, 0xbe, 0x9d),
    on_accent: Color32::from_rgb(0x30, 0x17, 0x25),
    danger: Color32::from_rgb(0xff, 0x85, 0x8a),
    warning: Color32::from_rgb(0xff, 0xd0, 0x8c),
    lilac: Color32::from_rgb(0xbb, 0xaf, 0xff),
};

pub const RADIUS: u8 = 7;
pub const CONTROL_HEIGHT: f32 = 34.0;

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
    fonts.font_data.insert("Hack".into(), FontData::from_static(epaint_default_fonts::HACK_REGULAR).into());
    let weight = |weight: f32| FontTweak { coords: VariationCoords::new([("wght", weight)]), ..FontTweak::default() };
    fonts.font_data.insert("regular".into(), FontData::from_static(FONT).tweak(weight(400.0)).into());
    fonts.font_data.insert("medium".into(), FontData::from_static(FONT).tweak(weight(610.0)).into());
    fonts.families.insert(FontFamily::Proportional, vec!["regular".into()]);
    fonts.families.insert(FontFamily::Monospace, vec!["Hack".into(), "regular".into()]);
    fonts.families.insert(medium_family(), vec!["medium".into()]);
    ctx.set_fonts(fonts);
    ctx.set_style_of(Theme::Dark, style());
    ctx.set_theme(Theme::Dark);
}

fn style() -> egui::Style {
    let mut visuals = egui::Visuals::dark();
    let palette = &DARK;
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
    visuals.widgets.active = widget(palette.selected, Stroke::new(1.0, palette.lilac), palette.text);
    visuals.widgets.open = widget(palette.selected, border, palette.text);
    visuals.selection.bg_fill = palette.lilac.gamma_multiply(0.35);
    visuals.selection.stroke = Stroke::new(1.0, palette.lilac);
    visuals.text_cursor.stroke = Stroke::new(1.5, palette.text);
    // also the placeholder text of inputs
    visuals.weak_text_color = Some(palette.faint);
    visuals.hyperlink_color = palette.lilac;
    visuals.error_fg_color = palette.danger;
    visuals.extreme_bg_color = palette.input;
    visuals.text_edit_bg_color = Some(palette.input);
    visuals.faint_bg_color = palette.surface;
    visuals.panel_fill = palette.background;
    visuals.window_fill = palette.surface;
    visuals.window_stroke = border;
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);
    let shadow = Shadow { offset: [0, 8], blur: 24, spread: 0, color: Color32::from_black_alpha(110) };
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
    let palette = &DARK;
    let painter = ui.painter();
    if response.hovered() || response.has_focus() {
        let fill = if response.is_pointer_button_down_on() { palette.selected } else { palette.hover };
        painter.rect_filled(rect, RADIUS, fill);
    }
    if response.has_focus() {
        painter.rect_stroke(rect, RADIUS, Stroke::new(1.0, palette.lilac), egui::StrokeKind::Inside);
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
    let palette = &DARK;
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
    let hint = RichText::new(hint).color(DARK.faint);
    text_edit(ui, TextEdit::singleline(text).hint_text(hint), icon, width)
}

pub fn text_edit(ui: &mut Ui, edit: TextEdit<'_>, icon: Option<Icon>, width: f32) -> Response {
    text_edit_with(ui, edit, icon, None, width).0
}

/// A text field with an optional icon inside on the left and a button inside on the right;
/// returns the field's response and whether the button was clicked.
pub fn text_edit_with(ui: &mut Ui, edit: TextEdit<'_>, icon: Option<Icon>, action: Option<(Icon, &str)>, width: f32) -> (Response, bool) {
    let (response, clicked) = text_edit_actions(ui, edit, icon, action.as_slice(), width);
    (response, clicked.is_some())
}

/// Buttons are arranged from the right edge inwards.
pub fn text_edit_actions(ui: &mut Ui, edit: TextEdit<'_>, icon: Option<Icon>, actions: &[(Icon, &str)], width: f32) -> (Response, Option<usize>) {
    let left = if icon.is_some() { 32 } else { 10 };
    let right = 10 + actions.len() as i8 * 28;
    let edit = edit.margin(Margin { left, right, top: 7, bottom: 7 }).min_size(vec2(width, CONTROL_HEIGHT)).desired_width(width);
    let response = ui.add(edit);
    let palette = &DARK;
    if let Some(icon) = icon {
        let center = egui::pos2(response.rect.left() + 17.0, response.rect.center().y);
        icon.paint(ui.painter(), Rect::from_center_size(center, Vec2::splat(15.0)), palette.faint);
    }
    let mut clicked = None;
    for (i, &(icon, tip)) in actions.iter().enumerate() {
        let center = response.rect.right_center() - vec2(18.0 + i as f32 * 28.0, 0.0);
        let rect = Rect::from_center_size(center, Vec2::splat(26.0));
        let button = ui.interact(rect, response.id.with(("action", i)), Sense::CLICK).on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(tip);
        paint_icon_button(ui, rect, &button, icon, true, 0.0);
        if button.clicked() {
            clicked = Some(i);
        }
    }
    (response, clicked)
}

/// A sidebar entry: icon, text, and an action button shown while the pointer is on the entry
/// or a host is selected. Returns the row response and clicks on its action and chevron.
pub struct ListRow<'a> {
    pub selected: bool,
    pub icon: Icon,
    pub text: &'a str,
    pub font: FontId,
    pub text_color: Color32,
    pub file: Option<(usize, bool)>,
    pub busy: bool,
    pub enter: bool,
    pub action: (Icon, &'a str),
}

impl ListRow<'_> {
    pub fn show(self, ui: &mut Ui) -> (Response, bool, bool) {
        let palette = &DARK;
        // not focusable: the list is navigated with the arrow keys, not Tab
        let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::CLICK);
        if !ui.is_rect_visible(rect) {
            return (response, false, false);
        }
        let mut action_rect = Rect::from_center_size(egui::pos2(rect.right() - 16.0, rect.center().y), Vec2::splat(24.0));
        if self.enter && !self.busy {
            action_rect.min.x -= 43.0;
        }
        let sense = if self.busy { Sense::hover() } else { Sense::CLICK };
        let action = ui.interact(action_rect, response.id.with("action"), sense).on_hover_ui(|ui| {
            if self.busy {
                ui.label("Saving to KeePass…");
            } else if self.enter {
                ui.label(format!("Press Enter to connect to {}", self.text));
            } else {
                ui.label(self.action.1);
            }
        });
        let fold = self.file.map(|(_, collapsed)| {
            let arrow = Rect::from_center_size(rect.left_center() + vec2(11.0, 0.0), vec2(22.0, 30.0));
            ui.interact(arrow, response.id.with("fold"), Sense::CLICK).on_hover_text(if collapsed { "Expand file" } else { "Collapse file" })
        });
        let hovered = response.hovered() || action.hovered() || fold.as_ref().is_some_and(Response::hovered);
        let painter = ui.painter();
        if self.selected {
            painter.rect_filled(rect, RADIUS, palette.selected);
        } else if hovered {
            painter.rect_filled(rect, RADIUS, palette.hover);
        }
        let icon_rect = Rect::from_center_size(egui::pos2(rect.left() + 32.0, rect.center().y), Vec2::splat(15.0));
        let icon_color = if self.selected { if self.file.is_some() { palette.lilac } else { palette.accent } } else { palette.faint };
        if let Some((count, collapsed)) = self.file {
            let icon = if collapsed { Icon::Right } else { Icon::Down };
            icon.paint(painter, Rect::from_center_size(rect.left_center() + vec2(11.0, 0.0), Vec2::splat(14.0)), icon_color);
            if !hovered {
                painter.text(action_rect.center(), egui::Align2::CENTER_CENTER, count, FontId::proportional(12.0), palette.faint);
            }
        }
        self.icon.paint(painter, icon_rect, icon_color);
        let text_left = icon_rect.right() + 9.0;
        let text_right = action_rect.left() - 4.0;
        let galley = elided(ui, self.text, self.font, self.text_color, text_right - text_left);
        let response = if self.file.is_none() && galley.elided { response.on_hover_text(self.text) } else { response };
        painter.galley(egui::pos2(text_left, rect.center().y - galley.size().y / 2.0), galley, self.text_color);
        if self.busy {
            egui::Spinner::new().color(palette.accent).paint_at(ui, action_rect.shrink(5.0));
        } else if self.enter {
            let key = Rect::from_center_size(action_rect.left_center() + vec2(21.0, 0.0), vec2(41.0, 21.0));
            let color = if action.hovered() { palette.accent_hover } else { palette.accent };
            painter.rect(key, 5, color.gamma_multiply(0.08), Stroke::new(1.0, color.gamma_multiply(0.45)), egui::StrokeKind::Inside);
            painter.text(key.center(), egui::Align2::CENTER_CENTER, "Enter", medium(11.5), color);
            self.action.0.paint(painter, Rect::from_center_size(action_rect.right_center() - vec2(12.0, 0.0), Vec2::splat(15.0)), color);
        } else if hovered || (self.selected && self.file.is_none()) {
            paint_icon_button(ui, action_rect, &action, self.action.0, !action.hovered(), 0.0);
        }
        (response, action.clicked(), fold.is_some_and(|r| r.clicked()))
    }
}

/// `text` on one line, cut with an ellipsis to fit `width`.
pub fn elided(ui: &Ui, text: &str, font: FontId, color: Color32, width: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(0.0));
    ui.painter().layout_job(job)
}

/// A bordered box grouping related rows.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let palette = &DARK;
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

/// Heading and divider above a group of fields.
pub fn section(ui: &mut Ui, icon: Icon, title: &str) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 39.0), Sense::hover());
    let painter = ui.painter();
    icon.paint(painter, Rect::from_center_size(rect.left_center() + vec2(9.0, 0.0), Vec2::splat(17.0)), DARK.lilac);
    let text = painter.text(rect.left_center() + vec2(26.0, 0.0), egui::Align2::LEFT_CENTER, title, medium(15.5), DARK.text);
    painter.hline(text.right() + 14.0..=rect.right(), rect.center().y, Stroke::new(1.0, DARK.border));
}

/// Key/value rows, separated by lines, inside a card.
pub fn properties(ui: &mut Ui, items: &[(impl AsRef<str>, String)]) {
    let items: Vec<Property> = items.iter().map(|(key, value)| Property::new(key.as_ref(), value.clone())).collect();
    property_rows(ui, &items);
}

/// A row of [`property_rows`]: a key and one or more lines of value.
pub struct Property {
    pub key: String,
    pub lines: Vec<ValueLine>,
}

impl Property {
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self { key: key.into(), lines: vec![ValueLine { text: value.into(), muted: false, source: None, link: false }] }
    }
}

/// One line of a value, with where it comes from at the right.
pub struct ValueLine {
    pub text: String,
    /// Secondary, e.g. a value that applies only under a condition.
    pub muted: bool,
    pub source: Option<String>,
    /// The source can be clicked (a line to open in the editor).
    pub link: bool,
}

/// Key/value rows, separated by lines, inside a card. Returns the row and line whose source was
/// clicked.
pub fn property_rows(ui: &mut Ui, items: &[Property]) -> Option<(usize, usize)> {
    const KEY_WIDTH: f32 = 140.0;
    let palette = &DARK;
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
                    ui.label(RichText::new(&item.key).color(palette.muted));
                });
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    for (number, line) in item.lines.iter().enumerate() {
                        if value_line(ui, line) {
                            clicked = Some((index, number));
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
    let palette = &DARK;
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
                clicked = response.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Open in your editor").clicked();
            }
        }
    });
    clicked
}

/// A small line of text under an input.
pub fn note(ui: &mut Ui, text: &str, color: Color32) {
    ui.add(Label::new(RichText::new(text).size(12.0).color(color)).wrap());
}

/// Buttons joined into one control, the one for `value` selected.
pub fn segmented<T: Copy + PartialEq>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let palette = &DARK;
    let mut changed = false;
    let galleys: Vec<_> =
        options.iter().map(|(_, label)| ui.painter().layout_no_wrap(label.to_string(), FontId::proportional(13.5), Color32::PLACEHOLDER)).collect();
    let cell = (ui.available_width() - 6.0) / options.len() as f32;
    let widths: Vec<f32> = galleys.iter().map(|galley| galley.size().x + 32.0).collect();
    let extra = (ui.available_width() - 6.0 - widths.iter().sum::<f32>()) / options.len() as f32;
    let equal = widths.iter().all(|w| *w <= cell);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), CONTROL_HEIGHT + 2.0), Sense::hover());
    ui.painter().rect(rect, RADIUS, palette.input, Stroke::new(1.0, palette.border), egui::StrokeKind::Inside);
    let mut x = rect.left() + 3.0;
    for (((option, label), galley), width) in options.iter().zip(galleys).zip(widths) {
        let width = if equal { cell } else { width + extra };
        let button = Rect::from_min_size(egui::pos2(x, rect.top() + 3.0), vec2(width, rect.height() - 6.0));
        let response = ui.interact(button, ui.make_persistent_id(("segment", *label)), Sense::click());
        let selected = *value == *option;
        if selected {
            ui.painter().rect_filled(button, RADIUS - 2, palette.selected);
        } else if response.hovered() {
            ui.painter().rect_filled(button, RADIUS - 2, palette.hover);
        }
        let color = if selected { palette.text } else { palette.muted };
        let mut at = button.center() - galley.size() / 2.0;
        if selected && width >= galley.size().x + 26.0 {
            at.x += 10.0;
            Icon::Check.paint(ui.painter(), Rect::from_center_size(egui::pos2(at.x - 13.0, button.center().y), Vec2::splat(14.0)), DARK.lilac);
        }
        if response.has_focus() {
            ui.painter().rect_stroke(button, RADIUS - 2, Stroke::new(1.0, DARK.lilac), egui::StrokeKind::Inside);
        }
        ui.painter().galley(at, galley, color);
        if response.clicked() && !selected {
            *value = *option;
            changed = true;
        }
        x += width;
    }
    changed
}

/// Keep long dialogs reachable even at the minimum window height.
pub fn dialog<T>(ctx: &egui::Context, id: egui::Id, width: f32, add: impl FnOnce(&mut Ui) -> T) -> egui::ModalResponse<T> {
    egui::Modal::new(id).frame(dialog_frame(ctx)).show(ctx, |ui| {
        ui.set_width(width);
        ui.set_max_height(ctx.content_rect().height() - 70.0);
        egui::ScrollArea::vertical().auto_shrink([false, true]).show(ui, add).inner
    })
}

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
            ui.label(RichText::new(title).font(medium(17.0)).color(DARK.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| icon_button(ui, Icon::Close, "Close").clicked()).inner
        })
        .inner;
    ui.add_space(10.0);
    closed
}

/// A labelled input with its description below.
pub fn field(ui: &mut Ui, label: &str, description: &str, add: impl FnOnce(&mut Ui)) {
    let palette = &DARK;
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

pub fn icon(ui: &mut Ui, icon: Icon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    icon.paint(ui.painter(), rect, color);
}

/// The two curves in the Horizon header. They only exist when a host is selected.
pub fn horizon(ui: &Ui, rect: Rect, wave: &mut Option<egui::TextureHandle>) {
    let painter = ui.painter();
    painter.rect_filled(rect, 0, BANNER);
    let wave = wave.get_or_insert_with(|| ui.ctx().load_texture("horizon", ribbon(), egui::TextureOptions::LINEAR));
    let width = (rect.width() * 0.60).min(480.0);
    let dest = Rect::from_min_max(rect.right_top() - vec2(width, 0.0), rect.right_bottom());
    painter.image(wave.id(), dest, Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1.0, 1.0)), Color32::WHITE);
    painter.hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, DARK.border));
}

const BANNER: Color32 = Color32::from_rgb(27, 28, 46);

/// Rasterize the two joined curves at double resolution once, on first selecting a host.
/// Sampling by column keeps hairlines smooth at fractional window scales.
fn ribbon() -> egui::ColorImage {
    use egui::{epaint::CubicBezierShape, pos2};
    let mut image = egui::ColorImage::filled([960, 164], BANNER);
    for i in 0..27 {
        let t = i as f32 / 26.0;
        let opacity = 0.21 + 0.11 * (t * std::f32::consts::PI).sin();
        let start = pos2(0.0, 85.0 - 35.0 * t);
        let c1 = pos2(122.0, 57.0 - 81.0 * t);
        let c2 = pos2(186.0, 171.0 - 82.0 * t);
        let mid = pos2(324.0, 76.0 - 46.0 * t);
        let c3 = pos2(457.0, 61.0 - 76.0 * t);
        let end = pos2(552.0, 74.0 - 26.0 * t);
        for points in [[start, c1, c2, mid], [mid, mid + (mid - c2), c3, end]] {
            let curve = CubicBezierShape::from_points_stroke(points, false, Color32::TRANSPARENT, Stroke::NONE);
            let mut last = points[0] * 2.0;
            for step in 1..=128 {
                let next = curve.sample(step as f32 / 128.0) * 2.0;
                for x in last.x.ceil() as usize..(next.x.ceil() as usize).min(image.width()) {
                    let u = x as f32 / image.width() as f32;
                    let color = DARK.lilac.lerp_to_gamma(DARK.accent, ((u - 0.47) * 2.3).clamp(0.0, 1.0));
                    let alpha = opacity * ((u - 0.05) * 2.1).clamp(0.0, 1.0);
                    let y = last.y + (next.y - last.y) * (x as f32 - last.x) / (next.x - last.x);
                    for row in (y - 1.0) as usize..=((y + 1.5) as usize).min(image.height() - 1) {
                        let coverage = (1.4 - (row as f32 - y).abs()).clamp(0.0, 1.0);
                        let pixel = &mut image[(x, row)];
                        *pixel = pixel.lerp_to_gamma(color, alpha * coverage);
                    }
                }
                last = next;
            }
        }
    }
    image
}

/// Editable headings and comments keep the same text position on focus.
pub fn inline_edit(ui: &mut Ui, edit: TextEdit<'_>) -> Response {
    let response = ui.add(edit.frame(Frame::NONE).desired_width(f32::INFINITY));
    if response.hovered() || response.has_focus() {
        let color = if response.has_focus() { DARK.lilac } else { DARK.border };
        ui.painter().rect_stroke(response.rect.expand(2.0), 4, Stroke::new(1.0, color), egui::StrokeKind::Inside);
    }
    response
}

pub fn disclosure(ui: &mut Ui, label: &str, detail: &str, open: &mut bool) {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::click());
    if response.clicked() {
        *open = !*open;
    }
    let painter = ui.painter();
    painter.hline(rect.x_range(), rect.top(), Stroke::new(1.0, DARK.border));
    let color = if response.hovered() || response.has_focus() { DARK.lilac } else { DARK.text };
    let arrow = if *open { Icon::Down } else { Icon::Right };
    arrow.paint(painter, Rect::from_center_size(rect.left_center() + vec2(8.0, 0.0), Vec2::splat(15.0)), DARK.faint);
    painter.text(rect.left_center() + vec2(24.0, 0.0), egui::Align2::LEFT_CENTER, label, medium(14.0), color);
    painter.text(rect.right_center(), egui::Align2::RIGHT_CENTER, detail, FontId::proportional(12.0), DARK.faint);
}

/// Highlight without re-tokenising, normalising or hiding any editable characters.
pub fn code_edit(ui: &mut Ui, id: &'static str, text: &mut String, hint: &str) {
    let mut layout = |ui: &Ui, text: &dyn egui::TextBuffer, width: f32| {
        let mut job = egui::text::LayoutJob::default();
        job.wrap.max_width = width;
        let mut append = |text: &str, color| job.append(text, 0.0, egui::TextFormat::simple(FontId::monospace(13.5), color));
        for line in text.as_str().split_inclusive('\n') {
            let directive = line.trim_start();
            if directive.starts_with('#') {
                append(line, DARK.faint);
            } else {
                let key = directive.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(directive.len());
                let (prefix, value) = line.split_at(line.len() - directive.len() + key);
                append(prefix, DARK.lilac);
                append(value, if matches!(value.trim(), "yes" | "no" | "none" | "auto") { DARK.accent } else { DARK.text });
            }
        }
        ui.painter().layout_job(job)
    };
    let rows = text.lines().count().clamp(2, 12);
    let edit = TextEdit::multiline(text).id_salt(id).desired_rows(rows).hint_text(hint);
    text_edit(ui, edit.font(TextStyle::Monospace).layouter(&mut layout), None, ui.available_width());
}

pub fn source_link(ui: &mut Ui, line: usize) -> bool {
    let label = ui.painter().layout_no_wrap(format!("Line {line}"), FontId::proportional(12.5), DARK.faint);
    let (rect, response) = ui.allocate_exact_size(vec2(label.size().x + 17.0, 27.0), Sense::click());
    let color = if response.hovered() || response.has_focus() { DARK.lilac } else { DARK.faint };
    Icon::Open.paint(ui.painter(), Rect::from_center_size(rect.right_center() - vec2(6.0, 0.0), Vec2::splat(12.0)), color);
    ui.painter().galley_with_override_text_color(rect.left_center() - vec2(0.0, label.size().y / 2.0), label, color);
    response.on_hover_text("Open in your editor").clicked()
}

/// Page-wide messages share the toolbar with the source link. Their number
/// and length never affect the size of the editor underneath.
pub struct Alert {
    pub message: String,
    pub fatal: bool,
}

pub fn alerts(ui: &mut Ui, alerts: &[Alert]) {
    let Some(first) = alerts.iter().find(|a| a.fatal).or_else(|| alerts.first()) else { return };
    let color = if first.fatal { DARK.danger } else { DARK.warning };
    let width = ui.available_width();
    let extra = if alerts.len() > 1 { format!("+{}", alerts.len() - 1) } else { String::new() };
    let count = ui.painter().layout_no_wrap(extra, medium(12.0), color);
    let controls = 48.0 + if alerts.len() > 1 { count.size().x + 8.0 } else { 0.0 };
    let compact = width < controls + 64.0;
    let summary = if compact {
        let label = if alerts.len() > 1 { format!("{} alerts", alerts.len()) } else if first.fatal { "Error".into() } else { "Warning".into() };
        ui.painter().layout_no_wrap(label, FontId::proportional(12.5), color)
    } else {
        elided(ui, &first.message, FontId::proportional(12.5), color, width - controls)
    };
    let size = if !compact { controls + summary.size().x } else if width >= summary.size().x + 35.0 { summary.size().x + 35.0 } else { 28.0 };
    let (rect, response) = ui.allocate_exact_size(vec2(size, 28.0), Sense::click());
    let popup = egui::Popup::from_toggle_button_response(&response)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .width(400.0);
    let active = response.hovered() || response.has_focus() || popup.is_open();
    let painter = ui.painter();
    painter.rect_filled(rect, RADIUS, color.gamma_multiply(if active { 0.16 } else { 0.08 }));
    Icon::Alert.paint(painter, Rect::from_center_size(rect.left_center() + vec2(14.0, 0.0), Vec2::splat(15.0)), color);
    if size > 28.0 {
        painter.galley(rect.left_center() + vec2(27.0, -summary.size().y / 2.0), summary, color);
    }
    if !compact {
        if alerts.len() > 1 {
            painter.galley(rect.right_center() - vec2(count.size().x + 21.0, count.size().y / 2.0), count, color);
        }
        Icon::Down.paint(painter, Rect::from_center_size(rect.right_center() - vec2(11.0, 0.0), Vec2::splat(12.0)), color);
    }
    if !popup.is_open() {
        response.on_hover_text(&first.message);
    }
    popup.show(|ui| {
        ui.set_width(400.0);
        egui::ScrollArea::vertical().max_height(ui.ctx().content_rect().height() * 0.6).show(ui, |ui| {
            for alert in alerts {
                note(ui, &alert.message, if alert.fatal { DARK.danger } else { DARK.warning });
            }
        });
    });
}
