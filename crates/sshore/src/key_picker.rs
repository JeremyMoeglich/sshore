//! Shared path completion for public uploads and the host's ordered identity list.
use std::ops::Range;
use std::path::{Path, PathBuf};

use egui::{Align2, FontId, Key, Modifiers, Popup, Rect, RectAlign, Response, Sense, TextEdit, Ui, pos2, vec2};
use sshore_core::{effective::Effective, keys, paths};

use crate::{app::display_path, icons::Icon, theme::{self, DARK}};

pub enum Choice {
    File(PathBuf),
    Browse,
    Generate,
}

#[derive(Default)]
pub struct Picker {
    files: Vec<PathBuf>,
    cursor: Option<usize>,
    reveal: bool,
    // Only replace the line being completed. Picking from an untouched
    // identity list adds another entry, preserving the login order.
    editing: Option<Range<usize>>,
}

pub fn file_dialog(public: bool) -> rfd::AsyncFileDialog {
    let mut dialog = rfd::AsyncFileDialog::new();
    if let Some(home) = paths::home_dir() {
        dialog = dialog.set_directory(home.join(".ssh"));
    }
    if public {
        dialog.set_title("Choose an SSH public key").add_filter("OpenSSH public keys", &["pub"])
    } else {
        dialog.set_title("Choose an SSH private key")
    }
}

fn current_line(text: &str, cursor: usize) -> Range<usize> {
    let byte = text.char_indices().nth(cursor).map_or(text.len(), |(n, _)| n);
    let start = text[..byte].rfind('\n').map_or(0, |i| i + 1);
    let end = text[byte..].find('\n').map_or(text.len(), |i| byte + i);
    start..end
}

const ROW: f32 = 32.0;

impl Picker {
    pub fn add_identity(&mut self, files: &mut String, path: &Path) {
        self.set_identity(files, path, false);
    }

    /// The file dialog and generator only add. Checkbox rows toggle.
    /// Return the byte offset where the caret belongs after completion.
    fn set_identity(&mut self, files: &mut String, path: &Path, toggle: bool) -> usize {
        let line = self.editing.take().map(|range| files[..range.start].matches('\n').count());
        let mut lines: Vec<_> = files.split('\n').collect();
        if let Some(i) = line {
            lines.remove(i);
        }
        let present = lines.iter().any(|entry| keys::expand(entry.trim()) == path);
        if present {
            if toggle {
                lines.retain(|entry| keys::expand(entry.trim()) != path);
            }
            *files = lines.join("\n");
            return files.len();
        }
        if lines.len() == 1 && lines[0].trim().eq_ignore_ascii_case("none") {
            lines.clear();
        }
        if line.is_none() && lines.last() == Some(&"") {
            lines.pop();
        }
        let i = line.unwrap_or(lines.len()).min(lines.len());
        let name = display_path(path);
        lines.insert(i, &name);
        let end = lines[..=i].iter().map(|s| s.len()).sum::<usize>() + i;
        *files = lines.join("\n");
        end
    }

    pub fn show(&mut self, ui: &mut Ui, current: &mut String, hint: &str, effective: Option<&Effective>, public: bool) -> (Response, Option<Choice>) {
        self.field(ui, current, hint, public, || keys::choices(effective.map(Effective::identity_files).unwrap_or_default(), public))
    }

    fn field(&mut self, ui: &mut Ui, current: &mut String, hint: &str, public: bool, load: impl FnOnce() -> Vec<PathBuf>) -> (Response, Option<Choice>) {
        let id = ui.make_persistent_id("key-path");
        let popup_id = id.with("choices");
        let open = Popup::is_id_open(ui.ctx(), popup_id);
        let focused = ui.memory(|m| m.has_focus(id));
        // Take these before TextEdit can move the caret or insert a newline.
        let pressed = |key| focused && ui.input_mut(|i| i.consume_key(Modifiers::NONE, key));
        let shortcut = focused && ui.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::Space));
        let arrows = open || !current.contains('\n');
        let up = arrows && pressed(Key::ArrowUp);
        let down = arrows && pressed(Key::ArrowDown);
        let completing = self.editing.as_ref().is_some_and(|line| !line.is_empty());
        let enter = open && (self.cursor.is_some() || completing) && pressed(Key::Enter);
        let dismiss = open && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape));

        let edit = if public { TextEdit::singleline(current) } else { TextEdit::multiline(current).desired_rows(1) };
        let edit = edit.id(id).hint_text(egui::RichText::new(hint).color(DARK.faint));
        let browse = if public { "Browse for a public key" } else { "Browse for a private key" };
        let buttons = [(Icon::Down, "Choose key (Ctrl+Space)"), (Icon::FolderOpen, browse)];
        let (mut field, action) = theme::text_edit_actions(ui, edit, Some(Icon::Key), &buttons, ui.available_width());
        if field.changed() {
            let caret = TextEdit::load_state(ui.ctx(), id).and_then(|state| state.cursor.char_range());
            self.editing = Some(current_line(current, caret.map_or(usize::MAX, |r| r.primary.index.into())));
        }
        if action == Some(1) {
            Popup::close_id(ui.ctx(), popup_id);
            return (field, Some(Choice::Browse));
        }
        if action == Some(0) || dismiss {
            field.request_focus();
        }
        if dismiss || (open && action == Some(0)) || (open && ui.input(|i| i.key_pressed(Key::Tab))) {
            Popup::close_id(ui.ctx(), popup_id);
            return (field, None);
        }
        // Pressing an embedded button also focuses the text edit. Wait for the
        // click to distinguish the field from its buttons, but open on Tab.
        let focus = field.gained_focus() && !field.is_pointer_button_down_on();
        let explicit = focus || field.clicked() || action.is_some() || shortcut || up || down;
        if !open && !explicit && !field.changed() {
            return (field, None);
        }
        if !open && (explicit || self.files.is_empty()) {
            self.files = load();
        }
        if !open || field.changed() {
            self.cursor = None;
        }
        let query = self.editing.as_ref().and_then(|range| current.get(range.clone())).unwrap_or("").trim();
        if !query.is_empty() && self.files.contains(&keys::expand(query)) {
            self.editing = None;
            Popup::close_id(ui.ctx(), popup_id);
            return (field, None);
        }
        let filter = query.to_lowercase();
        let matches: Vec<_> = self.files.iter().filter(|path| {
            filter.is_empty() || display_path(path).to_lowercase().contains(&filter) || path.to_string_lossy().to_lowercase().contains(&filter)
        }).collect();
        if matches.is_empty() && !filter.is_empty() {
            Popup::close_id(ui.ctx(), popup_id);
            self.editing = None;
            return (field, None);
        }
        let last = matches.len().saturating_sub(1);
        if down {
            self.cursor = Some(self.cursor.map_or(0, |i| (i + 1).min(last)));
        } else if up {
            self.cursor = Some(self.cursor.map_or(last, |i| i.saturating_sub(1)));
        }
        let choice = self.show_matches(&field, current, public, &matches, up || down, enter);
        self.reveal = false;
        if let Some(Choice::File(path)) = &choice {
            let end = if public {
                *current = display_path(path);
                self.editing = None;
                current.len()
            } else {
                self.reveal = !filter.is_empty();
                self.cursor = self.files.iter().position(|file| file == path);
                self.set_identity(current, path, true)
            };
            // TextEdit still has the caret from the short filter text.
            if let Some(mut state) = TextEdit::load_state(ui.ctx(), id) {
                let caret = egui::text::CCursor::new(current[..end].chars().count());
                state.cursor.set_char_range(Some(egui::text::CCursorRange::one(caret)));
                TextEdit::store_state(ui.ctx(), id, state);
            }
            field.mark_changed();
            if !field.has_focus() {
                field.request_focus();
            }
            ui.ctx().request_repaint();
        }
        (field, choice)
    }

    fn show_matches(&self, field: &Response, current: &str, public: bool, matches: &[&PathBuf], navigating: bool, enter: bool) -> Option<Choice> {
        let popup_id = field.id.with("choices");
        let open = Popup::is_id_open(&field.ctx, popup_id);
        let popup = Popup::from_response(field).id(popup_id)
            .open_memory((!open).then_some(egui::SetOpenCommand::Bool(true)))
            .close_behavior(if field.contains_pointer() {
                egui::PopupCloseBehavior::IgnoreClicks
            } else {
                egui::PopupCloseBehavior::CloseOnClickOutside
            })
            .width(field.rect.width()).gap(4.0);
        let screen = field.ctx.content_rect();
        let above = field.rect.top() - screen.top();
        let below = screen.bottom() - field.rect.bottom();
        // Reserve whole rows for results. Keep the same side of the
        // field when filtering, even if a shorter menu would fit below.
        let chrome = if public { 28.0 } else { 74.0 };
        let ideal = chrome + ROW * self.files.len().clamp(1, 7) as f32;
        let place_above = above > below && below < ideal;
        let rows = (((if place_above { above } else { below }) - chrome) / ROW).floor().clamp(1.0, 7.0);
        let mut choice = None;
        let previous = popup.get_expected_size();
        let shown = popup.align(if place_above { RectAlign::TOP_START } else { RectAlign::BOTTOM_START }).align_alternatives(&[]).show(|ui| {
            // Clicking the field raises its modal. Keep the list above it for both painting and hit testing.
            if field.layer_id.order == ui.layer_id().order {
                ui.ctx().set_sublayer(field.layer_id, ui.layer_id());
            }
            ui.set_width(field.rect.width() - egui::Frame::popup(ui.style()).total_margin().sum().x);
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.spacing_mut().scroll.fade.strength = 0.0;
            ui.spacing_mut().scroll.dormant_handle_opacity = 0.5;
            ui.spacing_mut().scroll.floating_width = 3.0;
            let height = ROW * rows.min(matches.len().max(1) as f32);
            let mut area = egui::ScrollArea::vertical().max_height(height).min_scrolled_height(height).auto_shrink([false, false]);
            if self.reveal && let Some(i) = self.cursor {
                let offset = (i as f32 - (rows / 2.0).floor()).min(matches.len() as f32 - rows);
                area = area.vertical_scroll_offset(offset.max(0.0) * ROW);
            } else if field.changed() || !open {
                area = area.vertical_scroll_offset(0.0);
            }
            let checked: Vec<_> = current.lines().map(|line| keys::expand(line.trim())).collect();
            area.show(ui, |ui| {
                if matches.is_empty() {
                    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
                    ui.painter().text(rect.left_center() + vec2(10.0, 0.0), Align2::LEFT_CENTER, "No matching keys", FontId::proportional(13.0), DARK.faint);
                }
                for (i, path) in matches.iter().enumerate() {
                    let focused = self.cursor == Some(i);
                    let selected = checked.contains(path);
                    let response = key_row(ui, path, public, selected, focused);
                    if focused && navigating {
                        response.scroll_to_me(None);
                    }
                    if response.clicked() || (enter && self.cursor.unwrap_or(0) == i) {
                        choice = Some(Choice::File((*path).clone()));
                    }
                }
            });
            if !public {
                ui.add_space(3.0);
                ui.separator();
                let (rect, response) = menu_row(ui, Some(Icon::Plus), false);
                ui.painter().text(rect.left_center() + vec2(34.0, 0.0), Align2::LEFT_CENTER, "Generate key…", theme::medium(14.0), DARK.lilac);
                if response.clicked() {
                    choice = Some(Choice::Generate);
                }
            }
            if choice.is_some() && (public || matches!(choice, Some(Choice::Generate))) {
                ui.close();
            }
        });
        // A popup above the field pivots around its previous height. Reflow
        // before painting if filtering changed the number of visible rows.
        if place_above && let (Some(old), Some(new)) = (previous, shown) && old.y != new.response.rect.height() {
            field.ctx.request_discard("key list resized");
        }
        choice
    }
}

fn menu_row(ui: &mut Ui, icon: Option<Icon>, focused: bool) -> (Rect, Response) {
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
    let painter = ui.painter();
    if focused || response.has_focus() || response.hovered() {
        painter.rect_filled(rect, 6, if focused { DARK.selected } else { DARK.hover });
    }
    if let Some(icon) = icon {
        icon.paint(painter, Rect::from_center_size(rect.left_center() + vec2(17.0, 0.0), vec2(15.0, 15.0)), DARK.lilac);
    }
    (rect, response.on_hover_cursor(egui::CursorIcon::PointingHand))
}

fn key_row(ui: &mut Ui, path: &Path, public: bool, selected: bool, focused: bool) -> Response {
    let (rect, response) = menu_row(ui, public.then_some(Icon::Key), focused);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let full = display_path(path);
    let dir = full.strip_suffix(name.as_ref()).unwrap_or_default();
    if !public {
        response.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, ui.is_enabled(), selected, &full));
        let check = Rect::from_center_size(rect.left_center() + vec2(17.0, 0.0), vec2(16.0, 16.0));
        if selected {
            ui.painter().rect_filled(check, 4, DARK.lilac);
            Icon::Check.paint(ui.painter(), check.shrink(1.0), DARK.input);
        } else {
            ui.painter().rect_filled(check, 4, DARK.input);
            ui.painter().rect_stroke(check, 4, (1.0, DARK.faint), egui::StrokeKind::Inside);
        }
    }
    let width = rect.width() - if public && selected { 68.0 } else { 48.0 };
    let prefix = theme::elided(ui, dir, FontId::proportional(13.0), DARK.faint, width * 0.45);
    let text = theme::elided(ui, &name, theme::medium(14.0), DARK.text, width - prefix.size().x);
    let (prefix_elided, text_elided) = (prefix.elided, text.elided);
    let left = rect.left() + 34.0;
    let x = left + prefix.size().x;
    let y = rect.center().y;
    ui.painter().galley(pos2(left, y - prefix.size().y / 2.0), prefix, DARK.faint);
    ui.painter().galley(pos2(x, y - text.size().y / 2.0), text, DARK.text);
    if public && selected {
        Icon::Check.paint(ui.painter(), Rect::from_center_size(rect.right_center() - vec2(18.0, 0.0), vec2(16.0, 16.0)), DARK.accent);
    }
    if prefix_elided || text_elided { response.on_hover_text(full) } else { response }
}

#[test]
fn picking_appends_to_the_draft_once_and_leaves_manual_entries_in_order() {
    let mut picker = Picker::default();
    let path = keys::expand("~/.ssh/keys/new key");
    let mut files = "first\nother location".to_owned();
    picker.add_identity(&mut files, &path);
    picker.add_identity(&mut files, &path);
    assert_eq!(files, format!("first\nother location\n{}", display_path(&path)));
    files = "none".into();
    picker.add_identity(&mut files, &path);
    assert_eq!(files, display_path(&path));
}

#[test]
fn checking_and_unchecking_replaces_only_the_filter_and_preserves_manual_paths() {
    let path = keys::expand("~/.ssh/keys/new key");
    let mut files = "outré\nnew\nother location".to_owned();
    let mut picker = Picker { editing: Some(current_line(&files, 9)), ..Default::default() };
    let end = picker.set_identity(&mut files, &path, true);
    assert_eq!(files, format!("outré\n{}\nother location", display_path(&path)));
    assert_eq!(&files[end..], "\nother location");
    picker.set_identity(&mut files, &path, true);
    assert_eq!(files, "outré\nother location");
    files.clear();
    picker.set_identity(&mut files, &path, true);
    picker.set_identity(&mut files, &path, true);
    assert!(files.is_empty());
}

#[test]
fn keyboard_completion_toggles_private_paths_and_closes_for_a_public_path() {
    use egui::{Context, Event, RawInput};
    let ctx = Context::default();
    theme::install(&ctx);
    let mut picker = Picker::default();
    let mut draft = String::new();
    let mut frame = |public, events| {
        let input = RawInput { events, ..Default::default() };
        let mut output = ctx.run_ui(input, |ui| {
            picker.field(ui, &mut draft, "", public, || {
                let suffix = if public { ".pub" } else { "" };
                ["first", "second", "third"].map(|s| PathBuf::from(format!("{s}{suffix}"))).to_vec()
            });
        });
        output.textures_delta.clear();
        (Popup::is_any_open(&ctx), draft.clone())
    };
    let press = |key| vec![Event::Key {
        key, physical_key: None, pressed: true, repeat: false,
        modifiers: if key == Key::Space { Modifiers::CTRL } else { Modifiers::NONE },
    }];
    frame(false, vec![]);
    frame(false, press(Key::Tab));
    assert!(frame(false, vec![]).0);
    frame(false, vec![Event::Text("sec".into())]);
    frame(false, press(Key::ArrowDown));
    assert_eq!(frame(false, press(Key::Enter)), (true, "second".into()));
    frame(false, press(Key::ArrowUp));
    assert_eq!(frame(false, press(Key::Enter)), (true, "second\nfirst".into()));
    assert_eq!(frame(false, press(Key::Enter)), (true, "second".into()));
    frame(false, press(Key::ArrowDown));
    assert_eq!(frame(false, press(Key::Enter)), (true, String::new()));
    assert!(!frame(false, press(Key::Escape)).0);
    assert!(frame(true, press(Key::Space)).0);
    frame(true, press(Key::ArrowUp));
    assert_eq!(frame(true, press(Key::Enter)), (false, "third.pub".into()));
}

#[test]
fn private_key_arrow_toggles_once_per_click() {
    use egui::{Context, Event, PointerButton, RawInput};
    let ctx = Context::default();
    theme::install(&ctx);
    let mut picker = Picker::default();
    let mut draft = String::new();
    let mut frame = |events| {
        let input = RawInput { screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(560.0, 400.0))), events, ..Default::default() };
        let mut field = Rect::NOTHING;
        let mut output = ctx.run_ui(input, |ui| {
            field = picker.field(ui, &mut draft, "", false, || vec![PathBuf::from("first")]).0.rect;
        });
        output.textures_delta.clear();
        (field, Popup::is_any_open(&ctx))
    };
    let (field, open) = frame(vec![]);
    assert!(!open);
    let arrow = field.right_center() - vec2(18.0, 0.0);
    let button = |pos, pressed| Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE };
    // A real click can span several frames. Focus on press must not toggle the list.
    for before in [false, true, false] {
        assert_eq!(frame(vec![Event::PointerMoved(arrow), button(arrow, true)]).1, before);
        assert_eq!(frame(vec![]).1, before);
        frame(vec![button(arrow, false)]);
        assert_eq!(frame(vec![]).1, !before);
    }
    let row = field.center_bottom() + vec2(0.0, 25.0);
    assert!(frame(vec![Event::PointerMoved(row), button(row, true), button(row, false)]).1);
    assert_eq!(draft, "first");
}

#[test]
fn clicking_the_path_again_keeps_public_keys_above_the_upload_dialog() {
    use egui::{Context, Event, Id, Modal, PointerButton, RawInput};
    let ctx = Context::default();
    theme::install(&ctx);
    let mut picker = Picker::default();
    let mut path = String::new();
    let mut frame = |events| {
        let input = RawInput { screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(960.0, 600.0))), events, ..Default::default() };
        let mut rect = Rect::NOTHING;
        let mut output = ctx.run_ui(input, |ui| {
            Modal::new(Id::unique("upload")).show(ui.ctx(), |ui| {
                ui.set_width(520.0);
                let (field, _) = picker.field(ui, &mut path, "", true, || vec![PathBuf::from("first.pub")]);
                rect = field.rect;
                ui.add_space(110.0);
            });
        });
        output.textures_delta.clear();
        rect
    };
    let click = |pos| {
        let button = |pressed| Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE };
        vec![Event::PointerMoved(pos), button(true), button(false)]
    };
    frame(vec![]);
    let field = frame(vec![]);
    frame(click(field.center()));
    frame(vec![]);
    frame(click(field.center()));
    frame(vec![]);
    frame(click(field.center_bottom() + vec2(0.0, 25.0)));
    assert_eq!(path, "first.pub");
}
