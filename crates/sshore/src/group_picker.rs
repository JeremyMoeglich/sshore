//! A group is always identified by its index in the opened database, even
//! when the tree is folded or a search ranks paths in a different order.

use std::collections::HashSet;

use egui::{Align2, FontId, Key, Modifiers, Rect, Sense, Stroke, TextEdit, Ui, Vec2, vec2};
use sshore_core::store::{self, Contents};

use crate::icons::Icon;
use crate::theme::{self, DARK};

const ROW: f32 = 32.0;

pub(crate) struct GroupPicker {
    query: String,
    expanded: HashSet<usize>,
    visible: Vec<usize>,
    current: usize,
    focus: bool,
    reveal: bool,
    offset: f32,
}

fn name(path: &[String]) -> &str {
    match path.last() {
        None => "Database root",
        Some(s) if s.is_empty() => "(unnamed)",
        Some(s) => s,
    }
}

fn parent(contents: &Contents, index: usize) -> Option<usize> {
    let depth = contents.groups[index].0.len();
    contents.groups[..index].iter().rposition(|(path, _)| path.len() < depth)
}

fn branch(contents: &Contents, index: usize) -> bool {
    contents.groups.get(index + 1).is_some_and(|(path, _)| path.len() > contents.groups[index].0.len())
}

impl GroupPicker {
    pub fn new(contents: &Contents, path: &[String]) -> Self {
        let current = contents.groups.iter().position(|(p, _)| p == path).unwrap_or(0);
        let mut picker = Self { query: String::new(), expanded: HashSet::from([0]), visible: Vec::new(), current, focus: true, reveal: true, offset: 0.0 };
        picker.filter(contents);
        picker
    }

    pub fn browsing(&self) -> bool {
        self.query.trim().is_empty()
    }

    pub fn selected(&self) -> Option<usize> {
        (!self.visible.is_empty()).then_some(self.current)
    }

    /// Contents is in depth-first order. Skip whole subtrees at a closed branch.
    fn tree(&mut self, contents: &Contents) {
        self.visible.clear();
        let mut limit = usize::MAX;
        for (index, (path, _)) in contents.groups.iter().enumerate() {
            if path.len() <= limit {
                self.visible.push(index);
                limit = if self.expanded.contains(&index) { usize::MAX } else { path.len() };
            }
        }
    }

    fn filter(&mut self, contents: &Contents) {
        self.reveal = true;
        if self.browsing() {
            // Clearing a search reveals the result even inside a previously closed branch.
            if !contents.groups.is_empty() {
                let mut index = self.current;
                while let Some(up) = parent(contents, index) {
                    self.expanded.insert(up);
                    index = up;
                }
            }
            self.tree(contents);
            return;
        }
        let query = self.query.trim().to_lowercase();
        let words: Vec<_> = query.split(|c: char| c.is_whitespace() || c == '/').filter(|s| !s.is_empty()).collect();
        let mut matches = Vec::new();
        for (index, (path, _)) in contents.groups.iter().enumerate() {
            let leaf = name(path).to_lowercase();
            let full = if path.is_empty() { leaf.clone() } else { path.join("/").to_lowercase() };
            if words.iter().all(|word| full.contains(word)) {
                let rank = if leaf == query || full == query {
                    0
                } else if leaf.starts_with(&query) {
                    1
                } else if words.iter().any(|word| leaf.contains(word)) {
                    2
                } else {
                    3
                };
                matches.push((rank, index));
            }
        }
        matches.sort_unstable();
        self.visible = matches.into_iter().map(|(_, index)| index).collect();
        if let Some(first) = self.visible.first() {
            self.current = *first;
        }
    }

    fn toggle(&mut self, contents: &Contents, index: usize) {
        if !self.expanded.insert(index) {
            self.expanded.remove(&index);
        }
        self.tree(contents);
        if !self.visible.contains(&self.current) {
            self.current = index;
        }
    }

    fn navigate(&mut self, contents: &Contents, key: Key) {
        let Some(row) = self.visible.iter().position(|&i| i == self.current) else { return };
        let index = self.current;
        match key {
            Key::Home => self.current = self.visible[0],
            Key::End => self.current = self.visible[self.visible.len() - 1],
            Key::ArrowUp => self.current = self.visible[row.saturating_sub(1)],
            Key::ArrowDown => self.current = self.visible[(row + 1).min(self.visible.len() - 1)],
            Key::ArrowRight if branch(contents, index) => {
                if self.expanded.contains(&index) {
                    self.current += 1;
                } else {
                    self.toggle(contents, index);
                }
            }
            Key::ArrowLeft if self.expanded.contains(&index) && branch(contents, index) => self.toggle(contents, index),
            Key::ArrowLeft => self.current = parent(contents, index).unwrap_or(index),
            _ => {}
        }
        self.reveal = true;
    }

    /// The search box keeps keyboard focus while the highlight moves through the list.
    /// Return true only on explicit confirmation of a visible group.
    pub fn show(&mut self, ui: &mut Ui, contents: &Contents, height: f32) -> bool {
        let id = ui.make_persistent_id("group-search");
        let focused = ui.memory(|m| m.has_focus(id));
        let pressed = |key| ui.ctx().input_mut(|input| input.consume_key(Modifiers::NONE, key));
        if focused {
            for key in [Key::ArrowUp, Key::ArrowDown, Key::ArrowLeft, Key::ArrowRight, Key::Home, Key::End] {
                if (self.query.is_empty() || matches!(key, Key::ArrowUp | Key::ArrowDown)) && pressed(key) {
                    self.navigate(contents, key);
                }
            }
        }
        let escape = !self.query.is_empty() && pressed(Key::Escape);
        let submit = focused && pressed(Key::Enter);
        let clear = (!self.query.is_empty()).then_some((Icon::Close, "Clear search"));
        let edit = TextEdit::singleline(&mut self.query).id(id).hint_text("Search groups or type a path");
        let (search, clicked) = theme::text_edit_with(ui, edit, Some(Icon::Search), clear, ui.available_width());
        if clicked || escape {
            self.query.clear();
            self.focus = true;
        }
        if search.changed() || clicked || escape {
            self.filter(contents);
        }

        let list_height = height - theme::CONTROL_HEIGHT - 2.0 * ui.spacing().item_spacing.y - 24.0;
        egui::Frame::new().fill(DARK.input).stroke(Stroke::new(1.0, DARK.border)).corner_radius(8).inner_margin(5).show(ui, |ui| {
            self.list(ui, contents, list_height - 12.0);
        });
        if std::mem::take(&mut self.focus) {
            search.request_focus();
        }
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
        if let Some(index) = self.selected() {
            let (path, entries) = &contents.groups[index];
            let count = if entries.len() == 1 { "1 entry".to_string() } else { format!("{} entries", entries.len()) };
            let right = ui.painter().text(rect.right_center(), Align2::RIGHT_CENTER, count, FontId::proportional(12.5), DARK.faint);
            let path = if path.is_empty() { name(path).to_string() } else { store::display_group(path) };
            let label = theme::elided(ui, &path, FontId::proportional(13.0), DARK.muted, right.left() - rect.left() - 35.0);
            Icon::FolderOpen.paint(ui.painter(), Rect::from_center_size(rect.left_center() + vec2(8.0, 0.0), Vec2::splat(15.0)), DARK.lilac);
            if label.elided {
                ui.interact(rect, id.with("path"), Sense::hover()).on_hover_text(path);
            }
            ui.painter().galley(rect.left_center() + vec2(23.0, -label.size().y / 2.0), label, DARK.muted);
        }
        submit && self.selected().is_some()
    }

    fn list(&mut self, ui: &mut Ui, contents: &Contents, height: f32) {
        ui.set_height(height);
        ui.set_width(ui.available_width());
        if self.visible.is_empty() {
            ui.painter().text(ui.max_rect().center(), Align2::CENTER_CENTER, "No matching groups", FontId::proportional(14.0), DARK.muted);
            return;
        }
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut area = egui::ScrollArea::vertical().id_salt("groups").auto_shrink(false).max_height(height);
        if std::mem::take(&mut self.reveal)
            && let Some(row) = self.visible.iter().position(|&index| index == self.current)
        {
            let top = row as f32 * ROW;
            area = area.vertical_scroll_offset(self.offset.min(top).max(top + ROW - height));
        }
        let mut toggle = None;
        let result = area.show_rows(ui, ROW, self.visible.len(), |ui, rows| {
            for row in rows {
                let index = self.visible[row];
                let path = &contents.groups[index].0;
                let tree = self.browsing();
                let open = (tree && branch(contents, index)).then(|| self.expanded.contains(&index));
                let (clicked, fold) = group_row(ui, path, tree, open, self.current == index);
                if fold {
                    toggle = Some(index);
                } else if clicked {
                    self.current = index;
                }
                self.focus |= fold || clicked;
            }
        });
        self.offset = result.state.clamped_offset().y;
        if let Some(index) = toggle {
            self.toggle(contents, index);
        }
    }
}

fn group_row(ui: &mut Ui, path: &[String], tree: bool, open: Option<bool>, selected: bool) -> (bool, bool) {
    let (rect, row) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::CLICK);
    let rect = rect.shrink2(vec2(1.0, 1.0));
    let painter = ui.painter();
    let level = if tree { path.len().min(12) } else { 0 };
    let arrow = rect.left_center() + vec2(14.0 + level as f32 * 18.0, 0.0);
    let fold = open.map(|_| ui.interact(Rect::from_center_size(arrow, Vec2::splat(26.0)), row.id.with("fold"), Sense::CLICK));
    let hovered = row.hovered() || fold.as_ref().is_some_and(egui::Response::hovered);
    if selected || hovered {
        painter.rect_filled(rect, 5, if selected { DARK.selected } else { DARK.hover });
    }
    let accent = if selected { DARK.accent } else { DARK.lilac };
    if let Some(expanded) = open {
        let icon = if expanded { Icon::Down } else { Icon::Right };
        icon.paint(painter, Rect::from_center_size(arrow, Vec2::splat(15.0)), DARK.muted);
    }
    for depth in 1..=level {
        let color = if depth == 1 { DARK.border } else { DARK.border.gamma_multiply(0.5) };
        painter.vline(arrow.x - depth as f32 * 18.0, rect.expand(1.0).y_range(), Stroke::new(1.0, color));
    }
    let folder = if open == Some(true) { Icon::FolderOpen } else { Icon::Folder };
    let center = arrow + vec2(if tree { 21.0 } else { 3.0 }, 0.0);
    folder.paint(painter, Rect::from_center_size(center, Vec2::splat(16.0)), accent);
    let left = center.x + 16.0;
    let available = rect.right() - left - 34.0;
    let parent = !tree && path.len() > 1;
    let label = theme::elided(ui, name(path), theme::medium(13.5), DARK.text, if parent { available * 0.6 } else { available });
    let mut truncated = label.elided;
    let parent_x = left + label.size().x + 12.0;
    painter.galley(egui::pos2(left, center.y - label.size().y / 2.0), label, DARK.text);
    if parent {
        let text = store::display_group(&path[..path.len() - 1]);
        let context = theme::elided(ui, &text, FontId::proportional(12.5), DARK.faint, available - (parent_x - left));
        truncated |= context.elided;
        painter.galley(egui::pos2(parent_x, center.y - context.size().y / 2.0), context, DARK.faint);
    }
    if selected {
        Icon::Check.paint(painter, Rect::from_center_size(rect.right_center() - vec2(16.0, 0.0), Vec2::splat(15.0)), DARK.accent);
    }
    if truncated {
        row.clone().on_hover_text(store::display_group(path));
    }
    (row.clicked(), fold.is_some_and(|response| response.clicked()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contents() -> Contents {
        let paths =
            ["", "Engineering", "Engineering/Production", "Engineering/Production/Servers", "Clients", "Clients/Servers", "Clients/Servers/Old", "Archive"];
        Contents { groups: paths.into_iter().map(|path| (path.split_terminator('/').map(str::to_owned).collect(), Vec::new())).collect() }
    }

    #[test]
    fn tree_opens_at_configured_group_and_folds_to_parent() {
        let db = contents();
        let mut picker = GroupPicker::new(&db, &db.groups[3].0);
        assert_eq!(picker.visible, [0, 1, 2, 3, 4, 7]);
        assert_eq!(picker.selected(), Some(3));
        picker.navigate(&db, Key::ArrowLeft);
        assert_eq!(picker.selected(), Some(2));
        picker.navigate(&db, Key::ArrowLeft);
        assert_eq!(picker.visible, [0, 1, 2, 4, 7]);
        picker.navigate(&db, Key::ArrowRight);
        assert_eq!(picker.selected(), Some(2));
        picker.navigate(&db, Key::ArrowRight);
        assert_eq!(picker.selected(), Some(3));
        picker.toggle(&db, 1);
        assert_eq!(picker.selected(), Some(1));
        assert_eq!(picker.visible, [0, 1, 4, 7]);
    }

    #[test]
    fn search_ranks_names_before_descendants_and_reveals_choice_on_clear() {
        let db = contents();
        let mut picker = GroupPicker::new(&db, &[]);
        picker.query = "sERv".into();
        picker.filter(&db);
        assert_eq!(picker.visible, [3, 5, 6]);
        picker.navigate(&db, Key::ArrowDown);
        picker.query.clear();
        picker.filter(&db);
        assert_eq!(picker.selected(), Some(5));
        assert_eq!(picker.visible, [0, 1, 4, 5, 7]);
        picker.query = " Eng / prod ser ".into();
        picker.filter(&db);
        assert_eq!(picker.visible, [3]);
        assert_eq!(picker.selected(), Some(3));
    }

    #[test]
    fn no_match_cannot_be_confirmed() {
        let db = contents();
        let mut picker = GroupPicker::new(&db, &[]);
        picker.query = "missing".into();
        picker.filter(&db);
        picker.navigate(&db, Key::ArrowDown);
        assert_eq!(picker.selected(), None);
        picker.query.clear();
        picker.filter(&db);
        assert_eq!(picker.selected(), Some(0));
        assert_eq!(GroupPicker::new(&Contents::default(), &[]).selected(), None);
    }
}
