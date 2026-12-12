//! One independent job per linked file. Poll the actual content, since a
//! network share need not report changes to local filesystem watchers.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use egui::{Align, Layout, RichText, TextEdit, Ui};
use similar::{ChangeTag, TextDiff};
use sshore_core::config::ConfigFile;
use sshore_core::edit::Loaded;
use sshore_core::hosts::Hosts;
use sshore_core::sync::{Action, Job, Review, Status, target};

use crate::app::{self, Selection, Sshore, display_path};
use crate::icons::Icon;
use crate::page::Page;
use crate::theme::{self, DARK, Kind};

pub(crate) enum Done {
    Picked(u64, Option<PathBuf>),
    Finished(Box<Finished>),
}

pub(crate) struct Finished {
    path: PathBuf,
    actual: Option<ConfigFile>,
    result: Result<Status, String>,
    explicit: bool,
}

#[derive(Default)]
pub(crate) struct Manager {
    slots: HashMap<PathBuf, Slot>,
}

struct Slot {
    result: Result<Status, String>,
    busy: bool,
    due: Instant,
    pending: bool,
    linking: bool,
}

impl Slot {
    fn new() -> Self {
        Self { result: Ok(Status::Linked), busy: false, due: Instant::now(), pending: false, linking: false }
    }

    fn label(&self) -> &'static str {
        match &self.result {
            Ok(Status::Confirm) => "Confirm link",
            Ok(Status::Paused) => "Sync paused",
            Ok(Status::Missing) => "Target unavailable",
            Ok(Status::Review(_)) => "Review changes",
            Ok(Status::Synced) if !self.pending => "Synced",
            Err(_) => "Sync failed",
            _ => "Syncing…",
        }
    }
}

impl Manager {
    pub(crate) fn attention(&self, path: &Path) -> bool {
        self.slots.get(path).is_some_and(|s| matches!(s.result, Err(_) | Ok(Status::Missing | Status::Review(_) | Status::Confirm)))
    }

    // A save or external edit should not wait for the next polling interval.
    pub(crate) fn changed(&mut self, old: &Hosts, new: &Hosts) {
        for file in new.files() {
            if let Some(slot) = self.slots.get_mut(file.path())
                && old.file_index(file.path()).is_none_or(|i| old.files()[i].config() != file.config())
            {
                slot.pending = true;
            }
        }
        self.slots.retain(|path, slot| slot.busy || new.file_index(path).is_some_and(|i| target(new.files()[i].config()).is_some()));
    }
}

impl Sshore {
    fn start_sync(&mut self, path: &Path, action: Action, explicit: bool) {
        let Some(index) = self.hosts().file_index(path) else { return };
        let job = Job {
            path: path.into(),
            expected: target(self.hosts().files()[index].config()).map(String::from),
            configs: self.hosts().files().iter().map(|f| f.path().to_owned()).collect(),
            passwords: self.settings.store.is_some(),
        };
        let slot = self.sync.slots.entry(path.into()).or_insert_with(Slot::new);
        if slot.busy {
            return;
        }
        slot.busy = true;
        slot.linking |= matches!(action, Action::Link(_));
        slot.pending = false;
        if explicit {
            slot.result = Ok(Status::Linked);
        }
        self.worker.spawn(move || {
            let result = job.run(action);
            let actual = Loaded::read(&job.path).ok().map(|l| l.config);
            app::Done::Sync(Done::Finished(Box::new(Finished { path: job.path, result, actual, explicit })))
        });
    }

    pub(crate) fn tick_sync(&mut self, ctx: &egui::Context, dialog: Option<&Path>) {
        let now = Instant::now();
        let mut start = Vec::new();
        for file in self.hosts().files() {
            if target(file.config()).is_none() {
                continue;
            }
            let path = file.path();
            let slot = self.sync.slots.get(path);
            if slot.is_some_and(|s| s.busy) {
                continue;
            }
            if dialog == Some(path)
                || self.page.as_ref().is_some_and(|p| {
                    p.changed()
                        && match p {
                            Page::Host(h) => h.edits(path),
                            Page::File(f) => f.path() == path,
                        }
                })
            {
                continue;
            }
            if let Some(slot) = slot
                && !slot.pending
                && slot.due > now
            {
                ctx.request_repaint_after(slot.due - now);
            } else {
                start.push((path.to_owned(), slot.is_some_and(|s| s.pending)));
            }
        }
        for (path, pending) in start {
            self.start_sync(&path, Action::Check, pending);
        }
    }

    pub(crate) fn finish_sync(&mut self, finished: Finished) {
        let Finished { path, result, actual, explicit } = finished;
        if let Some(index) = self.hosts().file_index(&path)
            && actual.as_ref().is_some_and(|a| a != self.hosts().files()[index].config())
        {
            self.reload_quietly();
        }
        let selected = matches!(&self.selected, Some(Selection::File(p)) if p == &path);
        if explicit {
            let issue = match &result {
                Err(e) => Some(e.as_str()),
                Ok(Status::Missing) if !selected => Some("Shared file unavailable. Check the mount or create the shared file."),
                Ok(Status::Review(_)) if !selected => Some("Review changes on the file page to finish syncing."),
                _ => None,
            };
            if let Some(message) = issue {
                self.error(format!("{} didn’t sync. {message}", display_path(&path)));
            }
        }
        if actual.as_ref().is_some_and(|file| target(file).is_none()) || self.hosts().file_index(&path).is_none() {
            self.sync.slots.remove(&path);
            return;
        }
        let Some(slot) = self.sync.slots.get_mut(&path) else { return };
        let delay = match result {
            Ok(Status::Linked) => 0,
            Ok(Status::Synced) => 3,
            _ => 8,
        };
        slot.busy = false;
        slot.due = Instant::now() + Duration::from_secs(delay);
        let open = slot.linking && matches!(result, Ok(Status::Missing | Status::Review(_)));
        slot.linking &= matches!(result, Ok(Status::Linked));
        slot.result = result;
        if open && selected && self.can_open_sync() {
            self.open_sync(&path);
        }
    }

    pub(crate) fn sync_row(&mut self, ui: &mut Ui, path: &Path, dirty: bool) {
        let Some(index) = self.hosts().file_index(path) else { return };
        let Some(name) = target(self.hosts().files()[index].config()) else { return };
        let slot = self.sync.slots.get(path);
        let busy = slot.is_some_and(|s| s.busy);
        let warning = self.sync.attention(path);
        ui.add_space(12.0);
        let clicked = ui
            .horizontal(|ui| {
                let label = slot.map_or("Syncing…", Slot::label);
                let response = theme::button_enabled(ui, !dirty && !busy, Kind::Secondary, Some(if warning { Icon::Alert } else { Icon::Refresh }), label)
                    .on_disabled_hover_text(if dirty { "Save or discard your changes first" } else { "Checking both files" });
                ui.add(egui::Label::new(RichText::new(name).color(if warning { DARK.warning } else { DARK.faint }).size(13.0)).truncate()).on_hover_text(name);
                response.clicked()
            })
            .inner;
        if let Some(Err(message)) = slot.map(|s| &s.result) {
            theme::note(ui, message, DARK.warning);
        }
        if clicked {
            self.open_sync(path);
        }
    }

    pub(crate) fn open_sync(&mut self, path: &Path) {
        let Some(index) = self.hosts().file_index(path) else { return };
        let name = target(self.hosts().files()[index].config());
        let slot = self.sync.slots.get(path);
        let review = match slot.map(|s| &s.result) {
            Some(Ok(Status::Review(r))) => Some(Resolution::new(r.clone())),
            _ => None,
        };
        let original = name.map(str::to_owned);
        let id = self.next_job();
        self.show_sync(Dialog { id, path: path.into(), name: original.clone().unwrap_or_default(), original, review, focus: true });
    }
}

pub(crate) struct Dialog {
    id: u64,
    pub(crate) path: PathBuf,
    original: Option<String>,
    name: String,
    review: Option<Resolution>,
    focus: bool,
}

impl Dialog {
    pub(crate) fn picked(&mut self, id: u64, path: Option<PathBuf>) {
        if id == self.id
            && let Some(path) = path
        {
            self.name = path.to_string_lossy().into_owned();
        }
    }

    pub(crate) fn show(&mut self, app: &mut Sshore, ctx: &egui::Context) -> bool {
        let mut action = None;
        let mut close = false;
        let width = if self.review.is_some() { 740.0 } else { 500.0_f32 }.min(ctx.content_rect().width() - 70.0);
        let modal = egui::Modal::new(egui::Id::unique(("sync", self.id))).frame(theme::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(width);
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.spacing_mut().scroll.fade.strength = 0.0;
            let fields = egui::ScrollArea::vertical().id_salt(("fields", self.review.is_some())).max_height(ctx.content_rect().height() - 172.0);
            if let Some(review) = &mut self.review {
                close = theme::dialog_title(ui, "Review sync changes");
                fields.show(ui, |ui| {
                    theme::note(ui, &format!("{}  ↔  {}", display_path(&self.path), self.name), DARK.muted);
                    review.show(ui);
                });
                let settings = theme::footer(ui, |ui| {
                    if theme::button_enabled(ui, review.invalid.is_none(), Kind::Primary, Some(Icon::Check), "Apply to both").clicked() {
                        action = Some(Action::Apply(review.snapshot.clone(), review.result.clone()));
                    }
                    theme::button(ui, Kind::Secondary, None, "Sync settings").clicked()
                });
                if settings {
                    self.review = None;
                }
                return;
            }
            close = theme::dialog_title(ui, "Sync file");
            let status = app.sync.slots.get(&self.path).map(|s| &s.result);
            let confirm = matches!(status, Some(Ok(Status::Confirm)));
            let missing = matches!(status, Some(Ok(Status::Missing)));
            let paused = matches!(status, Some(Ok(Status::Paused)));
            fields.show(ui, |ui| {
                theme::field(ui, "Local copy", "", |ui| {
                    ui.label(display_path(&self.path));
                });
                theme::field(ui, "Shared file", "Changes sync both ways. SSH always reads the local copy. Only link a file you trust.", |ui| {
                    let edit = TextEdit::singleline(&mut self.name).hint_text("Absolute path to a shared config");
                    let (response, pick) = theme::text_edit_with(ui, edit, None, Some((Icon::FolderOpen, "Choose file")), ui.available_width());
                    if std::mem::take(&mut self.focus) && self.original.is_none() {
                        response.request_focus();
                    }
                    if pick {
                        let id = self.id;
                        let pick = rfd::AsyncFileDialog::new().pick_file();
                        app.worker.spawn(move || app::Done::Sync(Done::Picked(id, pollster::block_on(pick).map(|p| p.path().to_owned()))));
                    }
                });
                let changed = self.original.as_deref() != Some(self.name.trim());
                if !changed && missing {
                    theme::note(ui, "Shared file missing. Check that the drive is mounted before creating a copy here.", DARK.warning);
                } else if !changed && confirm {
                    theme::note(ui, "Confirm this link before sshore accesses the shared path.", DARK.warning);
                } else if let Some(Err(error)) = status {
                    theme::note(ui, error, DARK.warning);
                }
            });
            let changed = self.original.as_deref() != Some(self.name.trim());
            theme::footer(ui, |ui| {
                let label = if changed || confirm {
                    "Link file"
                } else if paused {
                    "Resume"
                } else {
                    "Sync now"
                };
                if theme::button_enabled(ui, !self.name.trim().is_empty(), Kind::Primary, None, label).clicked() {
                    action = Some(if changed || confirm {
                        Action::Link(self.name.clone())
                    } else if paused {
                        Action::Pause(false)
                    } else {
                        Action::Check
                    });
                }
                if !changed && !confirm && !paused {
                    if missing && theme::button(ui, Kind::Secondary, None, "Create copy").clicked() {
                        action = Some(Action::Create);
                    }
                    if theme::button(ui, Kind::Secondary, None, "Pause").clicked() {
                        action = Some(Action::Pause(true));
                    }
                }
                if self.original.is_some()
                    && theme::button(ui, Kind::Secondary, None, "Disconnect").on_hover_text("Keep both files and remove the local link").clicked()
                {
                    action = Some(Action::Disconnect);
                }
            });
        });
        if let Some(action) = action {
            let current = app.hosts().file_index(&self.path).and_then(|i| target(app.hosts().files()[i].config()));
            if current != self.original.as_deref() {
                app.error("The sync link changed. Open the file again.");
            } else {
                app.start_sync(&self.path, action, true);
            }
            return false;
        }
        !close && !modal.should_close()
    }
}

struct Resolution {
    snapshot: Box<Review>,
    choices: Vec<bool>,
    result: String,
    diff: Vec<(ChangeTag, String)>,
    edited: bool,
    invalid: Option<String>,
}

impl Resolution {
    fn new(snapshot: Box<Review>) -> Self {
        let choices = vec![false; snapshot.merge.conflicts.len()];
        let result = snapshot.merge.resolve(&choices);
        let changes = TextDiff::configure().timeout(Duration::from_millis(30)).diff_lines(&snapshot.local, &snapshot.shared);
        let mut diff = Vec::new();
        for group in changes.grouped_ops(3) {
            if !diff.is_empty() || group[0].old_range().start > 0 {
                diff.push((ChangeTag::Equal, "…".into()));
            }
            for op in group {
                diff.extend(changes.iter_changes(&op).map(|c| (c.tag(), c.value().trim_end_matches('\n').to_string())));
            }
        }
        let invalid = sshore_core::sync::validate(&result).err();
        Self { snapshot, choices, result, diff, edited: false, invalid }
    }

    fn show(&mut self, ui: &mut Ui) {
        let initial = self.result.clone();
        ui.label(self.snapshot.reason);
        ui.add_space(4.0);
        ui.label(RichText::new("− Local     + Shared").font(theme::medium(13.0)));
        egui::ScrollArea::both().id_salt("comparison").max_height(156.0).auto_shrink([false, true]).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            for (tag, line) in &self.diff {
                let (prefix, color) = match tag {
                    ChangeTag::Delete => ("−", DARK.accent),
                    ChangeTag::Insert => ("+", DARK.lilac),
                    ChangeTag::Equal => (" ", DARK.faint),
                };
                ui.label(RichText::new(format!("{prefix} {line}")).monospace().color(color));
            }
        });
        if let Some(base) = &self.snapshot.base {
            ui.collapsing("Last common version", |ui| {
                ui.monospace(base);
            });
        }
        let mut refresh = false;
        ui.add_enabled_ui(!self.edited, |ui| {
            for (i, conflict) in self.snapshot.merge.conflicts.iter().enumerate() {
                ui.push_id(i, |ui| {
                    ui.label(RichText::new(&conflict.label).font(theme::medium(13.0)));
                    if self.snapshot.base.is_some() {
                        if conflict.original.lines().count() == 1 {
                            theme::note(ui, &format!("Previously    {}", conflict.original.trim()), DARK.faint);
                        }
                        let description = |s: &str| if s.is_empty() { "(removed)".into() } else { s.trim_end().to_owned() };
                        ui.columns(2, |cols| {
                            cols[0].monospace(description(&conflict.local));
                            cols[1].monospace(description(&conflict.shared));
                        });
                    }
                    refresh |= theme::segmented(ui, &mut self.choices[i], &[(false, "Keep local"), (true, "Use shared")]);
                });
            }
        });
        if refresh {
            self.result = self.snapshot.merge.resolve(&self.choices);
        }
        ui.add_space(5.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Result for both files").font(theme::medium(13.0)));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.edited && ui.link("Reset edits").clicked() {
                    self.result = self.snapshot.merge.resolve(&self.choices);
                    self.edited = false;
                } else if !self.edited && self.snapshot.base.is_some() {
                    for (label, text) in [("All shared", &self.snapshot.shared), ("All local", &self.snapshot.local)] {
                        if ui.link(label).clicked() {
                            self.result = text.clone();
                            self.edited = true;
                        }
                    }
                }
            });
        });
        let before = self.result.clone();
        egui::ScrollArea::vertical().id_salt("result").max_height(172.0).show(ui, |ui| {
            theme::code_edit(ui, "sync_result", &mut self.result, "Empty file");
        });
        self.edited |= before != self.result;
        if initial != self.result {
            self.invalid = sshore_core::sync::validate(&self.result).err();
        }
        if let Some(message) = &self.invalid {
            theme::note(ui, message, DARK.danger);
        }
    }
}
