//! The dialog behind the lock button: unlock the linked KeePass database, link one, or (when
//! unlocked) see it, change it and lock it.

use std::path::PathBuf;

use egui::{Align, Id, Layout, Response, RichText, TextEdit, Ui};
use sshore_core::keyring::{self, Retention};
use sshore_core::store::{self, Decrypted, StoreConfig, StoreKey};

use crate::app::{self, Lock, Sshore, display_path};
use crate::group_picker::GroupPicker;
use crate::icons::Icon;
use crate::theme::{self, Kind};

/// Background results for the dialog; dropped when it closed meanwhile.
pub(crate) enum Done {
    Opened { job: u64, database: PathBuf, keyfile: Option<PathBuf>, group: Vec<String>, unlock: bool, opened: Result<Decrypted, String> },
    Picked { target: Target, path: Option<PathBuf> },
}

#[derive(Clone, Copy)]
pub(crate) enum Target {
    Database,
    Keyfile,
}

enum Mode {
    /// The linked database is unlocked: show it, offer Change and Lock.
    Status,
    /// A database is linked but locked: ask for its password.
    Unlock,
    /// Choose and open a database.
    Link,
    /// Pick one of the opened database's groups before saving the link.
    Groups(Box<Opened>),
}

/// The picker and the exact database it was opened for.
struct Opened {
    decrypted: Decrypted,
    config: StoreConfig,
    picker: GroupPicker,
    /// Opened with the key the app already holds; saving changes only the link.
    reused_key: bool,
}

impl Opened {
    fn new(decrypted: Decrypted, config: StoreConfig, reused_key: bool) -> Box<Self> {
        let picker = GroupPicker::new(&decrypted.contents, &config.group);
        Box::new(Self { decrypted, config, picker, reused_key })
    }
}

pub(crate) struct StoreDialog {
    mode: Mode,
    retention: UnlockChoice,
    database: String,
    keyfile: String,
    password: String,
    show_password: bool,
    error: Option<String>,
    /// The database open running in the background.
    busy: Option<u64>,
    /// Focus the first input at the next frame.
    focus: bool,
}

impl StoreDialog {
    pub(crate) fn new(app: &Sshore) -> Self {
        let config = app.settings.store.as_ref();
        let mode = match (&app.lock, config) {
            (Lock::Unlocked(_), Some(_)) => Mode::Status,
            (_, Some(_)) => Mode::Unlock,
            (_, None) => Mode::Link,
        };
        let path_value = |path: Option<&PathBuf>| path.map(|path| display_path(path)).unwrap_or_default();
        Self {
            mode,
            retention: UnlockChoice::new(app.settings.keepass_unlock),
            database: path_value(config.map(|config| &config.database)),
            keyfile: path_value(config.and_then(|config| config.keyfile.as_ref())),
            password: String::new(),
            show_password: false,
            error: None,
            busy: None,
            focus: true,
        }
    }

    fn title(&self) -> &'static str {
        match self.mode {
            Mode::Status => "KeePass",
            Mode::Unlock => "Unlock KeePass",
            Mode::Link => "Link a KeePass database",
            Mode::Groups(_) => "Choose a group",
        }
    }

    /// Shows the dialog; false once it closed.
    pub(crate) fn show(&mut self, app: &mut Sshore, ctx: &egui::Context) -> bool {
        // The group picker can hold a clone of the unlocked database when the keyring expires.
        let requires_unlock = matches!(self.mode, Mode::Status) || matches!(&self.mode, Mode::Groups(opened) if opened.reused_key);
        if requires_unlock && !matches!(app.lock, Lock::Unlocked(_)) {
            return false;
        }
        let modal = egui::Modal::new(Id::unique("store")).frame(theme::dialog_frame(ctx).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(496.0);
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.spacing_mut().scroll.fade.strength = 0.0;
            let bottom = ui.cursor().top() + (ctx.content_rect().height() - 66.0).min(500.0);
            let close = ui
                .horizontal(|ui| {
                    ui.label(RichText::new(self.title()).font(theme::medium(18.0)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let close = theme::icon_button(ui, Icon::Close, "Close").clicked();
                        if let Mode::Groups(opened) = &self.mode {
                            let file = opened.config.database.file_name().unwrap_or_default().to_string_lossy();
                            ui.add(egui::Label::new(RichText::new(file.as_ref()).size(13.0).color(theme::DARK.faint)).truncate())
                                .on_hover_text(display_path(&opened.config.database));
                        }
                        close
                    })
                    .inner
                })
                .inner;
            if close {
                return false;
            }
            ui.add_space(6.0);
            let read_only = match (&self.mode, &app.lock) {
                (Mode::Groups(opened), _) => opened.decrypted.read_only(),
                (Mode::Status, Lock::Unlocked(unlocked)) => unlocked.decrypted.read_only(),
                _ => None,
            };
            if let Some(reason) = read_only {
                ui.horizontal_top(|ui| {
                    theme::icon(ui, Icon::Info, 16.0, theme::DARK.warning);
                    theme::note(ui, reason, theme::DARK.warning);
                });
            }
            if let Some(error) = self.error.as_deref().or_else(|| app.keyring_warning()) {
                egui::ScrollArea::vertical().id_salt("error").max_height(48.0).min_scrolled_height(20.0).show(ui, |ui| {
                    ui.horizontal_top(|ui| {
                        theme::icon(ui, Icon::Alert, 16.0, theme::DARK.danger);
                        theme::note(ui, error, theme::DARK.danger);
                    });
                });
            }

            // Only the body can scroll. Keep both the title and actions in reach.
            let height = bottom - ui.cursor().top() - theme::CONTROL_HEIGHT - 18.0;
            let body = egui::ScrollArea::vertical().id_salt("fields").max_height(height);
            let enabled = self.busy.is_none();
            match &mut self.mode {
                Mode::Status => {
                    body.show(ui, |ui| self.status(app, ui));
                    self.status_actions(app, ui)
                }
                Mode::Unlock => {
                    let enter = body.show(ui, |ui| ui.add_enabled_ui(enabled, |ui| self.unlock(app, ui)).inner).inner;
                    self.footer(app, ui, "Unlock", Some("Change…"), enter)
                }
                Mode::Link => {
                    let enter = body.show(ui, |ui| ui.add_enabled_ui(enabled, |ui| self.link(app, ui)).inner).inner;
                    self.footer(app, ui, "Open database", app.settings.store.is_some().then_some("Unlink"), enter)
                }
                Mode::Groups(opened) => {
                    let enter = opened.picker.show(ui, &opened.decrypted.contents, height);
                    let enabled = opened.picker.selected().is_some();
                    let back = if opened.reused_key { "Change database" } else { "Back" };
                    let (back, confirm) = theme::footer(ui, |ui| {
                        let confirm = theme::button_enabled(ui, enabled, Kind::Primary, Some(Icon::Check), "Use group").clicked();
                        let back = ui
                            .with_layout(Layout::left_to_right(Align::Center), |ui| {
                                let clicked = theme::button(ui, Kind::Secondary, Some(Icon::Back), back).clicked();
                                ui.add_space(5.0);
                                let hint = if !enabled {
                                    "Esc  Clear search"
                                } else if opened.picker.browsing() && !opened.reused_key {
                                    "↑ ↓ Move    ← → Folders    Enter Select"
                                } else {
                                    "↑ ↓ Move    Enter Select"
                                };
                                ui.label(RichText::new(hint).size(12.0).color(theme::DARK.faint));
                                clicked
                            })
                            .inner;
                        (back, confirm)
                    });
                    if back {
                        self.mode = Mode::Link;
                        self.focus = true;
                        self.error = None;
                    } else if confirm || enter {
                        return self.save(app);
                    }
                    true
                }
            }
        });
        modal.inner && !modal.should_close()
    }

    /// Applies a background result; false when that closed the dialog.
    pub(crate) fn apply(&mut self, done: Done, app: &mut Sshore) -> bool {
        match done {
            Done::Picked { target, path } => {
                if let Some(path) = path {
                    *match target {
                        Target::Database => &mut self.database,
                        Target::Keyfile => &mut self.keyfile,
                    } = display_path(&path);
                    self.error = None;
                }
                true
            }
            Done::Opened { job, .. } if Some(job) != self.busy => true,
            Done::Opened { database, keyfile, group, unlock, opened, .. } => {
                self.busy = None;
                match opened {
                    Err(err) => {
                        self.error = Some(err);
                        true
                    }
                    Ok(decrypted) if unlock && decrypted.contents.entries(&group).is_some() => {
                        let result = self.configure(app, StoreConfig { database, keyfile, group }, Some(decrypted));
                        self.finish(result)
                    }
                    Ok(decrypted) => {
                        if unlock {
                            self.error = Some(format!("The group {} no longer exists; choose another.", store::display_group(&group)));
                        }
                        self.show_password = false;
                        self.mode = Mode::Groups(Opened::new(decrypted, StoreConfig { database, keyfile, group }, false));
                        true
                    }
                }
            }
        }
    }

    fn status(&self, app: &Sshore, ui: &mut Ui) {
        let (Lock::Unlocked(unlocked), Some(config)) = (&app.lock, &app.settings.store) else { return };
        let entries = match unlocked.decrypted.contents.entries(&config.group) {
            Some(entries) => entries.len().to_string(),
            None => "group not found".into(),
        };
        let kept = match unlocked.lease.mode() {
            _ if app.updating_keyring() => "Updating…".into(),
            Retention::MemoryOnly => "Memory only · until sshore closes".into(),
            Retention::Persistent => "Persistent · until you lock it".into(),
            Retention::Timed { minutes } if minutes.is_multiple_of(60) => format!("{} h from unlock", minutes / 60),
            Retention::Timed { minutes } => format!("{minutes} min from unlock"),
        };
        let mut items =
            vec![("Database", display_path(&config.database)), ("Group", store::display_group(&config.group)), ("Entries", entries), ("Stays unlocked", kept)];
        if let Some(keyfile) = &config.keyfile {
            items.push(("Key file", display_path(keyfile)));
        }
        theme::properties(ui, &items);
    }

    fn status_actions(&mut self, app: &mut Sshore, ui: &mut Ui) -> bool {
        let (lock, change, duration) = theme::footer(ui, |ui| {
            let lock = theme::button(ui, Kind::Primary, Some(Icon::Lock), "Lock").clicked();
            let change = theme::button(ui, Kind::Secondary, None, "Change…").clicked();
            (lock, change, theme::button(ui, Kind::Secondary, None, "Lock duration…").clicked())
        });
        if duration {
            app.open_settings();
            return false;
        }
        if lock {
            app.lock();
            return false;
        }
        if change {
            // the group can change without the password, the database with it
            if let (Lock::Unlocked(unlocked), Some(config)) = (&app.lock, &app.settings.store) {
                self.mode = Mode::Groups(Opened::new(unlocked.decrypted.clone(), config.clone(), true));
            }
        }
        true
    }

    fn unlock(&mut self, app: &mut Sshore, ui: &mut Ui) -> bool {
        let Some(config) = app.settings.store.clone() else { return false };
        let mut items = vec![("Database", display_path(&config.database)), ("Group", store::display_group(&config.group))];
        if let Some(keyfile) = &config.keyfile {
            items.push(("Key file", display_path(keyfile)));
        }
        theme::properties(ui, &items);
        ui.add_space(12.0);
        let mut enter = false;
        theme::field(ui, "Password", "", |ui| enter = self.password_input(ui, true));
        self.retention.show(ui) || enter
    }

    fn link(&mut self, app: &mut Sshore, ui: &mut Ui) -> bool {
        let focus_database = self.database.is_empty();
        let mut enter = false;
        theme::field(ui, "Database", "", |ui| enter |= self.path_input(app, ui, Target::Database, focus_database));
        theme::field(ui, "Key file (optional)", "", |ui| enter |= self.path_input(app, ui, Target::Keyfile, false));
        theme::field(ui, "Password", "", |ui| enter |= self.password_input(ui, !focus_database));
        self.retention.show(ui) || enter
    }

    /// Focuses `response` when the dialog just opened or changed mode and it is the `target`.
    fn take_focus(&mut self, target: bool, response: &Response) {
        if self.focus && target {
            response.request_focus();
            self.focus = false;
        }
    }

    /// The password with a button showing it; returns whether Enter was pressed in it.
    fn password_input(&mut self, ui: &mut Ui, focus: bool) -> bool {
        let (icon, tip) = if self.show_password { (Icon::EyeOff, "Hide the password") } else { (Icon::Eye, "Show the password") };
        let edit = TextEdit::singleline(&mut self.password).password(!self.show_password);
        let (response, toggle) = theme::text_edit_with(ui, edit, None, Some((icon, tip)), ui.available_width());
        if toggle {
            self.show_password = !self.show_password;
        }
        self.take_focus(focus, &response);
        app::submitted(&response)
    }

    /// A path with a button choosing it; returns whether Enter was pressed in it.
    fn path_input(&mut self, app: &Sshore, ui: &mut Ui, target: Target, focus: bool) -> bool {
        let faint = theme::DARK.faint;
        let (text, hint) = match target {
            Target::Database => (&mut self.database, "~/Passwords.kdbx"),
            Target::Keyfile => (&mut self.keyfile, "None"),
        };
        let edit = TextEdit::singleline(text).hint_text(RichText::new(hint).color(faint));
        let (response, browse) = theme::text_edit_with(ui, edit, None, Some((Icon::FolderOpen, "Choose a file")), ui.available_width());
        if browse {
            // created here: macOS wants dialogs made on the main thread
            let dialog = rfd::AsyncFileDialog::new().pick_file();
            app.worker.spawn(move || {
                let path = pollster::block_on(dialog).map(|file| file.path().to_path_buf());
                app::Done::Dialog(Done::Picked { target, path })
            });
        }
        self.take_focus(focus, &response);
        app::submitted(&response)
    }

    /// The form buttons: `action`, and `other` (Change… or Unlink).
    fn footer(&mut self, app: &mut Sshore, ui: &mut Ui, action: &str, other: Option<&str>, enter: bool) -> bool {
        let busy = self.busy.is_some();
        let (submit, other_clicked) = theme::footer(ui, |ui| {
            let submit = theme::button_enabled(ui, !busy && self.retention.value().is_some(), Kind::Primary, None, action).clicked();
            let other = other.is_some_and(|label| theme::button_enabled(ui, !busy, Kind::Secondary, None, label).clicked());
            if busy {
                ui.add(egui::Spinner::new().size(16.0));
            }
            (submit, other)
        });
        if other_clicked {
            if matches!(self.mode, Mode::Unlock) {
                self.mode = Mode::Link;
                self.error = None;
                self.focus = true;
                return true;
            }
            let result = app.unlink();
            return self.finish(result);
        }
        if (submit || enter) && !busy && self.retention.value().is_some() {
            return self.submit(app);
        }
        true
    }

    fn config_from_inputs(&self) -> Result<(PathBuf, Option<PathBuf>), String> {
        let database = self.database.trim();
        if database.is_empty() {
            return Err("choose the database file".into());
        }
        let keyfile = self.keyfile.trim();
        Ok((expand_home(database), (!keyfile.is_empty()).then(|| expand_home(keyfile))))
    }

    /// The footer's action; false when it closed the dialog.
    fn submit(&mut self, app: &mut Sshore) -> bool {
        self.error = None;
        match self.mode {
            Mode::Status | Mode::Groups(_) => true,
            Mode::Unlock => {
                let Some(config) = app.settings.store.clone() else { return false };
                self.open_database(app, config.database, config.keyfile, config.group, true);
                true
            }
            Mode::Link => {
                match self.config_from_inputs() {
                    Ok((database, keyfile)) => {
                        let group = app.settings.store.as_ref().map(|config| config.group.clone()).unwrap_or_default();
                        self.open_database(app, database, keyfile, group, false);
                    }
                    Err(err) => self.error = Some(err),
                }
                true
            }
        }
    }

    /// Opens the database in the background, then lets the group be chosen with `group`
    /// preselected. With `unlock`, finishes right away instead when `group` exists.
    fn open_database(&mut self, app: &mut Sshore, database: PathBuf, keyfile: Option<PathBuf>, group: Vec<String>, unlock: bool) {
        let key = match StoreKey::new(&self.password, keyfile.as_deref()) {
            Ok(key) => key,
            Err(err) => {
                self.error = Some(err);
                return;
            }
        };
        let job = app.next_job();
        self.busy = Some(job);
        app.worker.spawn(move || {
            let opened = Decrypted::open(&database, &key);
            app::Done::Dialog(Done::Opened { job, database, keyfile, group, unlock, opened })
        });
    }

    fn save(&mut self, app: &mut Sshore) -> bool {
        let Mode::Groups(opened) = &self.mode else { return true };
        let Some(index) = opened.picker.selected() else { return true };
        let mut config = opened.config.clone();
        config.group = opened.decrypted.contents.groups[index].0.clone();
        let result = self.configure(app, config, (!opened.reused_key).then(|| opened.decrypted.clone()));
        self.finish(result)
    }

    fn configure(&self, app: &mut Sshore, config: StoreConfig, opened: Option<Decrypted>) -> Result<(), String> {
        let mut settings = app.settings.clone();
        settings.store = Some(config);
        if opened.is_some() {
            settings.keepass_unlock = self.retention.value().ok_or("Choose a valid unlock duration.")?;
        }
        app.configure(settings, opened)
    }

    /// Closes the dialog after `result`, or shows its error; false when closed.
    fn finish(&mut self, result: Result<(), String>) -> bool {
        match result {
            Ok(()) => false,
            Err(err) => {
                self.error = Some(err);
                true
            }
        }
    }
}

fn expand_home(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), sshore_core::paths::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(path),
    }
}

/// Shared by Settings and interactive unlocks. Keep the text separate from
/// the selected mode so switching tabs never discards a custom duration.
pub(crate) struct UnlockChoice {
    selected: Choice,
    amount: String,
    hours: bool,
    timed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Choice {
    Memory,
    Timed,
    Persistent,
}

impl UnlockChoice {
    pub(crate) fn new(mode: Retention) -> Self {
        Self::with_support(mode, keyring::supports_timeout())
    }

    fn with_support(mode: Retention, timed: bool) -> Self {
        let (selected, minutes) = match mode {
            Retention::Timed { minutes } if timed => (Choice::Timed, minutes),
            Retention::Persistent => (Choice::Persistent, 480),
            _ => (Choice::Memory, 480),
        };
        let hours = minutes.is_multiple_of(60);
        let amount = if hours { minutes / 60 } else { minutes }.to_string();
        Self { selected, amount, hours, timed }
    }

    pub(crate) fn value(&self) -> Option<Retention> {
        match self.selected {
            Choice::Memory => Some(Retention::MemoryOnly),
            Choice::Persistent => Some(Retention::Persistent),
            Choice::Timed => Retention::timed(self.amount.trim().parse::<u32>().ok()?.checked_mul(if self.hours { 60 } else { 1 })?),
        }
    }

    pub(crate) fn show(&mut self, ui: &mut Ui) -> bool {
        let mut enter = false;
        theme::field(ui, "Keep KeePass unlocked", "", |ui| {
            let memory = (Choice::Memory, "Memory only");
            let persistent = (Choice::Persistent, "Persistent");
            if self.timed {
                theme::segmented(ui, &mut self.selected, &[memory, (Choice::Timed, "Timed"), persistent]);
            } else {
                theme::segmented(ui, &mut self.selected, &[memory, persistent]);
            }
            let top = ui.cursor().top();
            match self.selected {
                Choice::Memory => theme::note(ui, "Until you lock KeePass or close this instance of sshore.", theme::DARK.muted),
                Choice::Persistent => theme::note(ui, "Save the full unlock key in the OS credential store, including any key-file contribution. Lock removes it.", theme::DARK.muted),
                Choice::Timed => {
                    ui.horizontal(|ui| {
                        ui.label("Lock after");
                        enter = app::submitted(&theme::text_input(ui, &mut self.amount, "", None, 78.0));
                        ui.allocate_ui(egui::vec2(210.0, theme::CONTROL_HEIGHT), |ui| {
                            theme::segmented(ui, &mut self.hours, &[(false, "Minutes"), (true, "Hours")]);
                        });
                    });
                    if self.value().is_none() {
                        theme::note(ui, "Enter a positive whole number within the keyring’s timeout range.", theme::DARK.danger);
                    } else {
                        theme::note(ui, "Count from unlock. Reopening sshore or connecting won’t restart the timer.", theme::DARK.muted);
                    }
                }
            }
            if self.timed {
                ui.add_space((top + 62.0 - ui.cursor().top()).max(0.0));
            }
        });
        enter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_offer_timed_unlock_when_supported() {
        for mode in [Retention::Persistent, Retention::MemoryOnly] {
            assert_eq!(UnlockChoice::with_support(mode, false).value(), Some(mode));
        }
        let timed = Retention::Timed { minutes: 45 };
        assert_eq!(UnlockChoice::with_support(timed, false).value(), Some(Retention::MemoryOnly));
        let mut choice = UnlockChoice::with_support(timed, true);
        assert_eq!(choice.value(), Some(timed));
        choice.hours = true;
        assert_eq!(choice.value(), Some(Retention::Timed { minutes: 2700 }));
        for bad in ["", "0", "1.5", "-1", "4294967295"] {
            choice.amount = bad.to_owned();
            assert!(choice.value().is_none());
        }
    }
}
