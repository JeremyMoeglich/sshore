//! The dialog behind the lock button: unlock the linked KeePass database, link one, or (when
//! unlocked) see it, change it and lock it.

use std::path::PathBuf;

use egui::{Id, Response, RichText, Sense, TextEdit, Ui, Vec2};
use sshore_core::store::{self, Decrypted, StoreConfig, StoreKey};

use crate::app::{self, Lock, Sshore, display_path};
use crate::icons::Icon;
use crate::theme::{self, Kind};

/// Background results for the dialog; dropped when it closed meanwhile.
pub(crate) enum Done {
    Opened { job: u64, database: PathBuf, keyfile: Option<PathBuf>, group: Vec<String>, unlock: bool, key: StoreKey, opened: Result<Decrypted, String> },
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
    /// Choose a database, open it, then choose the group.
    Link,
}

/// An opened database in `Link` mode, waiting for its group to be chosen.
struct Opened {
    key: StoreKey,
    decrypted: Decrypted,
    /// Index into the database's groups.
    group: usize,
    /// Opened with the key the app already holds; saving changes only the link.
    reused_key: bool,
}

impl Opened {
    fn new(key: StoreKey, decrypted: Decrypted, current: &[String], reused_key: bool) -> Self {
        let group = decrypted.contents.groups.iter().position(|(path, _)| path == current).unwrap_or(0);
        Self { key, decrypted, group, reused_key }
    }
}

pub(crate) struct StoreDialog {
    mode: Mode,
    database: String,
    keyfile: String,
    password: String,
    show_password: bool,
    opened: Option<Opened>,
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
            database: path_value(config.map(|config| &config.database)),
            keyfile: path_value(config.and_then(|config| config.keyfile.as_ref())),
            password: String::new(),
            show_password: false,
            opened: None,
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
        }
    }

    /// Shows the dialog; false once it closed.
    pub(crate) fn show(&mut self, app: &mut Sshore, ctx: &egui::Context) -> bool {
        let modal = egui::Modal::new(Id::unique("store")).frame(theme::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(460.0);
            if theme::dialog_title(ui, self.title()) {
                return false;
            }
            match self.mode {
                Mode::Status => self.status(app, ui),
                Mode::Unlock => self.unlock(app, ui),
                Mode::Link => self.link(app, ui),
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
                    self.opened = None;
                }
                true
            }
            Done::Opened { job, .. } if Some(job) != self.busy => true,
            Done::Opened { database, keyfile, group, unlock, key, opened, .. } => {
                self.busy = None;
                match opened {
                    Err(err) => {
                        self.error = Some(err);
                        true
                    }
                    Ok(decrypted) if unlock && decrypted.contents.entries(&group).is_some() => {
                        let result = app.finish_unlock(StoreConfig { database, keyfile, group }, key, decrypted);
                        self.finish(result)
                    }
                    Ok(decrypted) => {
                        if unlock {
                            self.error = Some(format!("The group {} no longer exists; choose another.", store::display_group(&group)));
                        }
                        self.mode = Mode::Link;
                        self.opened = Some(Opened::new(key, decrypted, &group, false));
                        true
                    }
                }
            }
        }
    }

    fn status(&mut self, app: &mut Sshore, ui: &mut Ui) -> bool {
        let (Lock::Unlocked(unlocked), Some(config)) = (&app.lock, &app.settings.store) else { return false };
        let entries = match unlocked.decrypted.contents.entries(&config.group) {
            Some(entries) => entries.len().to_string(),
            None => "group not found".into(),
        };
        let kept = if unlocked.remembered {
            format!("for {} hours after unlocking", app.settings.remember_hours)
        } else {
            "while sshore runs".into()
        };
        let mut items = vec![
            ("Database", display_path(&config.database)),
            ("Group", store::display_group(&config.group)),
            ("Entries", entries),
            ("Stays unlocked", kept),
        ];
        if let Some(keyfile) = &config.keyfile {
            items.push(("Key file", display_path(keyfile)));
        }
        theme::properties(ui, &items);
        ui.add_space(8.0);
        let (lock, change) = theme::footer(ui, |ui| {
            let lock = theme::button(ui, Kind::Primary, Some(Icon::Lock), "Lock").clicked();
            (lock, theme::button(ui, Kind::Secondary, None, "Change…").clicked())
        });
        if lock {
            app.lock();
            return false;
        }
        if change {
            // the group can change without the password, the database with it
            if let (Lock::Unlocked(unlocked), Some(config)) = (&app.lock, &app.settings.store) {
                self.opened = Some(Opened::new(unlocked.key.clone(), unlocked.decrypted.clone(), &config.group, true));
            }
            self.mode = Mode::Link;
            self.focus = true;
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
        self.footer(app, ui, "Unlock", Some("Change…"), enter)
    }

    fn link(&mut self, app: &mut Sshore, ui: &mut Ui) -> bool {
        let linked = app.settings.store.is_some();
        let focus_database = self.database.is_empty();
        let mut enter = false;
        theme::field(ui, "Database", "", |ui| enter |= self.path_input(app, ui, Target::Database, focus_database));
        theme::field(ui, "Key file (optional)", "", |ui| enter |= self.path_input(app, ui, Target::Keyfile, false));
        if !self.opened.as_ref().is_some_and(|opened| opened.reused_key) {
            theme::field(ui, "Password", "", |ui| enter |= self.password_input(ui, !focus_database));
        }
        if let Some(opened) = &mut self.opened {
            let names: Vec<String> = opened.decrypted.contents.groups.iter().map(|(path, _)| store::display_group(path)).collect();
            theme::field(ui, "Group", "Passwords are looked up in this group by host name: an entry titled user@host, else host.", |ui| {
                egui::ComboBox::from_id_salt("group").width(ui.available_width()).show_index(ui, &mut opened.group, names.len(), |index| {
                    names[index].clone()
                });
            });
        }
        let action = if self.opened.is_some() { "Save" } else { "Open" };
        self.footer(app, ui, action, linked.then_some("Unlink"), enter)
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
        let faint = theme::palette(ui).faint;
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
        // a different file needs opening (with its password) before a group can be chosen
        if response.changed() {
            self.opened = None;
        }
        self.take_focus(focus, &response);
        app::submitted(&response)
    }

    /// The error, if any, and the buttons: `action`, and `other` (Change… or Unlink).
    fn footer(&mut self, app: &mut Sshore, ui: &mut Ui, action: &str, other: Option<&str>, enter: bool) -> bool {
        if let Some(error) = &self.error {
            let danger = theme::palette(ui).danger;
            ui.horizontal_top(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                Icon::Alert.paint(ui.painter(), rect, danger);
                ui.add(egui::Label::new(RichText::new(error).color(danger)).wrap());
            });
        }
        let busy = self.busy.is_some();
        let (submit, other_clicked) = theme::footer(ui, |ui| {
            let submit = theme::button_enabled(ui, !busy, Kind::Primary, None, action).clicked();
            let other = other.is_some_and(|label| theme::button(ui, Kind::Secondary, None, label).clicked());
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
        if (submit || enter) && !busy {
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
            Mode::Status => true,
            Mode::Unlock => {
                let Some(config) = app.settings.store.clone() else { return false };
                self.open_database(app, config.database, config.keyfile, config.group, true);
                true
            }
            Mode::Link if self.opened.is_some() => self.save(app),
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
            app::Done::Dialog(Done::Opened { job, database, keyfile, group, unlock, key, opened })
        });
    }

    fn save(&mut self, app: &mut Sshore) -> bool {
        let Some(opened) = &self.opened else { return true };
        let (database, keyfile) = match self.config_from_inputs() {
            Ok(paths) => paths,
            Err(err) => {
                self.error = Some(err);
                return true;
            }
        };
        let group = opened.decrypted.contents.groups.get(opened.group).map(|(path, _)| path.clone()).unwrap_or_default();
        let config = StoreConfig { database, keyfile, group };
        let result = if opened.reused_key {
            app.link(config)
        } else {
            app.finish_unlock(config, opened.key.clone(), opened.decrypted.clone())
        };
        self.finish(result)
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
