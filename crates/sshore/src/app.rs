//! The window: the config files and their hosts in the sidebar, the selected one's details beside
//! them. Drawn by egui on the CPU, so it starts without a GPU and looks the same everywhere.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use egui::{Align, Align2, Frame, Id, Key, Layout, Margin, Modifiers, Rect, RichText, Sense, Stroke, TextEdit, Ui, UiBuilder, pos2, vec2};
use egui_software_backend::{SoftwareBackend, SoftwareBackendAppConfiguration};

use sshore_core::effective::{self, Source};
use sshore_core::hosts::{Host, Hosts};
use sshore_core::settings::Settings;
use sshore_core::store::{self, Decrypted, Index, StoreConfig, StoreKey, StoredEntry};
use sshore_core::{askpass, handover, keyring, launch};

use crate::host_page::HostPage;
use crate::icons::Icon;
use crate::page::{Page, Then};
use crate::store_dialog::{self, StoreDialog};
use crate::theme::{self, Kind};

pub fn run() {
    let config = SoftwareBackendAppConfiguration::new()
        .inner_size(Some(vec2(960.0, 600.0)))
        .title(Some("sshore".into()))
        // Wayland: names the app for the compositor, which window activation requires.
        .app_id(Some("sshore".into()))
        // X11 and Windows; Wayland compositors take the icon from the desktop entry named after the app id
        .icon(window_icon());
    if let Err(err) = egui_software_backend::run_app_with_software_backend(config, Sshore::new) {
        eprintln!("sshore: {err}");
        std::process::exit(1);
    }
}

fn window_icon() -> Option<std::sync::Arc<egui::IconData>> {
    let png = png::Decoder::new(std::io::Cursor::new(include_bytes!("../assets/app/sshore-128.png")));
    let mut reader = png.read_info().ok()?;
    let mut rgba = vec![0; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut rgba).ok()?;
    (frame.color_type == png::ColorType::Rgba && frame.bit_depth == png::BitDepth::Eight)
        .then(|| std::sync::Arc::new(egui::IconData { rgba, width: frame.width, height: frame.height }))
}

const KEYRING_CHECK: Duration = Duration::from_secs(30);
/// How long the reload button spins, and how long its result stays up.
const RELOAD_SPIN: Duration = Duration::from_millis(500);
const RELOAD_NOTE: Duration = Duration::from_millis(2500);
const RELOAD_FADE: Duration = Duration::from_millis(400);
const SIDEBAR_WIDTH: f32 = 272.0;

fn search_id() -> Id {
    Id::unique("search")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Selection {
    Host(String),
    File(PathBuf),
}

/// A sidebar row.
struct Row {
    selection: Selection,
    /// A host's file and block header, to join the hosts one block names.
    block: Option<(usize, usize)>,
}

/// The linked KeePass database's state. Without a linked database it stays `Locked`.
pub(crate) enum Lock {
    Locked,
    Unlocking,
    Unlocked(Unlocked),
}

pub(crate) struct Unlocked {
    pub key: StoreKey,
    pub decrypted: Decrypted,
    /// Whether the key is in the system keyring, which then decides when this unlock expires.
    pub remembered: bool,
}

/// Results of work done off the UI thread, applied at the next frame.
pub(crate) enum Done {
    Store { job: u64, config: StoreConfig, key: StoreKey, remembered: bool, opened: Result<Decrypted, String> },
    HandedOver { alias: String, token: Result<handover::Token, String> },
    /// The editor renamed entries or saved a password.
    StoreChanged(Result<(), String>),
    Dialog(store_dialog::Done),
}

/// Runs blocking work (ssh, KeePass, file choosers) on its own thread.
#[derive(Clone)]
pub(crate) struct Worker {
    done: mpsc::Sender<Done>,
    ctx: egui::Context,
}

impl Worker {
    pub(crate) fn spawn(&self, work: impl FnOnce() -> Done + Send + 'static) {
        let Self { done, ctx } = self.clone();
        std::thread::spawn(move || {
            // fails once the window is gone, which drops the result (and any handover file)
            if done.send(work()).is_ok() {
                ctx.request_repaint();
            }
        });
    }
}

enum Dialog {
    Settings(SettingsDialog),
    Store(StoreDialog),
    /// The page has changes; then what was asked for.
    Unsaved(Then),
}

struct SettingsDialog {
    terminal: String,
    editor: String,
    hours: String,
}

pub(crate) struct Sshore {
    hosts: Hosts,
    pub(crate) settings: Settings,
    pub(crate) lock: Lock,
    /// The database open whose result counts; a lock or a newer open supersedes it.
    lock_job: u64,
    jobs: u64,
    pub(crate) worker: Worker,
    done: mpsc::Receiver<Done>,
    next_keyring_check: Instant,
    /// Passwords handed to connections that may not have started yet; dropped with the app.
    handovers: Vec<handover::Token>,
    /// The store index: which hosts have a saved password while the database is locked.
    index: Option<Vec<StoredEntry>>,
    pub(crate) selected: Option<Selection>,
    /// Scroll the sidebar to the selection at the next frame.
    reveal: bool,
    /// The selected host or file, or a new host.
    pub(crate) page: Option<Page>,
    search: String,
    /// The last reload by hand: when, in which frame, and what changed.
    reloaded: Option<(Instant, u64, String)>,
    dialog: Option<Dialog>,
    errors: Vec<String>,
}

impl Sshore {
    fn new(ctx: egui::Context) -> Self {
        handover::remove_stale();
        askpass::remove_stale();
        theme::install(&ctx);
        ctx.memory_mut(|memory| memory.request_focus(search_id()));
        let (sender, done) = mpsc::channel();
        let settings = Settings::load();
        let mut this = Self {
            hosts: Hosts::load(),
            index: settings.store.as_ref().and_then(Index::load),
            settings,
            lock: Lock::Locked,
            lock_job: 0,
            jobs: 0,
            worker: Worker { done: sender, ctx },
            done,
            next_keyring_check: Instant::now() + KEYRING_CHECK,
            handovers: Vec::new(),
            selected: None,
            reveal: false,
            page: None,
            search: String::new(),
            reloaded: None,
            dialog: None,
            errors: Vec::new(),
        };
        if let Some(key) = this.settings.store.as_ref().and_then(|config| keyring::load(&config.database)) {
            this.open_store(key, true);
        }
        this
    }

    pub(crate) fn hosts(&self) -> &Hosts {
        &self.hosts
    }

    pub(crate) fn next_job(&mut self) -> u64 {
        self.jobs += 1;
        self.jobs
    }

    pub(crate) fn error(&mut self, error: impl Into<String>) {
        self.errors.push(error.into());
    }

    fn apply(&mut self, done: Done) {
        match done {
            Done::Store { job, config, key, remembered, opened } if job == self.lock_job => match opened {
                Ok(decrypted) => {
                    Index::write(&config, &decrypted.contents);
                    self.index = Index::load(&config);
                    self.lock = Lock::Unlocked(Unlocked { key, decrypted, remembered });
                }
                Err(_) => {
                    // the kept key no longer opens the database, e.g. after a password change
                    keyring::remove(&config.database);
                    self.lock = Lock::Locked;
                }
            },
            Done::Store { .. } => {}
            Done::StoreChanged(result) => {
                if let Err(err) = result {
                    self.error(err);
                }
                self.reopen_store();
            }
            Done::HandedOver { alias, token } => {
                let token = token.inspect_err(|err| self.error(format!("Saved passwords not passed on: {err}"))).ok();
                match launch::open_in_terminal(&alias, token.as_ref(), &self.settings) {
                    Ok(()) => {
                        self.handovers.retain(handover::Token::pending);
                        self.handovers.extend(token);
                    }
                    Err(err) => self.error(err),
                }
            }
            Done::Dialog(done) => match self.dialog.take() {
                Some(Dialog::Store(mut dialog)) => {
                    if dialog.apply(done, self) {
                        self.dialog = Some(Dialog::Store(dialog));
                    }
                }
                other => self.dialog = other,
            },
        }
    }

    /// Keeps this app and the keyring in step with other sshore processes (connections unlock
    /// the database in the terminal and keep the key there): locks when the kept key expired or
    /// was removed, and unlocks when a key appeared.
    fn sync_keyring(&mut self) {
        let Some(config) = self.settings.store.clone() else { return };
        match &self.lock {
            Lock::Unlocked(Unlocked { remembered: true, .. }) => {
                if keyring::load(&config.database).is_none() {
                    self.lock = Lock::Locked;
                }
            }
            Lock::Locked => {
                if let Some(key) = keyring::load(&config.database) {
                    self.open_store(key, true);
                }
            }
            Lock::Unlocked(_) | Lock::Unlocking => {}
        }
        // a connection saved a password, or someone changed the database: re-read it
        let index = Index::load(&config);
        if index != self.index {
            self.index = index;
            self.reopen_store();
        }
    }

    /// Opens the linked database with `key` in the background. Used for the key kept in the
    /// keyring (`remembered`) at start, and to re-read the database on reload.
    fn open_store(&mut self, key: StoreKey, remembered: bool) {
        let Some(config) = self.settings.store.clone() else { return };
        if !matches!(self.lock, Lock::Unlocked(_)) {
            self.lock = Lock::Unlocking;
        }
        let job = self.next_job();
        self.lock_job = job;
        self.worker.spawn(move || {
            let opened = Decrypted::open(&config.database, &key);
            Done::Store { job, config, key, remembered, opened }
        });
    }

    /// Re-reads the database while unlocked, after it may have changed.
    fn reopen_store(&mut self) {
        if let Lock::Unlocked(unlocked) = &self.lock {
            let (key, remembered) = (unlocked.key.clone(), unlocked.remembered);
            self.open_store(key, remembered);
        }
    }

    /// Records a successful interactive unlock, linking `config` if it changed.
    pub(crate) fn finish_unlock(&mut self, config: StoreConfig, key: StoreKey, decrypted: Decrypted) -> Result<(), String> {
        self.link(config)?;
        let config = self.settings.store.as_ref().expect("just linked");
        let hours = u64::from(self.settings.remember_hours);
        let remembered = hours > 0 && keyring::store(&config.database, &key, hours * 3600).is_ok();
        Index::write(config, &decrypted.contents);
        self.index = Index::load(config);
        self.lock_job = self.next_job();
        self.lock = Lock::Unlocked(Unlocked { key, decrypted, remembered });
        Ok(())
    }

    /// Links `config` as the store, forgetting the key kept for a previously linked database.
    pub(crate) fn link(&mut self, config: StoreConfig) -> Result<(), String> {
        if self.settings.store.as_ref() == Some(&config) {
            return Ok(());
        }
        let previous = self.settings.store.replace(config);
        if let Some(previous) = &previous
            && Some(&previous.database) != self.settings.store.as_ref().map(|config| &config.database)
        {
            keyring::remove(&previous.database);
        }
        self.settings.save().map_err(|err| format!("could not save settings: {err}"))
    }

    pub(crate) fn lock(&mut self) {
        if let Some(config) = &self.settings.store {
            keyring::remove(&config.database);
        }
        self.lock_job = self.next_job();
        self.lock = Lock::Locked;
    }

    pub(crate) fn unlink(&mut self) -> Result<(), String> {
        self.lock();
        self.settings.store = None;
        self.index = None;
        Index::remove();
        self.settings.save().map_err(|err| format!("could not save settings: {err}"))
    }

    /// Sidebar rows matching the search: each file in the order ssh reads them, with its hosts. A
    /// file matching the search shows all its hosts; a host matching it shows with its file.
    fn visible_rows(&self) -> Vec<Row> {
        let query = self.search.trim().to_lowercase();
        let matches = |text: &str| text.to_lowercase().contains(&query);
        let mut rows = Vec::new();
        for (index, file) in self.hosts.files().iter().enumerate() {
            let file_matches = matches(&search_name(file.path()));
            let hosts: Vec<&Host> = self.hosts.hosts().iter().filter(|host| host.file() == index && (file_matches || matches(host.alias()))).collect();
            if !file_matches && hosts.is_empty() {
                continue;
            }
            rows.push(Row { selection: Selection::File(file.path().to_path_buf()), block: None });
            for host in hosts {
                rows.push(Row { selection: Selection::Host(host.alias().to_string()), block: Some((index, host.block().header())) });
            }
        }
        rows
    }

    /// Shows `selection`; with unsaved changes on the page, asks what to do with them first.
    pub(crate) fn select(&mut self, selection: Selection) {
        if self.page.as_ref().is_some_and(Page::changed) {
            if self.selected.as_ref() != Some(&selection) {
                self.dialog = Some(Dialog::Unsaved(Then::Select(selection)));
            }
            return;
        }
        self.reveal = true;
        self.open(selection);
    }

    /// Opens the page for `selection`, read from the files as they are.
    fn open(&mut self, selection: Selection) {
        match Page::open(&self.hosts, &selection) {
            Ok(page) => {
                for err in page.errors() {
                    if !self.errors.contains(&err) {
                        self.errors.push(err);
                    }
                }
                self.page = Some(page);
            }
            Err(err) => {
                self.error(err);
                self.page = None;
            }
        }
        self.selected = Some(selection);
    }

    /// Drops the page's changes: reads it again from the files.
    fn discard(&mut self) {
        self.page = None;
        match self.selected.clone() {
            Some(selection) => self.open(selection),
            None => self.selected = None,
        }
    }

    /// Goes on with what was asked for while the page had changes, once they are saved or
    /// discarded.
    fn then(&mut self, then: Then) {
        match then {
            Then::Select(selection) => self.select(selection),
            Then::NewHost(file) => self.start_host(file),
        }
    }

    /// Arrow keys and Enter. In the search field, Down enters the list and Enter connects when
    /// exactly one host matches; in the list, Up on the first entry returns to the search field.
    fn navigate(&mut self, ctx: &egui::Context) {
        if self.dialog.is_some() {
            return;
        }
        let pressed = |key| ctx.input_mut(|input| input.consume_key(Modifiers::NONE, key));
        let entries: Vec<Selection> = self.visible_rows().into_iter().map(|row| row.selection).collect();
        if ctx.memory(|memory| memory.has_focus(search_id())) {
            if pressed(Key::ArrowDown)
                && let Some(first) = entries.first()
            {
                self.select(first.clone());
                ctx.memory_mut(|memory| memory.surrender_focus(search_id()));
            } else if pressed(Key::Enter) {
                let mut hosts = entries.iter().filter_map(|entry| match entry {
                    Selection::Host(alias) => Some(alias),
                    _ => None,
                });
                if let (Some(alias), None) = (hosts.next(), hosts.next()) {
                    self.connect(&alias.clone());
                }
            }
        } else if !ctx.egui_wants_keyboard_input() {
            let current = self.selected.as_ref().and_then(|selected| entries.iter().position(|entry| entry == selected));
            if pressed(Key::ArrowUp) {
                match current {
                    Some(0) | None => ctx.memory_mut(|memory| memory.request_focus(search_id())),
                    Some(index) => self.select(entries[index - 1].clone()),
                }
            } else if pressed(Key::ArrowDown) {
                let next = current.map_or(0, |index| index + 1);
                if let Some(entry) = entries.get(next) {
                    self.select(entry.clone());
                }
            } else if pressed(Key::Enter)
                && let Some(Selection::Host(alias)) = current.map(|index| &entries[index])
            {
                self.connect(&alias.clone());
            }
        }
    }

    /// Opens a terminal connecting to `alias`. While unlocked, hands the connection the saved
    /// passwords it needs first, so it does not have to open the database itself.
    fn connect(&mut self, alias: &str) {
        let (Lock::Unlocked(unlocked), Some(config)) = (&self.lock, self.settings.store.clone()) else {
            if let Err(err) = launch::open_in_terminal(alias, None, &self.settings) {
                self.error(err);
            }
            return;
        };
        let database = unlocked.decrypted.database.clone();
        let alias = alias.to_string();
        self.worker.spawn(move || Done::HandedOver { token: askpass::hand_over(&alias, &database, &config), alias });
    }

    /// Starts a new host in the selected file, or the selected host's, else `~/.ssh/config`.
    fn new_host(&mut self) {
        let file = match &self.selected {
            Some(Selection::File(path)) => Some(path.clone()),
            Some(Selection::Host(alias)) => self.hosts.find(alias).map(|host| self.hosts.files()[host.file()].path().to_path_buf()),
            None => None,
        };
        // a file read only for some hosts may not be read for the new one
        let file = file.filter(|path| self.hosts.file_index(path).is_none_or(|index| !self.hosts.files()[index].conditional()));
        let Some(file) = file.or_else(|| self.hosts.files().first().map(|file| file.path().to_path_buf())).or_else(effective::user_config) else { return };
        if self.page.as_ref().is_some_and(Page::changed) {
            self.dialog = Some(Dialog::Unsaved(Then::NewHost(file)));
            return;
        }
        self.start_host(file);
    }

    fn start_host(&mut self, file: PathBuf) {
        if !file.exists() {
            // the first host: ssh's config does not exist yet
            if let Err(err) = sshore_core::paths::write_private(&file, b"") {
                return self.error(format!("{}: {err}", file.display()));
            }
            self.reload_quietly();
        }
        match HostPage::new_host(&self.hosts, file) {
            Ok(page) => {
                self.page = Some(Page::Host(Box::new(page)));
                self.selected = None;
            }
            Err(err) => self.error(err),
        }
    }

    /// Opens `path` in the user's editor, at `line` (from 1) where the editor command says how.
    pub(crate) fn open_in_editor(&mut self, path: &Path, line: Option<usize>) {
        if let Err(err) = launch::open_in_editor(path, line, &self.settings) {
            self.error(err);
        }
    }

    /// Re-reads the ssh config; the reload button then spins once and says what changed.
    fn reload(&mut self) {
        let before = snapshot(&self.hosts);
        self.reload_quietly();
        let after = snapshot(&self.hosts);
        let added = after.keys().filter(|alias| !before.contains_key(*alias)).count();
        let removed = before.keys().filter(|alias| !after.contains_key(*alias)).count();
        let changed = after.iter().filter(|(alias, host)| before.get(*alias).is_some_and(|old| old != *host)).count();
        let parts: Vec<String> = [(added, "added"), (changed, "changed"), (removed, "removed")]
            .into_iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, what)| format!("{n} {what}"))
            .collect();
        let note = match parts.len() {
            0 => "Up to date".to_string(),
            _ if added + changed + removed == 1 => format!("1 host {}", parts[0].trim_start_matches("1 ")),
            _ => format!("Hosts: {}", parts.join(", ")),
        };
        self.reloaded = Some((Instant::now(), self.worker.ctx.cumulative_pass_nr(), note));
    }

    /// Re-reads the ssh config (and the store's state), keeping the selection where it still
    /// exists. A page with changes stays as it is: saving it checks its files did not change.
    pub(crate) fn reload_quietly(&mut self) {
        self.hosts = Hosts::load();
        // otherwise shown only while nothing is selected
        for err in self.hosts.errors() {
            if !self.errors.contains(err) {
                self.errors.push(err.clone());
            }
        }
        self.index = self.settings.store.as_ref().and_then(Index::load);
        self.reopen_store();
        if self.page.as_ref().is_some_and(Page::changed) {
            return;
        }
        let exists = |selection: &Selection| match selection {
            Selection::Host(alias) => self.hosts.find(alias).is_some(),
            Selection::File(path) => self.hosts.file_index(path).is_some(),
        };
        match self.selected.clone() {
            Some(selection) if exists(&selection) => self.open(selection),
            _ => {
                self.selected = None;
                self.page = None;
            }
        }
    }

    /// Whether the config files differ on disk from what is shown, e.g. after editing them in
    /// another program.
    fn changed_on_disk(&self) -> bool {
        let fresh = Hosts::load();
        let files = |hosts: &Hosts| hosts.files().iter().map(|file| (file.path().to_path_buf(), file.config().clone())).collect::<Vec<_>>();
        files(&fresh) != files(&self.hosts)
    }

    fn open_settings(&mut self) {
        self.dialog = Some(Dialog::Settings(SettingsDialog {
            terminal: self.settings.terminal.clone(),
            editor: self.settings.editor.clone(),
            hours: self.settings.remember_hours.to_string(),
        }));
    }

    /// Shows the settings dialog; false once it closed.
    fn settings_dialog(&mut self, dialog: &mut SettingsDialog, ctx: &egui::Context) -> bool {
        let modal = egui::Modal::new(Id::unique("settings")).frame(theme::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(460.0);
            if theme::dialog_title(ui, "Settings") {
                return Some(false);
            }
            let mut enter = false;
            theme::field(ui, "Terminal", "Command that opens a terminal; {cmd} is replaced by the ssh command. Empty: detect automatically.", |ui| {
                enter |= submitted(&theme::text_input(ui, &mut dialog.terminal, "Automatic", None, ui.available_width()));
            });
            theme::field(
                ui,
                "Editor",
                "Command that edits a config file; {file} is replaced by its path and {line} by the line to show, as in code --goto {file}:{line}. \
                 Empty: the system's default application.",
                |ui| {
                    enter |= submitted(&theme::text_input(ui, &mut dialog.editor, "System default", None, ui.available_width()));
                },
            );
            if keyring::SUPPORTED {
                theme::field(
                    ui,
                    "Keep KeePass unlocked (hours)",
                    "How long the database key stays in the kernel keyring after unlocking, so sshore after a restart and `sshore connect` in a shell unlock without asking. 0: not kept. Connections started from unlocked sshore get their passwords from it either way.",
                    |ui| enter |= submitted(&theme::text_input(ui, &mut dialog.hours, "", None, 80.0)),
                );
            }
            let (save, cancel) = theme::footer(ui, |ui| {
                let save = theme::button(ui, Kind::Primary, None, "Save").clicked();
                (save, theme::button(ui, Kind::Secondary, None, "Cancel").clicked())
            });
            if cancel {
                Some(false)
            } else {
                (save || enter).then_some(true)
            }
        });
        match modal.inner {
            Some(true) => {
                let Ok(hours) = dialog.hours.trim().parse::<u32>() else {
                    self.error("Hours must be a whole number.");
                    return true;
                };
                self.settings.terminal = dialog.terminal.trim().to_string();
                self.settings.editor = dialog.editor.trim().to_string();
                self.settings.remember_hours = hours;
                match self.settings.save() {
                    Ok(()) => false,
                    Err(err) => {
                        self.error(format!("Could not save settings: {err}"));
                        true
                    }
                }
            }
            Some(false) => false,
            None => !modal.should_close(),
        }
    }

    fn show_dialog(&mut self, ctx: &egui::Context) {
        let open = match self.dialog.take() {
            None => return,
            Some(Dialog::Settings(mut dialog)) => self.settings_dialog(&mut dialog, ctx).then_some(Dialog::Settings(dialog)),
            Some(Dialog::Store(mut dialog)) => dialog.show(self, ctx).then_some(Dialog::Store(dialog)),
            Some(Dialog::Unsaved(then)) => self.unsaved_dialog(&then, ctx).then_some(Dialog::Unsaved(then)),
        };
        // the dialog may have opened another one in its place
        if self.dialog.is_none() {
            self.dialog = open;
        }
    }

    /// Asks what to do with the page's changes before going on; false once it closed.
    fn unsaved_dialog(&mut self, then: &Then, ctx: &egui::Context) -> bool {
        let Some(page) = &self.page else { return false };
        let (title, can_save) = (page.title(), page.can_save());
        let modal = egui::Modal::new(Id::unique("unsaved")).frame(theme::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(400.0);
            if theme::dialog_title(ui, "Unsaved changes") {
                return Some(None);
            }
            let palette = theme::palette(ui);
            ui.label(RichText::new(format!("{title} has changes that are not saved yet.")).color(palette.text));
            if !can_save {
                theme::note(ui, "They cannot be saved as they are: they have problems marked in red.", palette.warning);
            }
            theme::footer(ui, |ui| {
                if theme::button_enabled(ui, can_save, Kind::Primary, None, "Save").clicked() {
                    return Some(Some(true));
                }
                if theme::button(ui, Kind::Secondary, None, "Discard").clicked() {
                    return Some(Some(false));
                }
                theme::button(ui, Kind::Secondary, None, "Cancel").clicked().then_some(None)
            })
        });
        match modal.inner {
            Some(Some(save)) => {
                self.dialog = None;
                if save && !self.save_page() {
                    return false;
                }
                if !save {
                    self.page = None;
                }
                self.then(then.clone());
                false
            }
            Some(None) => false,
            None => !modal.should_close(),
        }
    }

    fn show_errors(&mut self, ctx: &egui::Context) {
        if self.errors.is_empty() {
            return;
        }
        egui::Area::new(Id::unique("errors")).anchor(Align2::RIGHT_BOTTOM, vec2(-16.0, -16.0)).order(egui::Order::Tooltip).show(ctx, |ui| {
            let palette = theme::palette(ui);
            let mut dismissed = None;
            for (index, error) in self.errors.iter().enumerate() {
                theme::dialog_frame(ui.ctx()).inner_margin(Margin::same(12)).corner_radius(8).show(ui, |ui| {
                    ui.set_width(340.0);
                    ui.horizontal_top(|ui| {
                        let (rect, _) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::hover());
                        Icon::Alert.paint(ui.painter(), rect, palette.danger);
                        ui.allocate_ui(vec2(ui.available_width() - 36.0, 0.0), |ui| {
                            ui.add(egui::Label::new(RichText::new(error).color(palette.text)).wrap());
                        });
                        ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                            if theme::icon_button(ui, Icon::Close, "Dismiss").clicked() {
                                dismissed = Some(index);
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
            if let Some(index) = dismissed {
                self.errors.remove(index);
            }
        });
    }

    /// The bar across the top: the search field above the sidebar, then what is selected, what
    /// can be done with it, and the app's own buttons.
    fn header(&mut self, ui: &mut Ui) {
        let palette = theme::palette(ui);
        let rect = ui.max_rect();
        let left = Rect::from_min_max(rect.min, pos2(rect.left() + SIDEBAR_WIDTH, rect.bottom()));
        ui.painter().rect_filled(left, 0.0, palette.sidebar);
        ui.painter().vline(left.right() - 0.5, rect.y_range(), Stroke::new(1.0, palette.border));
        let search = left.shrink2(vec2(12.0, 10.0));
        ui.scope_builder(UiBuilder::new().max_rect(search).layout(Layout::left_to_right(Align::Center)), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let edit = TextEdit::singleline(&mut self.search).id(search_id()).hint_text(RichText::new("Search hosts").color(palette.faint));
            theme::text_edit(ui, edit, Some(Icon::Search), search.width() - 32.0);
            if theme::icon_button(ui, Icon::Plus, "New host").clicked() {
                self.new_host();
            }
        });

        let right = Rect::from_min_max(pos2(left.right() + 24.0, rect.top()), pos2(rect.right() - 12.0, rect.bottom()));
        ui.scope_builder(UiBuilder::new().max_rect(right).layout(Layout::right_to_left(Align::Center)), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            if theme::icon_button(ui, Icon::Settings, "Settings").clicked() {
                self.open_settings();
            }
            let reload = theme::icon_button_turned(ui, Icon::Refresh, "Reload ssh config", self.reload_spin(ui.ctx()));
            if reload.clicked() {
                self.reload();
            }
            self.reload_note(ui.ctx(), reload.rect);
            let lock = match (&self.lock, &self.settings.store) {
                (Lock::Unlocking, _) => {
                    ui.add_sized([28.0, 28.0], egui::Spinner::new().size(15.0).color(palette.muted)).on_hover_text("Unlocking KeePass…");
                    false
                }
                (Lock::Unlocked(_), _) => theme::icon_button(ui, Icon::LockOpen, "KeePass unlocked").clicked(),
                (Lock::Locked, Some(_)) => theme::icon_button(ui, Icon::Lock, "KeePass locked").clicked(),
                (Lock::Locked, None) => theme::icon_button(ui, Icon::Lock, "Link a KeePass database").clicked(),
            };
            if lock {
                self.dialog = Some(Dialog::Store(StoreDialog::new(self)));
            }
            ui.add_space(12.0);
            let title = self.page.as_ref().map(Page::title).unwrap_or_default();
            match &self.page {
                Some(page) if page.changed() => {
                    if theme::button_enabled(ui, page.can_save(), Kind::Primary, Some(Icon::Check), "Save").on_hover_text("Ctrl+S").clicked() {
                        self.save_page();
                    }
                    if theme::button(ui, Kind::Secondary, None, "Discard").clicked() {
                        self.discard();
                    }
                }
                Some(Page::Host(page)) => {
                    if let Some(alias) = page.alias().map(str::to_string)
                        && theme::button(ui, Kind::Primary, Some(Icon::Play), "Connect").clicked()
                    {
                        self.connect(&alias);
                    }
                }
                Some(Page::File(page)) => {
                    let path = page.path().to_path_buf();
                    if theme::button(ui, Kind::Secondary, Some(Icon::Edit), "Open in editor").on_hover_text("Edit the whole file in your editor").clicked() {
                        self.open_in_editor(&path, None);
                    }
                }
                None => {}
            }
            ui.add_space(8.0);
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add(egui::Label::new(RichText::new(title).font(theme::medium(16.0)).color(palette.text)).truncate());
            });
        });
    }

    /// The reload icon's angle while it spins after a reload.
    fn reload_spin(&self, ctx: &egui::Context) -> f32 {
        let Some((at, ..)) = &self.reloaded else { return 0.0 };
        let t = at.elapsed().as_secs_f32() / RELOAD_SPIN.as_secs_f32();
        if t >= 1.0 {
            return 0.0;
        }
        ctx.request_repaint();
        // one turn, easing out
        std::f32::consts::TAU * (1.0 - (1.0 - t).powi(3))
    }

    /// What the last reload found, in a note under the reload button. It goes away at the next
    /// click, key press or scroll (pointer movement alone keeps it), else fades out by itself.
    fn reload_note(&mut self, ctx: &egui::Context, button: Rect) {
        let Some((at, pass, note)) = &self.reloaded else { return };
        let elapsed = at.elapsed();
        let input = ctx.input(|input| {
            input.pointer.any_pressed()
                || input.events.iter().any(|event| {
                    matches!(event, egui::Event::Key { pressed: true, .. } | egui::Event::Text(_) | egui::Event::MouseWheel { .. })
                })
        });
        // the click that reloaded may be in this frame's input too
        if elapsed >= RELOAD_NOTE || (input && ctx.cumulative_pass_nr() > *pass) {
            self.reloaded = None;
            return;
        }
        let fade_start = RELOAD_NOTE - RELOAD_FADE;
        let opacity = if elapsed < fade_start {
            ctx.request_repaint_after(fade_start - elapsed);
            1.0
        } else {
            ctx.request_repaint();
            1.0 - (elapsed - fade_start).as_secs_f32() / RELOAD_FADE.as_secs_f32()
        };
        egui::Area::new(Id::unique("reload-note"))
            .order(egui::Order::Tooltip)
            .fixed_pos(button.center_bottom() + vec2(0.0, 6.0))
            .pivot(Align2::CENTER_TOP)
            .interactable(false)
            .show(ctx, |ui| {
                ui.multiply_opacity(opacity);
                let palette = theme::palette(ui);
                theme::dialog_frame(ctx).inner_margin(Margin::symmetric(10, 6)).corner_radius(6).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let (rect, _) = ui.allocate_exact_size(vec2(14.0, 14.0), Sense::hover());
                        Icon::Check.paint(ui.painter(), rect, palette.accent);
                        ui.add(egui::Label::new(RichText::new(note.as_str()).color(palette.text)).extend());
                    });
                });
            });
    }

    /// The files in the order ssh reads them, each with its hosts.
    fn sidebar(&mut self, ui: &mut Ui) {
        let palette = theme::palette(ui);
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            // the previous row's block and its icon, to join hosts that share a block
            let mut previous: Option<((usize, usize), Rect)> = None;
            for (index, row) in self.visible_rows().into_iter().enumerate() {
                let selected = self.selected.as_ref() == Some(&row.selection);
                let (response, action) = match &row.selection {
                    Selection::File(path) => {
                        if index > 0 {
                            ui.add_space(10.0);
                        }
                        let text = display_path(path);
                        let row = theme::ListRow {
                            selected,
                            icon: Icon::File,
                            text: &text,
                            font: theme::medium(12.5),
                            text_color: palette.muted,
                            indent: 0.0,
                            action: (Icon::Edit, "Open in your editor"),
                        };
                        row.show(ui)
                    }
                    Selection::Host(alias) => {
                        let row = theme::ListRow {
                            selected,
                            icon: Icon::Server,
                            text: alias,
                            font: egui::FontId::proportional(14.0),
                            text_color: palette.text,
                            indent: 10.0,
                            action: (Icon::Play, "Connect"),
                        };
                        row.show(ui)
                    }
                };
                if selected && std::mem::take(&mut self.reveal) {
                    response.scroll_to_me(None);
                }
                // hosts named by one Host line: a bracket joins them
                let icon = Rect::from_center_size(pos2(response.rect.left() + 12.0, response.rect.center().y), vec2(4.0, 12.0));
                if let (Some(block), Some((before, above))) = (row.block, previous)
                    && before == block
                {
                    let x = icon.left();
                    let stroke = Stroke::new(1.0, palette.faint);
                    ui.painter().line_segment([pos2(x, above.center().y), pos2(x, icon.center().y)], stroke);
                    for y in [above.center().y, icon.center().y] {
                        ui.painter().line_segment([pos2(x, y), pos2(x + 4.0, y)], stroke);
                    }
                }
                previous = row.block.map(|block| (block, icon));
                match row.selection {
                    Selection::File(path) if action => self.open_in_editor(&path, None),
                    Selection::Host(alias) if action => self.connect(&alias),
                    selection if response.clicked() => self.select(selection),
                    _ => {}
                }
            }
        });
    }

    fn details(&mut self, ui: &mut Ui) {
        // each host and file keeps its own scroll position
        let shown = match (&self.page, &self.selected) {
            (Some(_), Some(Selection::Host(alias))) => format!("host {alias}"),
            (Some(_), Some(Selection::File(path))) => format!("file {}", path.display()),
            (Some(_), None) => "new host".into(),
            (None, _) => String::new(),
        };
        egui::ScrollArea::vertical().id_salt(shown).auto_shrink(false).show(ui, |ui| {
            egui::Frame::new().inner_margin(Margin { left: 24, right: 24, top: 10, bottom: 24 }).show(ui, |ui| match self.page {
                Some(_) => {
                    // pages read best as one column; the empty state centres in the whole panel
                    ui.set_max_width(ui.available_width().min(720.0));
                    self.show_page(ui)
                }
                None => self.nothing_selected(ui),
            });
        });
    }

    fn nothing_selected(&self, ui: &mut Ui) {
        let palette = theme::palette(ui);
        ui.add_space((ui.available_height() / 3.0).max(40.0));
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
            Icon::Server.paint(ui.painter(), rect, palette.faint);
            ui.add_space(6.0);
            if self.hosts.hosts().is_empty() {
                ui.label(RichText::new("No hosts").font(theme::medium(15.0)).color(palette.text));
                ui.label(RichText::new("None found in ~/.ssh/config or the files it includes.").color(palette.muted));
            } else {
                ui.label(RichText::new("No host selected").font(theme::medium(15.0)).color(palette.text));
                ui.label(RichText::new("Type to search, ↑ ↓ to move, Enter to connect.").color(palette.muted));
            }
            for err in self.hosts.errors() {
                ui.label(RichText::new(err).color(palette.danger));
            }
        });
    }

    /// Where the password for `user` on `alias` comes from when ssh asks for one.
    pub(crate) fn password_status(&self, alias: &str, user: &str, never_save: bool) -> String {
        let Some(config) = &self.settings.store else {
            return "Typed in the terminal (link a KeePass database to save it)".into();
        };
        let (entries, locked) = match &self.lock {
            Lock::Unlocked(unlocked) => match unlocked.decrypted.contents.entries(&config.group) {
                Some(entries) => (Some(entries), false),
                None => return format!("KeePass group {} not found", store::display_group(&config.group)),
            },
            _ => (self.index.as_deref(), true),
        };
        match entries.map(|entries| store::find_entry(entries, alias, user)) {
            Some(Some(entry)) if locked => format!("Saved in KeePass entry \"{}\" (unlocked when connecting)", entry.title),
            Some(Some(entry)) => format!("Saved in KeePass entry \"{}\"", entry.title),
            Some(None) if never_save => "Typed in the terminal (not saved, by your choice)".into(),
            Some(None) => "Typed in the terminal, which offers to save it".into(),
            None => "Unknown while KeePass is locked".into(),
        }
    }

}

/// `config:12` and `conf.d/work.conf:3` inside `~/.ssh`, else the full path.
pub(crate) fn source_label(source: &Source) -> String {
    match source {
        Source::Line { file, line } => format!("{}:{line}", search_name(file)),
        Source::Destination => "jump host spec".into(),
        Source::Default => "default".into(),
    }
}

impl egui_software_backend::App for Sshore {
    fn ui(&mut self, ui: &mut Ui, _: &mut SoftwareBackend) {
        let ctx = ui.ctx().clone();
        while let Ok(done) = self.done.try_recv() {
            self.apply(done);
        }
        let now = Instant::now();
        if now >= self.next_keyring_check {
            self.sync_keyring();
            self.next_keyring_check = now + KEYRING_CHECK;
        }
        ctx.request_repaint_after(self.next_keyring_check - now);

        // back from editing the files in another program
        if ctx.input(|input| input.events.iter().any(|event| matches!(event, egui::Event::WindowFocused(true)))) && self.changed_on_disk() {
            self.reload_quietly();
        }
        self.navigate(&ctx);
        if self.page.as_ref().is_some_and(Page::can_save) && ctx.input_mut(|input| input.consume_key(Modifiers::COMMAND, Key::S)) {
            self.save_page();
        }
        let palette = theme::palette(ui);
        egui::Panel::top("header").exact_size(52.0).frame(Frame::NONE.fill(palette.background)).show(ui, |ui| self.header(ui));
        egui::Panel::left("sidebar")
            .resizable(false)
            .exact_size(SIDEBAR_WIDTH)
            .frame(Frame::NONE.fill(palette.sidebar).inner_margin(Margin::same(8)))
            .show(ui, |ui| self.sidebar(ui));
        egui::CentralPanel::default().frame(Frame::NONE.fill(palette.background)).show(ui, |ui| self.details(ui));
        self.show_dialog(&ctx);
        self.show_errors(&ctx);
    }
}

/// Whether Enter was pressed in the single-line input `response`.
pub(crate) fn submitted(response: &egui::Response) -> bool {
    response.lost_focus() && response.ctx.input(|input| input.key_pressed(Key::Enter))
}

/// Each host's file and directives, to tell what a reload changed.
fn snapshot(hosts: &Hosts) -> std::collections::BTreeMap<String, Vec<String>> {
    hosts
        .hosts()
        .iter()
        .map(|host| {
            let file = &hosts.files()[host.file()];
            let mut lines = vec![file.path().display().to_string(), host.block().description(file.config())];
            lines.extend(host.block().directives(file.config()).map(|(keyword, args)| format!("{keyword} {}", args.join(" "))));
            (host.alias().to_string(), lines)
        })
        .collect()
}

/// The part of a config file's path the search matches: relative to `~/.ssh` when inside it,
/// so every file does not match "ssh".
fn search_name(path: &Path) -> String {
    let ssh_dir = sshore_core::paths::home_dir().map(|home| home.join(".ssh"));
    match ssh_dir.as_deref().and_then(|dir| path.strip_prefix(dir).ok()) {
        Some(rest) => rest.display().to_string(),
        None => path.display().to_string(),
    }
}

/// Paths under the home directory as `~/...`.
pub(crate) fn display_path(path: &Path) -> String {
    match sshore_core::paths::home_dir().and_then(|home| path.strip_prefix(home).ok().map(Path::to_path_buf)) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}
