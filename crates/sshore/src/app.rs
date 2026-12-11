//! The window: the config files and their hosts in the sidebar, the selected one's details beside
//! them. Drawn by egui on the CPU, so it starts without a GPU and looks the same everywhere.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use egui::{Align, Align2, Frame, Id, Key, Layout, Margin, Modifiers, Rect, RichText, Sense, Stroke, TextEdit, Ui, UiBuilder, pos2, vec2};
use egui_software_backend::{SoftwareBackend, SoftwareBackendAppConfiguration};

use sshore_core::config::{Block, ConfigFile, Line as ConfigLine};
use sshore_core::hosts::{Entry, Host, Hosts};
use sshore_core::settings::Settings;
use sshore_core::effective::{self, Auth, Destination, Effective, Files, Section, Source, Value};
use sshore_core::store::{self, Decrypted, Index, StoreConfig, StoreKey, StoredEntry, never_save};
use sshore_core::{askpass, handover, keyring, launch};

use crate::editor::{BlockEditor, Editor, FileEditor, HostEditor};
use crate::icons::Icon;
use crate::store_dialog::{self, StoreDialog};
use crate::theme::{self, Kind};

pub fn run() {
    let config = SoftwareBackendAppConfiguration::new()
        .inner_size(Some(vec2(960.0, 600.0)))
        .title(Some("sshore".into()))
        // Wayland: names the app for the compositor, which window activation requires.
        .app_id(Some("sshore".into()));
    if let Err(err) = egui_software_backend::run_app_with_software_backend(config, Sshore::new) {
        eprintln!("sshore: {err}");
        std::process::exit(1);
    }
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
    /// A rule: the block whose header is at this line (from 0) of the file, or, for `None`, the
    /// lines before the file's first block.
    Rule(PathBuf, Option<usize>),
}

/// A sidebar row.
struct Row {
    selection: Selection,
    /// How many `Include`s deep its file is.
    depth: usize,
    /// A host's file and block header, to join the hosts one block names.
    block: Option<(usize, usize)>,
    /// A file's row repeated where it goes on after the files it includes.
    continued: bool,
}

/// What the selected rule applies to: hosts and what ssh uses for them.
struct RuleShown {
    selection: Selection,
    applies: Vec<(String, Effective)>,
    /// Hosts a `Host` rule does not apply to although their HostName matches it.
    missed: Vec<String>,
}

/// What ssh will use for the selected host.
struct Shown {
    alias: String,
    effective: Effective,
    /// The user chose never to save this host's password.
    never_save: bool,
}

impl Shown {
    fn new(alias: String) -> Self {
        let effective = effective::evaluate(Destination::host(&alias), &Files::standard());
        let never_save = never_save::contains(&alias, &effective.user());
        Self { alias, effective, never_save }
    }
}

/// Values the Connection card shows; the Settings card shows the others.
const CONNECTION_KEYS: &[&str] = &["hostname", "user", "port", "proxyjump", "proxycommand", "identityfile"];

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
    selected: Option<Selection>,
    /// Scroll the sidebar to the selection at the next frame.
    reveal: bool,
    shown: Option<Shown>,
    shown_rule: Option<RuleShown>,
    search: String,
    /// The last reload by hand: when, in which frame, and what changed.
    reloaded: Option<(Instant, u64, String)>,
    dialog: Option<Dialog>,
    pub(crate) editor: Option<Editor>,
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
            shown: None,
            shown_rule: None,
            search: String::new(),
            reloaded: None,
            dialog: None,
            editor: None,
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

    /// Sidebar rows matching the search, in the order ssh reads them. A file matching the search
    /// shows all its hosts and rules; a host or rule matching it shows with its file.
    fn visible_entries(&self) -> Vec<Row> {
        let query = self.search.trim().to_lowercase();
        let matches = |text: &str| text.to_lowercase().contains(&query);
        let files = self.hosts.files();
        let file_matches: Vec<bool> = files.iter().map(|file| matches(&search_name(file.path()))).collect();
        let mut rows: Vec<(usize, Row)> = Vec::new();
        for entry in self.hosts.entries() {
            match entry {
                Entry::File { file, depth } => {
                    rows.push((*file, Row { selection: Selection::File(files[*file].path().to_path_buf()), depth: *depth, block: None, continued: false }))
                }
                Entry::Host { host, depth } => {
                    let host = &self.hosts.hosts()[*host];
                    if file_matches[host.file()] || matches(host.alias()) {
                        let row = Row { selection: Selection::Host(host.alias().to_string()), depth: *depth, block: Some((host.file(), host.block().header())), continued: false };
                        rows.push((host.file(), row));
                    }
                }
                Entry::Rule { file, block, depth } => {
                    let path = files[*file].path();
                    if file_matches[*file] || matches(&rule_label(files[*file].config(), block.as_ref())) {
                        let row = Row { selection: Selection::Rule(path.to_path_buf(), block.as_ref().map(Block::header)), depth: *depth, block: None, continued: false };
                        rows.push((*file, row));
                    }
                }
            }
        }
        // a file shows when it matches or holds something that does
        let shown: Vec<bool> = (0..files.len())
            .map(|file| file_matches[file] || rows.iter().any(|(of, row)| *of == file && !matches!(row.selection, Selection::File(_))))
            .collect();
        let mut visible: Vec<Row> = Vec::new();
        for (file, row) in rows.into_iter().filter(|(file, row)| !matches!(row.selection, Selection::File(_)) || shown[*file]) {
            // back from an included file: say whose rows these are
            if !matches!(row.selection, Selection::File(_)) && visible.last().is_some_and(|last| last.depth > row.depth) {
                let path = files[file].path().to_path_buf();
                visible.push(Row { selection: Selection::File(path), depth: row.depth, block: None, continued: true });
            }
            visible.push(row);
        }
        visible
    }

    pub(crate) fn select(&mut self, selection: Selection) {
        if let Some(editor) = &self.editor {
            if editor.changed() {
                self.error("Save or cancel the edit first.");
                return;
            }
            self.editor = None;
        }
        self.reveal = true;
        match selection {
            Selection::Host(alias) => self.select_host(alias),
            other => self.selected = Some(other),
        }
    }

    /// The sidebar entry holding line `line` (from 1) of `path`: the shown host or another host
    /// when the line is in its block, else the rule. `None` for files not in the sidebar.
    fn entry_at(&self, path: &Path, line: usize) -> Option<Selection> {
        let index = self.hosts.file_index(path)?;
        let config = self.hosts.files()[index].config();
        let Some(block) = config.blocks().into_iter().rfind(|block| block.header() < line) else {
            return Some(Selection::Rule(path.to_path_buf(), None));
        };
        let defines = |host: &Host| host.file() == index && host.block().header() == block.header();
        if let Some(Selection::Host(alias)) = &self.selected
            && self.hosts.find(alias).is_some_and(defines)
        {
            return Some(Selection::Host(alias.clone()));
        }
        Some(match self.hosts.hosts().iter().find(|host| defines(host)) {
            Some(host) => Selection::Host(host.alias().to_string()),
            None => Selection::Rule(path.to_path_buf(), Some(block.header())),
        })
    }

    /// `selection` as the sidebar shows it: a block that now names a new host is that host.
    pub(crate) fn sidebar_selection(&self, selection: Selection) -> Selection {
        match &selection {
            Selection::Rule(path, Some(header)) => {
                let index = self.hosts.file_index(path);
                match self.hosts.hosts().iter().find(|host| Some(host.file()) == index && host.block().header() == *header) {
                    Some(host) => Selection::Host(host.alias().to_string()),
                    None => selection,
                }
            }
            _ => selection,
        }
    }

    pub(crate) fn select_host(&mut self, alias: String) {
        self.selected = Some(Selection::Host(alias.clone()));
        self.show(alias);
    }

    fn show(&mut self, alias: String) {
        let shown = Shown::new(alias);
        for err in shown.effective.errors() {
            if !self.errors.contains(err) {
                self.errors.push(err.clone());
            }
        }
        self.shown = Some(shown);
    }

    /// Arrow keys and Enter. In the search field, Down enters the list and Enter connects when
    /// exactly one host matches; in the list, Up on the first entry returns to the search field.
    fn navigate(&mut self, ctx: &egui::Context) {
        if self.dialog.is_some() {
            return;
        }
        let pressed = |key| ctx.input_mut(|input| input.consume_key(Modifiers::NONE, key));
        // a continued file's row repeats one above: the arrows skip it
        let entries: Vec<Selection> = self.visible_entries().into_iter().filter(|row| !row.continued).map(|row| row.selection).collect();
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
        if self.editor.as_ref().is_some_and(Editor::changed) {
            return self.error("Save or cancel the edit first.");
        }
        let file = match &self.selected {
            Some(Selection::File(path) | Selection::Rule(path, _)) => Some(path.clone()),
            Some(Selection::Host(alias)) => self.hosts.find(alias).map(|host| self.hosts.files()[host.file()].path().to_path_buf()),
            None => None,
        };
        // a file read only for some hosts may not be read for the new one
        let file = file.filter(|path| self.hosts.file_index(path).is_none_or(|index| !self.hosts.files()[index].conditional()));
        let Some(file) = file.or_else(|| self.hosts.files().first().map(|file| file.path().to_path_buf())).or_else(effective::user_config) else { return };
        if !file.exists() {
            // the first host: ssh's config does not exist yet
            if let Err(err) = sshore_core::paths::write_private(&file, b"") {
                return self.error(format!("{}: {err}", file.display()));
            }
            self.reload_quietly();
        }
        match HostEditor::new_host(&self.hosts, file) {
            Ok(editor) => self.editor = Some(Editor::Host(Box::new(editor))),
            Err(err) => self.error(err),
        }
    }

    fn edit(&mut self, path: &Path) {
        if let Err(err) = launch::open_in_editor(path, &self.settings) {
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
    /// exists.
    pub(crate) fn reload_quietly(&mut self) {
        // a rule is selected by its line; after a change elsewhere it is found by its header
        let rule = match &self.selected {
            Some(Selection::Rule(path, header)) => self.rule_block(path, *header).map(|(config, block)| (path.clone(), rule_label(&config, block.as_ref()))),
            _ => None,
        };
        self.hosts = Hosts::load();
        // otherwise shown only while nothing is selected
        for err in self.hosts.errors() {
            if !self.errors.contains(err) {
                self.errors.push(err.clone());
            }
        }
        self.index = self.settings.store.as_ref().and_then(Index::load);
        self.reopen_store();
        self.shown_rule = None;
        match self.selected.clone() {
            Some(Selection::Host(alias)) if self.hosts.find(&alias).is_some() => self.select_host(alias),
            Some(Selection::File(path)) if self.hosts.file_index(&path).is_some() => {}
            Some(Selection::Rule(path, header)) => {
                let (_, label) = rule.expect("a selected rule has a label");
                let same = |header: Option<usize>| self.rule_block(&path, header).is_some_and(|(config, block)| rule_label(&config, block.as_ref()) == label);
                let found = match same(header) {
                    true => Some(header),
                    false => self.rule_block(&path, None).and_then(|(config, _)| {
                        config.blocks().iter().map(|block| Some(block.header())).find(|header| same(*header))
                    }),
                };
                self.selected = found.map(|header| Selection::Rule(path, header));
            }
            _ => self.selected = None,
        }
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
            theme::field(ui, "Editor", "Command that edits a config file; {file} is replaced by its path. Empty: the system's default application.", |ui| {
                enter |= submitted(&theme::text_input(ui, &mut dialog.editor, "System default", None, ui.available_width()));
            });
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
        };
        // the dialog may have opened another one in its place
        if self.dialog.is_none() {
            self.dialog = open;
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
            let title = match (&self.editor, self.selected.clone()) {
                (Some(editor), _) => {
                    let can_save = editor.can_save();
                    let title = editor.title();
                    if theme::button_enabled(ui, can_save, Kind::Primary, Some(Icon::Check), "Save").on_hover_text("Ctrl+S").clicked() {
                        self.save_editor();
                    }
                    if theme::button(ui, Kind::Secondary, None, "Cancel").clicked() {
                        self.editor = None;
                    }
                    title
                }
                (None, Some(Selection::Host(alias))) if self.hosts.find(&alias).is_some() => {
                    if theme::button(ui, Kind::Primary, Some(Icon::Play), "Connect").clicked() {
                        self.connect(&alias);
                    }
                    if theme::button(ui, Kind::Secondary, Some(Icon::Edit), "Edit").clicked() {
                        match HostEditor::edit_host(&self.hosts, &alias) {
                            Ok(editor) => self.editor = Some(Editor::Host(Box::new(editor))),
                            Err(err) => self.error(err),
                        }
                    }
                    alias
                }
                (None, Some(Selection::File(path))) => {
                    if theme::button(ui, Kind::Secondary, Some(Icon::Edit), "Edit").clicked() {
                        match FileEditor::open(&path) {
                            Ok(editor) => self.editor = Some(Editor::File(editor)),
                            Err(err) => self.error(err),
                        }
                    }
                    display_path(&path)
                }
                (None, Some(Selection::Rule(path, header))) => match self.rule_block(&path, header) {
                    Some((config, block)) => {
                        if theme::button(ui, Kind::Secondary, Some(Icon::Edit), "Edit").clicked() {
                            self.edit_rule(&path, header);
                        }
                        rule_label(&config, block.as_ref())
                    }
                    None => String::new(),
                },
                _ => String::new(),
            };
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

    /// The files with their hosts and rules, in the order ssh reads them; included files nest
    /// where they are included.
    fn sidebar(&mut self, ui: &mut Ui) {
        const NEST: f32 = 12.0;
        let palette = theme::palette(ui);
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            // the previous row's block and its icon, to join hosts that share a block
            let mut previous: Option<((usize, usize), Rect)> = None;
            for (index, row) in self.visible_entries().into_iter().enumerate() {
                let selected = self.selected.as_ref() == Some(&row.selection);
                let nest = row.depth as f32 * NEST;
                let (response, action) = match &row.selection {
                    Selection::File(path) => {
                        if index > 0 {
                            ui.add_space(if row.depth == 0 { 10.0 } else { 4.0 });
                        }
                        let text = if row.continued { format!("{}, continued", display_path(path)) } else { display_path(path) };
                        let row = theme::ListRow {
                            selected,
                            icon: Icon::File,
                            text: &text,
                            font: theme::medium(12.5),
                            text_color: palette.muted,
                            indent: nest,
                            action: (Icon::Edit, "Edit in your editor"),
                        };
                        row.show(ui)
                    }
                    Selection::Host(alias) => {
                        let list_row = theme::ListRow {
                            selected,
                            icon: Icon::Server,
                            text: alias,
                            font: egui::FontId::proportional(14.0),
                            text_color: palette.text,
                            indent: 10.0 + nest,
                            action: (Icon::Play, "Connect"),
                        };
                        list_row.show(ui)
                    }
                    Selection::Rule(path, header) => {
                        let text = self.rule_block(path, *header).map(|(config, block)| rule_label(&config, block.as_ref())).unwrap_or_default();
                        let row = theme::ListRow {
                            selected,
                            icon: Icon::Asterisk,
                            text: &text,
                            font: egui::FontId::proportional(13.0),
                            text_color: palette.muted,
                            indent: 10.0 + nest,
                            action: (Icon::Edit, "Edit"),
                        };
                        row.show(ui)
                    }
                };
                if selected && std::mem::take(&mut self.reveal) {
                    response.scroll_to_me(None);
                }
                // hosts named by one Host line: a bracket joins them
                let icon = Rect::from_center_size(pos2(response.rect.left() + 10.0 + nest + 2.0, response.rect.center().y), vec2(4.0, 12.0));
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
                    Selection::File(path) if action => self.edit(&path),
                    Selection::Host(alias) if action => self.connect(&alias),
                    Selection::Rule(path, header) if action => {
                        self.select(Selection::Rule(path.clone(), header));
                        self.edit_rule(&path, header);
                    }
                    selection if response.clicked() => self.select(selection),
                    _ => {}
                }
            }
        });
    }

    /// The file and block of a rule; `None` when the file or block is gone.
    fn rule_block(&self, path: &Path, header: Option<usize>) -> Option<(ConfigFile, Option<Block>)> {
        let config = self.hosts.files()[self.hosts.file_index(path)?].config();
        match header {
            Some(header) => config.blocks().into_iter().find(|block| block.header() == header).map(|block| (config.clone(), Some(block))),
            None => Some((config.clone(), None)),
        }
    }

    fn edit_rule(&mut self, path: &Path, header: Option<usize>) {
        if self.editor.as_ref().is_some_and(Editor::changed) {
            return self.error("Save or cancel the edit first.");
        }
        match BlockEditor::open(&self.hosts, path, header) {
            Ok(editor) => self.editor = Some(Editor::Block(Box::new(editor))),
            Err(err) => self.error(err),
        }
    }

    fn details(&mut self, ui: &mut Ui) {
        // each host, file and editor keeps its own scroll position
        let shown = match (&self.editor, &self.selected) {
            (Some(editor), _) => editor.title(),
            (None, Some(Selection::Host(alias))) => format!("host {alias}"),
            (None, Some(Selection::File(path))) => format!("file {}", path.display()),
            (None, Some(Selection::Rule(path, header))) => format!("rule {} {header:?}", path.display()),
            (None, None) => String::new(),
        };
        egui::ScrollArea::vertical().id_salt(shown).auto_shrink(false).show(ui, |ui| {
            egui::Frame::new().inner_margin(Margin { left: 24, right: 24, top: 10, bottom: 24 }).show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(720.0));
                if self.editor.is_some() {
                    return self.show_editor(ui);
                }
                match self.selected.clone() {
                    Some(Selection::Host(alias)) if self.hosts.find(&alias).is_some() => self.host(&alias, ui),
                    Some(Selection::File(path)) => self.file(&path, ui),
                    Some(Selection::Rule(path, header)) => self.rule(&path, header, ui),
                    _ => self.nothing_selected(ui),
                }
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

    fn file(&mut self, path: &Path, ui: &mut Ui) {
        let Some(index) = self.hosts.file_index(path) else { return };
        let aliases: Vec<&str> = self.hosts.hosts().iter().filter(|host| host.file() == index).map(Host::alias).collect();
        let rules: Vec<String> = self
            .hosts
            .entries()
            .iter()
            .filter_map(|entry| match entry {
                Entry::Rule { file, block, .. } if *file == index => Some(rule_label(self.hosts.files()[index].config(), block.as_ref())),
                _ => None,
            })
            .collect();
        let list = |items: Vec<String>| if items.is_empty() { "none".to_string() } else { items.join(", ") };
        theme::section(ui, "Config file");
        theme::properties(
            ui,
            &[("Path", path.display().to_string()), ("Hosts", list(aliases.iter().map(|alias| alias.to_string()).collect())), ("Rules", list(rules))],
        );
    }

    /// A rule: its settings, and the hosts it applies to with what it decides for them.
    fn rule(&mut self, path: &Path, header: Option<usize>, ui: &mut Ui) {
        let Some((config, block)) = self.rule_block(path, header) else { return };
        let palette = theme::palette(ui);
        let selection = Selection::Rule(path.to_path_buf(), header);
        let header_line = block.as_ref().map(|block| ConfigLine::parse(config.lines()[block.header()].text()));
        let host_patterns = header_line
            .as_ref()
            .and_then(ConfigLine::directive)
            .filter(|(keyword, _)| keyword.eq_ignore_ascii_case("Host"))
            .map(|(_, patterns)| patterns.to_vec());
        if self.shown_rule.as_ref().is_none_or(|shown| shown.selection != selection) {
            let line = header.map_or(0, |header| header + 1);
            let (applies, others): (Vec<_>, Vec<_>) = self
                .hosts
                .hosts()
                .iter()
                .map(|host| (host.alias().to_string(), effective::evaluate(Destination::host(host.alias()), &Files::standard())))
                .partition(|(_, effective)| effective.sections().iter().any(|section| section.file == path && section.line == line));
            // Host compares the name typed, which surprises when the HostName matches instead
            let missed = match &host_patterns {
                Some(patterns) => {
                    others.into_iter().filter(|(_, effective)| effective::host_matches(&effective.host_name(), patterns)).map(|(alias, _)| alias).collect()
                }
                None => Vec::new(),
            };
            self.shown_rule = Some(RuleShown { selection, applies, missed });
        }
        let description = block.as_ref().map(|block| block.description(&config)).unwrap_or_default();
        if !description.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new(description).color(palette.muted));
        }

        theme::section(ui, "Settings");
        let lines = match &block {
            Some(block) => block.body(),
            None => 0..config.blocks().first().map_or(config.lines().len(), Block::header),
        };
        let mut settings = Rows::default();
        for index in lines {
            if let Some((keyword, args)) = config.lines()[index].directive() {
                settings.push(keyword, vec![Line::from(args.join(" "), &Source::Line { file: path.to_path_buf(), line: index + 1 })]);
            }
        }
        let mut click = None;
        if settings.items.is_empty() {
            theme::note(ui, "None.", palette.muted);
        } else {
            click = settings.show(ui);
        }

        theme::section(ui, "Applies to");
        let explanation = match (&header_line, &host_patterns) {
            (None, _) => "Lines before the first Host or Match apply to every host that reads this file.".to_string(),
            (Some(_), None) => "Hosts that meet the criteria. exec, localnetwork, canonical and version are decided only when connecting; \
                                sshore shows them as conditions and runs nothing."
                .to_string(),
            (Some(_), Some(patterns)) if patterns.iter().all(|pattern| sshore_core::config::is_concrete_pattern(pattern)) => {
                format!("More settings for {}, read where this block stands.", patterns.join(", "))
            }
            (Some(_), Some(_)) => "Hosts whose name as typed after ssh matches, not their HostName; also names not in your config.".to_string(),
        };
        theme::note(ui, &format!("{explanation} Earlier values win over this rule's, and its values win over later ones."), palette.muted);
        let shown = self.shown_rule.as_ref().expect("set above");
        ui.add_space(6.0);
        if shown.applies.is_empty() {
            theme::note(ui, "No host in your config.", palette.muted);
        } else {
            let mut rows = Rows::default();
            let line = header.map_or(0, |header| header + 1);
            for (alias, effective) in &shown.applies {
                let Some(section) = effective.sections().iter().find(|section| section.file == path && section.line == line) else { continue };
                let mut lines = section_lines(effective, section, alias, true);
                if let Some(first) = lines.first_mut() {
                    first.muted = false;
                }
                rows.push_link(alias, Selection::Host(alias.clone()), lines);
            }
            click = click.or(rows.show(ui));
        }
        if let Some(patterns) = &host_patterns
            && !shown.missed.is_empty()
        {
            ui.add_space(6.0);
            let text = format!(
                "Not {}: their HostName matches, but Host compares the name typed after ssh. Match host {} would compare the HostName.",
                shown.missed.join(", "),
                patterns.join(",")
            );
            theme::note(ui, &text, palette.warning);
        }
        if let Some(click) = click {
            self.follow(click);
        }
    }

    /// Goes to what was clicked in a details card.
    fn follow(&mut self, click: Click) {
        match click {
            Click::Select(selection) => self.select(selection),
            Click::Source(Source::Line { file, line }) => match self.entry_at(&file, line) {
                Some(selection) => self.select(selection),
                // the system config: not in the sidebar
                None => self.edit(&file),
            },
            Click::Source(_) => {}
        }
    }

    fn host(&mut self, alias: &str, ui: &mut Ui) {
        let Some(host) = self.hosts.find(alias) else { return };
        let description = host.block().description(self.hosts.files()[host.file()].config());
        if !description.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new(description).color(theme::palette(ui).muted));
        }
        if self.shown.as_ref().is_none_or(|shown| shown.alias != alias) {
            self.show(alias.to_string());
        }
        let Some(shown) = &self.shown else { return };
        theme::section(ui, "Connection");
        let mut click = self.connection(shown).show(ui);
        let settings = settings(&shown.effective);
        if !settings.items.is_empty() {
            theme::section(ui, "Settings");
            click = click.or(settings.show(ui));
        }
        theme::section(ui, "Read from");
        let palette = theme::palette(ui);
        theme::note(
            ui,
            "What applies to this host, in the order ssh reads it. For most settings the first value found wins; \
             key files, forwards and SendEnv add up.",
            palette.muted,
        );
        ui.add_space(6.0);
        click = click.or(self.read_from(shown).show(ui));
        if let Some(click) = click {
            self.follow(click);
        }
    }

    /// Every part of the config that applies to the shown host, with what it sets.
    fn read_from(&self, shown: &Shown) -> Rows {
        let effective = &shown.effective;
        let defining = self.hosts.find(&shown.alias).map(|host| (self.hosts.files()[host.file()].path().to_path_buf(), host.block().header() + 1));
        let mut rows = Rows::default();
        for section in effective.sections() {
            let used = effective.values().iter().chain(effective.alternatives().iter().map(|alternative| &alternative.value)).chain(effective.shadowed());
            if section.header.is_none() && !used.into_iter().any(|value| section.contains(&value.source)) {
                // nothing but comments and includes
                continue;
            }
            let role = match &section.header {
                None => "Top of file",
                Some(_) if defining.as_ref() == Some(&(section.file.clone(), section.line)) => "This host",
                Some(header) if names(header, &shown.alias) => "Also this host",
                Some(_) => "Rule",
            };
            let text = section.header.clone().unwrap_or_else(|| "Lines before the first block".into());
            let mut lines = vec![Line::from(text, &Source::Line { file: section.file.clone(), line: section.line.max(1) })];
            lines.extend(section_lines(effective, section, &shown.alias, false));
            rows.push(role, lines);
        }
        rows
    }

    /// Where the password for `user` on `alias` comes from when ssh asks for one.
    fn password_status(&self, alias: &str, user: &str, never_save: bool) -> String {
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

    fn connection(&self, shown: &Shown) -> Rows {
        let effective = &shown.effective;
        let mut rows = Rows::default();
        rows.push_value(effective, "Host name", "hostname", effective.host_name());
        rows.push_value(effective, "User", "user", effective.user());
        rows.push_value(effective, "Port", "port", effective.port());
        match effective.get("proxycommand") {
            Some(command) => rows.push_value(effective, "Proxy command", "proxycommand", command.text()),
            None if !effective.jumps().is_empty() || effective.alternatives_for("proxyjump").next().is_some() => {
                let jumps = effective.jumps();
                rows.push_value(effective, "Jump hosts", "proxyjump", if jumps.is_empty() { "None".into() } else { jumps.join(" → ") })
            }
            None => {}
        }
        let auth = Auth::of(effective);
        rows.push("Authentication", vec![Line::plain(auth.describe())]);
        if auth != Auth::PasswordOnly && auth != Auth::Other {
            rows.push("Keys", key_files(effective));
        }
        if auth.uses_password() {
            rows.push("Password", vec![Line::plain(&self.password_status(&shown.alias, &effective.user(), shown.never_save))]);
        }
        rows
    }
}

/// The values not shown in the Connection card, by keyword in the order ssh found them.
fn settings(effective: &Effective) -> Rows {
    let mut keys: Vec<(&str, &str)> = Vec::new();
    let values = effective.values().iter().chain(effective.alternatives().iter().map(|alternative| &alternative.value));
    for value in values {
        if !CONNECTION_KEYS.contains(&value.key.as_str()) && !keys.iter().any(|(key, _)| *key == value.key) {
            keys.push((&value.key, &value.keyword));
        }
    }
    let mut rows = Rows::default();
    for (key, keyword) in keys {
        let mut lines: Vec<Line> = effective.all(key).map(|value| Line::from(value.text(), &value.source)).collect();
        lines.extend(alternatives(effective, key));
        rows.push(keyword, lines);
    }
    rows
}

/// What conditions (not evaluated) may set `key` to.
fn alternatives(effective: &Effective, key: &str) -> Vec<Line> {
    effective
        .alternatives_for(key)
        .map(|alternative| Line {
            text: match effective.expand(&alternative.value) {
                none if none.eq_ignore_ascii_case("none") => format!("None, if {}", alternative.condition),
                value => format!("{value}, if {}", alternative.condition),
            },
            muted: true,
            source: Some(alternative.value.source.clone()),
        })
        .collect()
}

/// What a section sets for `alias`, what of it loses to earlier values, and its condition. `brief`
/// names only what is not used, for a list of hosts under the section itself.
fn section_lines(effective: &Effective, section: &Section, alias: &str, brief: bool) -> Vec<Line> {
    let muted = |text: String| Line { text, muted: true, source: None };
    let mut lines = Vec::new();
    let keywords = |values: Vec<&Value>| {
        let mut words: Vec<&str> = Vec::new();
        for value in values {
            if !words.iter().any(|word| word.eq_ignore_ascii_case(&value.keyword)) {
                words.push(&value.keyword);
            }
        }
        words.join(", ")
    };
    let sets: Vec<&Value> = effective.values().iter().filter(|value| section.contains(&value.source)).collect();
    let would: Vec<&Value> =
        effective.alternatives().iter().map(|alternative| &alternative.value).filter(|value| section.contains(&value.source)).collect();
    let lost: Vec<&Value> = effective.shadowed().iter().filter(|value| section.contains(&value.source)).collect();
    // what it decides over the host's own lines, which come later
    let over: Vec<&Value> = effective
        .shadowed()
        .iter()
        .filter(|value| effective.winner(value).is_some_and(|winner| section.contains(&winner.source)))
        .filter(|value| effective.sections().iter().any(|own| own.contains(&value.source) && own.header.as_deref().is_some_and(|header| names(header, alias))))
        .collect();
    let earlier = || -> String {
        let earlier: Vec<String> = lost
            .iter()
            .map(|value| match effective.winner(value) {
                Some(winner) => format!("{} ({} first)", value.keyword, source_label(&winner.source)),
                None => format!("{} (removed later)", value.keyword),
            })
            .collect();
        earlier.join(", ")
    };
    match (sets.is_empty(), would.is_empty()) {
        (false, _) if brief && lost.is_empty() => lines.push(muted("Uses all of it".into())),
        (false, _) if brief => lines.push(muted(format!("Uses all but {}", earlier()))),
        (true, false) if brief && lost.is_empty() => lines.push(muted("Would use all of it".into())),
        (true, false) if brief => lines.push(muted(format!("Would use all but {}", earlier()))),
        (true, true) if brief && !lost.is_empty() => lines.push(muted(format!("Uses none of it: {}", earlier()))),
        (false, _) => lines.push(muted(format!("Sets {}", keywords(sets)))),
        (true, false) => lines.push(muted(format!("Would set {}", keywords(would)))),
        (true, true) if lost.is_empty() => lines.push(muted("Sets nothing".into())),
        (true, true) => lines.push(muted("Sets nothing that is used".into())),
    }
    if !over.is_empty() {
        lines.push(muted(format!("Wins over {alias}'s own {}, which comes later", keywords(over))));
    }
    if !lost.is_empty() && !brief {
        lines.push(muted(format!("Not used: {}", earlier())));
    }
    if let Some(condition) = &section.condition {
        lines.push(muted(format!("Only if {condition}")));
    }
    lines
}

/// Whether a `Host` line names `alias` itself, not by pattern.
fn names(header: &str, alias: &str) -> bool {
    match ConfigLine::parse(header).directive() {
        Some((keyword, patterns)) => keyword.eq_ignore_ascii_case("Host") && patterns.iter().any(|pattern| pattern == alias),
        None => false,
    }
}

/// How the sidebar names a rule: its header line, or "Top of file".
pub(crate) fn rule_label(config: &ConfigFile, block: Option<&Block>) -> String {
    match block {
        Some(block) => config.lines()[block.header()].text().trim().to_string(),
        None => "Top of file".into(),
    }
}

/// What was clicked in a details card.
enum Click {
    /// A value's source: go to its line.
    Source(Source),
    Select(Selection),
}

/// Rows of a properties card, with where their values come from.
#[derive(Default)]
struct Rows {
    items: Vec<theme::Property>,
    sources: Vec<Vec<Option<Source>>>,
    keys: Vec<Option<Selection>>,
}

/// One line of a value and where it comes from.
struct Line {
    text: String,
    muted: bool,
    source: Option<Source>,
}

impl Line {
    fn plain(text: &str) -> Self {
        Self { text: text.to_string(), muted: false, source: None }
    }

    fn from(text: String, source: &Source) -> Self {
        Self { text, muted: false, source: Some(source.clone()) }
    }
}

impl Rows {
    fn push(&mut self, key: &str, lines: Vec<Line>) {
        self.push_row(key, None, lines);
    }

    /// A row whose key goes to `selection`.
    fn push_link(&mut self, key: &str, selection: Selection, lines: Vec<Line>) {
        self.push_row(key, Some(selection), lines);
    }

    fn push_row(&mut self, key: &str, selection: Option<Selection>, lines: Vec<Line>) {
        self.sources.push(lines.iter().map(|line| line.source.clone()).collect());
        let lines = lines
            .into_iter()
            .map(|line| theme::ValueLine {
                link: matches!(line.source, Some(Source::Line { .. })),
                source: line.source.as_ref().map(source_label),
                text: line.text,
                muted: line.muted,
            })
            .collect();
        self.items.push(theme::Property { key: key.to_string(), key_link: selection.is_some(), lines });
        self.keys.push(selection);
    }

    /// `value` with where it comes from (a config line, else ssh's default), and what
    /// conditions may set it to.
    fn push_value(&mut self, effective: &Effective, label: &str, key: &str, value: String) {
        let source = effective.get(key).map_or(Source::Default, |value| value.source.clone());
        let mut lines = vec![Line::from(value, &source)];
        lines.extend(alternatives(effective, key));
        self.push(label, lines);
    }

    /// Draws the card; returns what was clicked.
    fn show(&self, ui: &mut Ui) -> Option<Click> {
        match theme::property_rows(ui, &self.items)? {
            (row, None) => self.keys[row].clone().map(Click::Select),
            (row, Some(line)) => self.sources[row][line].clone().map(Click::Source),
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

        self.navigate(&ctx);
        if self.editor.as_ref().is_some_and(Editor::can_save) && ctx.input_mut(|input| input.consume_key(Modifiers::COMMAND, Key::S)) {
            self.save_editor();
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

/// The key files ssh would offer that exist, as `~/...`, and whether keys in an agent are offered
/// too (unless `IdentitiesOnly` is set).
fn key_files(effective: &Effective) -> Vec<Line> {
    let configured: Vec<&Value> = effective.all("identityfile").collect();
    let mut lines: Vec<Line> = effective
        .identity_files()
        .iter()
        .enumerate()
        .filter(|(_, file)| file.is_file())
        .map(|(index, file)| Line::from(display_path(file), configured.get(index).map_or(&Source::Default, |value| &value.source)))
        .collect();
    let agent = !effective.get("identitiesonly").is_some_and(|value| matches!(value.text().as_str(), "yes" | "true"));
    match (lines.is_empty(), agent) {
        (true, true) => lines.push(Line::plain("None found; keys in the agent")),
        (true, false) => lines.push(Line::plain("None found")),
        (false, true) => lines.push(Line { text: "and keys in the agent".into(), muted: true, source: None }),
        (false, false) => {}
    }
    lines.extend(alternatives(effective, "identityfile"));
    lines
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
