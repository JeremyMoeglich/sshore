//! The window: the config files and their hosts in the sidebar, the selected one's details beside
//! them. Drawn by egui on the CPU, so it starts without a GPU and looks the same everywhere.

mod generate;
mod unlock;
mod upload;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use egui::{Align, Align2, Frame, Id, Key, Layout, Margin, Modifiers, Rect, RichText, Sense, Stroke, TextEdit, Ui, UiBuilder, pos2, vec2};
use egui_software_backend::{SoftwareBackend, SoftwareBackendAppConfiguration};

use sshore_core::effective::{self, Source};
use sshore_core::handover::save::Inbox;
use sshore_core::hosts::{ConfigWatch, Host, Hosts};
use sshore_core::settings::Settings;
use sshore_core::upload::PublicKey;
use sshore_core::store::{self, Decrypted, StoreConfig, StoreKey};
use sshore_core::keyring::{Lease, Retention};
use sshore_core::{askpass, handover, launch};

use crate::host_page::HostPage;
use crate::icons::Icon;
use crate::page::{Page, Then};
use crate::store_dialog::{self, StoreDialog, UnlockChoice};
use crate::theme::{self, Kind};
use crate::sync;

pub fn run(on_presented: impl FnOnce(Box<dyn Fn() + Send>) + Send + 'static) -> Result<(), String> {
    let config = SoftwareBackendAppConfiguration::new()
        .inner_size(Some(vec2(960.0, 600.0)))
        .min_inner_size(Some(vec2(704.0, 410.0)))
        .title(Some("sshore".into()))
        // Wayland: names the app for the compositor, which window activation requires.
        .app_id(Some("sshore".into()))
        // X11 and Windows; Wayland compositors take the icon from the desktop entry named after the app id
        .icon(window_icon());
    egui_software_backend::run_app_with_software_backend(config, Sshore::new, on_presented).map_err(|err| err.to_string())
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
/// How long the config files must stay unchanged before a watched change is read: editors and
/// syncing tools write in bursts.
const CONFIG_SETTLE: Duration = Duration::from_millis(200);
const SIDEBAR_WIDTH: f32 = 240.0;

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
    count: usize,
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
    pub decrypted: Decrypted,
    pub lease: Lease,
    /// Dropping or replacing the unlock revokes all outstanding return tickets.
    inbox: Option<Box<Inbox>>,
    _watch: Option<Box<store::StoreWatch>>,
    refresh_after: Option<Instant>,
    refreshing: bool,
}

/// Results of work done off the UI thread, applied at the next frame.
pub(crate) enum Done {
    Storage(std::io::Result<()>),
    Store { job: u64, lease: Lease, opened: Result<Decrypted, String> },
    Keyring(unlock::ResultOf),
    IdentityFile(u64, Option<PathBuf>),
    Generated(u64, Result<PublicKey, String>),
    PublicKey(u64, Option<(PathBuf, Result<PublicKey, String>)>),
    HandedOver { generation: u64, alias: String, upload: Option<PublicKey>, handoff: Result<askpass::Handoff, String> },
    SaveReady,
    StoreDirty,
    /// Something changed where the ssh config is read from.
    ConfigDirty,
    Refreshed { job: u64, result: Result<Option<Decrypted>, String> },
    /// The editor renamed entries or saved a password.
    StoreChanged(Result<Decrypted, String>),
    Dialog(store_dialog::Done),
    Sync(sync::Done),
}

/// Runs blocking work (ssh, KeePass, file choosers) on its own thread.
#[derive(Clone)]
pub(crate) struct Worker {
    done: mpsc::Sender<Done>,
    ctx: egui::Context,
}

impl Worker {
    pub(crate) fn spawn(&self, work: impl FnOnce() -> Done + Send + 'static) -> std::thread::JoinHandle<()> {
        let Self { done, ctx } = self.clone();
        std::thread::spawn(move || {
            // fails once the window is gone, which drops the result (and any handover file)
            if done.send(work()).is_ok() {
                ctx.request_repaint();
            }
        })
    }
}

/// A write belongs to the unlock that started it, even if the user locks or relinks meanwhile.
struct StoreWrite {
    job: u64,
    database: PathBuf,
    alias: String,
    password: bool,
    draft: Option<(String, Arc<String>)>,
    thread: std::thread::JoinHandle<()>,
}

enum Dialog {
    Generate(Box<generate::Generate>),
    Upload(upload::Upload),
    Settings(SettingsDialog),
    Store(StoreDialog),
    Sync(Box<sync::Dialog>),
    /// The page has changes; then what was asked for.
    Unsaved(Then),
}

struct SettingsDialog {
    terminal: String,
    editor: String,
    retention: UnlockChoice,
}

pub(crate) struct Sshore {
    storage_started: bool,
    hosts: Hosts,
    pub(crate) sync: sync::Manager,
    pub(crate) settings: Settings,
    pub(crate) lock: Lock,
    /// The database open whose result counts; a lock or a newer open supersedes it.
    lock_job: u64,
    writing: Option<StoreWrite>,
    saved: Option<(String, Instant)>,
    jobs: u64,
    pub(crate) worker: Worker,
    done: mpsc::Receiver<Done>,
    next_keyring_check: Instant,
    keyring: unlock::Keyring,
    /// Passwords handed to connections that may not have started yet; dropped with the app.
    handovers: Vec<handover::Token>,
    pub(crate) selected: Option<Selection>,
    /// Scroll the sidebar to the selection at the next frame.
    reveal: bool,
    /// The selected host or file, or a new host.
    pub(crate) page: Option<Page>,
    search: String,
    wave: Option<egui::TextureHandle>,
    folded: HashSet<PathBuf>,
    /// Searching opens all matching groups without disturbing the unfiltered list.
    search_folded: HashSet<PathBuf>,
    /// The last reload by hand: when, in which frame, and what changed.
    reloaded: Option<(Instant, u64, String)>,
    config_watch: Option<ConfigWatch>,
    /// When to check the config files after the watch saw a change.
    config_check_at: Option<Instant>,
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
            storage_started: false,
            hosts: Hosts::load(),
            sync: sync::Manager::default(),
            settings,
            lock: Lock::Locked,
            lock_job: 0,
            writing: None,
            saved: None,
            jobs: 0,
            worker: Worker { done: sender, ctx },
            done,
            next_keyring_check: Instant::now() + KEYRING_CHECK,
            keyring: unlock::Keyring::default(),
            handovers: Vec::new(),
            selected: None,
            reveal: false,
            page: None,
            search: String::new(),
            wave: None,
            folded: HashSet::new(),
            search_folded: HashSet::new(),
            reloaded: None,
            config_watch: None,
            config_check_at: None,
            dialog: None,
            errors: Vec::new(),
        };
        this.watch_config();
        this.check_keyring();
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
            Done::Storage(result) => {
                if let Err(error) = result {
                    self.error(format!("Could not initialize sshore files. {error}"));
                }
            }
            Done::Sync(sync::Done::Picked(id, path)) => {
                if let Some(Dialog::Sync(dialog)) = &mut self.dialog {
                    dialog.picked(id, path);
                }
            }
            Done::Sync(sync::Done::Finished(result)) => self.finish_sync(*result),
            Done::Keyring(result) => self.keyring_result(result),
            Done::Store { job, lease, opened } if job == self.lock_job => match opened {
                Ok(decrypted) => self.install_store(decrypted, lease),
                Err(err) => {
                    self.drop_unlock();
                    self.keyring.suspended = true;
                    self.error(format!("Could not unlock KeePass with the saved key. {err}"));
                }
            },
            Done::Store { .. } => {}
            Done::StoreDirty => self.reopen_store(),
            Done::ConfigDirty => {
                self.config_check_at.get_or_insert(Instant::now() + CONFIG_SETTLE);
            }
            Done::Refreshed { job, result } => {
                if job != self.lock_job {
                    return;
                }
                let Lock::Unlocked(unlocked) = &mut self.lock else { return };
                unlocked.refreshing = false;
                match result {
                    Ok(Some(updated)) => self.adopt_store(updated),
                    Ok(None) => {}
                    Err(err) if unlocked.refresh_after.is_none() => {
                        // Do not keep supplying stale credentials after a rekey or replacement.
                        self.drop_unlock();
                        self.error(format!("KeePass locked after a change on disk. {err}"));
                    }
                    Err(_) => {} // A later filesystem event already queued another read.
                }
            }
            Done::StoreChanged(result) => {
                let Some(write) = self.writing.take() else { return };
                match result {
                    Ok(decrypted) => {
                        // A group change can use the same verified database. Never unlock
                        // again or replace a newer session when a late result arrives.
                        if let Some(config) = &self.settings.store
                            && config.database == write.database
                            && (self.lock_job == write.job || matches!(self.lock, Lock::Locked))
                        {
                            self.adopt_store(decrypted);
                        }
                        let what = if write.password { "Password saved" } else { "KeePass updated" };
                        self.saved = Some((format!("{what} for {}", write.alias), Instant::now()));
                    }
                    Err(err) => {
                        let what = if write.password { "Could not confirm password save" } else { "Could not confirm KeePass rename" };
                        self.error(format!("{what} for {}: {err}", write.alias));
                        if self.lock_job == write.job {
                            if let Some((user, draft)) = write.draft
                                && let Some(Page::Host(host)) = &mut self.page
                                && matches!(self.lock, Lock::Unlocked(_))
                            {
                                host.restore_password(&write.alias, &user, Arc::unwrap_or_clone(draft));
                            }
                            self.reopen_store();
                        }
                    }
                }
                self.accept_save();
            }
            Done::SaveReady => self.accept_save(),
            Done::IdentityFile(job, file) => {
                if let Some(Page::Host(host)) = &mut self.page {
                    host.picked_identity(job, file, &self.hosts);
                }
            }
            Done::Generated(job, result) => {
                self.dialog = match self.dialog.take() {
                    Some(Dialog::Generate(dialog)) => dialog.finished(job, result, self),
                    other => other,
                };
            }
            Done::PublicKey(job, key) => {
                if let Some(Dialog::Upload(dialog)) = &mut self.dialog {
                    dialog.picked(job, key);
                }
            }
            Done::HandedOver { generation, alias, upload, handoff } => {
                // A lock or expiry while the terminal was being prepared
                // revokes unclaimed passwords and return tickets.
                let current = generation == self.keyring.generation && matches!(&self.lock, Lock::Unlocked(u) if !u.lease.expired());
                let handoff = if current {
                    handoff.inspect_err(|err| self.error(format!("Saved passwords not passed on: {err}"))).ok()
                } else {
                    None
                };
                match launch::open_in_terminal(&alias, handoff.as_ref().map(|h| &h.token), upload.as_ref(), &self.settings) {
                    Ok(()) => {
                        self.handovers.retain(handover::Token::pending);
                        if let Some(handoff) = handoff {
                            self.handovers.push(handoff.token);
                            if let Lock::Unlocked(unlocked) = &mut self.lock
                                && let Some(inbox) = &mut unlocked.inbox
                            {
                                inbox.register(handoff.permits);
                            }
                        }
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
        if let Lock::Unlocked(unlocked) = &mut self.lock
            && unlocked.inbox.as_mut().is_some_and(|inbox| inbox.expire())
        {
            unlocked.inbox = None;
        }
        self.check_keyring();
        // A periodic check also covers filesystems that miss watch events.
        self.reopen_store();
    }

    fn install_store(&mut self, decrypted: Decrypted, lease: Lease) {
        let Worker { done, ctx } = self.worker.clone();
        let watch = decrypted.watch(move || {
            if done.send(Done::StoreDirty).is_ok() {
                ctx.request_repaint();
            }
        });
        self.lock = Lock::Unlocked(Unlocked {
            decrypted, lease, inbox: None, _watch: watch.map(Box::new),
            // Catch a replacement between reading the database and installing the watch.
            refresh_after: Some(Instant::now()), refreshing: false,
        });
    }

    /// Keep the watch and outstanding return tickets across content updates.
    fn adopt_store(&mut self, decrypted: Decrypted) {
        let Some(config) = &self.settings.store else { return };
        if let Lock::Unlocked(unlocked) = &mut self.lock {
            if let Some(Page::Host(host)) = &mut self.page {
                host.store_changed(config, &unlocked.decrypted, &decrypted);
            }
            unlocked.decrypted = decrypted;
        }
    }

    /// Open with a key from the keyring on startup or after a terminal unlock.
    fn open_store(&mut self, key: StoreKey, lease: Lease) {
        let Some(config) = self.settings.store.clone() else { return };
        if !matches!(self.lock, Lock::Unlocked(_)) {
            self.lock = Lock::Unlocking;
        }
        let job = self.next_job();
        self.lock_job = job;
        self.worker.spawn(move || {
            let opened = Decrypted::open(&config.database, &key);
            Done::Store { job, lease, opened }
        });
    }

    pub(crate) fn writing_host(&self) -> Option<&str> {
        self.writing.as_ref().map(|write| write.alias.as_str())
    }

    pub(crate) fn write_store(&mut self, config: StoreConfig, decrypted: Decrypted, old: Option<String>, alias: String, user: String, password: String) {
        let host = alias.clone();
        let password = Arc::new(password);
        let draft = (!password.is_empty()).then(|| (user.clone(), password.clone()));
        self.start_write(config.database.clone(), alias, draft.is_some(), draft, move || {
            let change = (!password.is_empty()).then_some((user.as_str(), password.as_str()));
            decrypted.save_host(&config, old.as_deref(), &host, change)
        });
    }

    fn accept_save(&mut self) {
        if self.writing.is_some() {
            return;
        }
        let (Lock::Unlocked(unlocked), Some(config)) = (&mut self.lock, &self.settings.store) else { return };
        let Some(inbox) = &mut unlocked.inbox else { return };
        if unlocked.lease.expired() {
            self.drop_unlock();
            return;
        }
        let Some(save) = inbox.take(config) else { return };
        let db = unlocked.decrypted.clone();
        self.start_write(config.database.clone(), save.alias().to_owned(), true, None, move || save.write(&db));
    }

    fn start_write(
        &mut self, database: PathBuf, alias: String, password: bool, draft: Option<(String, Arc<String>)>,
        work: impl FnOnce() -> Result<Decrypted, String> + Send + 'static,
    ) {
        if let Lock::Unlocked(unlocked) = &mut self.lock {
            // The new job supersedes any refresh in flight.
            unlocked.refreshing = false;
            unlocked.refresh_after = Some(Instant::now());
        }
        let job = self.next_job();
        self.lock_job = job;
        self.saved = None;
        let thread = self.worker.spawn(move || Done::StoreChanged(work()));
        self.writing = Some(StoreWrite { job, database, alias, password, draft, thread });
    }

    /// Coalesce bursts from editors that write in place or replace via rename.
    fn reopen_store(&mut self) {
        if let Lock::Unlocked(unlocked) = &mut self.lock {
            unlocked.refresh_after = Some(Instant::now() + Duration::from_millis(100));
        }
    }

    fn refresh_store(&mut self, ctx: &egui::Context) {
        let (Lock::Unlocked(unlocked), Some(config)) = (&mut self.lock, &self.settings.store) else { return };
        if self.writing.is_some() || unlocked.refreshing {
            return;
        }
        let Some(at) = unlocked.refresh_after else { return };
        if at > Instant::now() {
            ctx.request_repaint_after(at.saturating_duration_since(Instant::now()));
            return;
        }
        unlocked.refresh_after = None;
        unlocked.refreshing = true;
        let job = self.lock_job;
        let db = unlocked.decrypted.clone();
        let path = config.database.clone();
        self.worker.spawn(move || Done::Refreshed { job, result: db.refresh(&path) });
    }

    fn is_folded(&self, path: &Path) -> bool {
        if self.search.trim().is_empty() { self.folded.contains(path) } else { self.search_folded.contains(path) }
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
            rows.push(Row { selection: Selection::File(file.path().to_path_buf()), block: None, count: hosts.len() });
            if self.is_folded(file.path()) {
                continue;
            }
            for host in hosts {
                rows.push(Row { selection: Selection::Host(host.alias().to_string()), block: Some((index, host.block().header())), count: 0 });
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
        if let Selection::Host(alias) = &selection
            && let Some(host) = self.hosts.find(alias)
        {
            let path = self.hosts.files()[host.file()].path();
            self.folded.remove(path);
            self.search_folded.remove(path);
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

    /// The host that Enter would launch now, shared by the shortcut and its sidebar hint.
    fn enter_target(&self, ctx: &egui::Context, rows: &[Row]) -> Option<usize> {
        if self.dialog.is_some() || egui::Popup::is_any_open(ctx) {
            return None;
        }
        let mut hosts = rows.iter().enumerate().filter(|(_, row)| matches!(row.selection, Selection::Host(_)));
        if ctx.memory(|memory| memory.has_focus(search_id())) {
            let (index, _) = hosts.next()?;
            hosts.next().is_none().then_some(index)
        } else if !ctx.egui_wants_keyboard_input() {
            hosts.find(|(_, row)| Some(&row.selection) == self.selected.as_ref()).map(|(index, _)| index)
        } else {
            None
        }
    }

    /// Down enters the list. Up on the first entry returns to the search field.
    fn navigate(&mut self, ctx: &egui::Context) {
        if self.dialog.is_some()
            || !ctx.input(|input| [Key::ArrowUp, Key::ArrowDown, Key::Enter].iter().any(|&key| input.key_pressed(key)))
            || egui::Popup::is_any_open(ctx)
        {
            return;
        }
        let pressed = |key| ctx.input_mut(|input| input.consume_key(Modifiers::NONE, key));
        let rows = self.visible_rows();
        let searching = ctx.memory(|memory| memory.has_focus(search_id()));
        if !searching && ctx.egui_wants_keyboard_input() {
            return;
        }
        let current = self.selected.as_ref().and_then(|selected| rows.iter().position(|row| &row.selection == selected));
        if !searching && pressed(Key::ArrowUp) {
            match current {
                Some(0) | None => ctx.memory_mut(|memory| memory.request_focus(search_id())),
                Some(index) => self.select(rows[index - 1].selection.clone()),
            }
        } else if pressed(Key::ArrowDown) {
            let next = if searching { 0 } else { current.map_or(0, |index| index + 1) };
            if let Some(row) = rows.get(next) {
                self.select(row.selection.clone());
                if searching {
                    ctx.memory_mut(|memory| memory.surrender_focus(search_id()));
                }
            }
        } else if pressed(Key::Enter)
            && let Some(index) = self.enter_target(ctx, &rows)
            && let Selection::Host(alias) = &rows[index].selection
        {
            self.connect(alias, None);
        }
    }

    /// Opens a terminal connecting to `alias`. While unlocked, hands the connection the saved
    /// passwords it needs first, so it does not have to open the database itself.
    fn connect(&mut self, alias: &str, upload: Option<PublicKey>) {
        if self.writing_host() == Some(alias) {
            return;
        }
        let (Lock::Unlocked(unlocked), Some(config)) = (&mut self.lock, self.settings.store.clone()) else {
            if let Err(err) = launch::open_in_terminal(alias, None, upload.as_ref(), &self.settings) {
                self.error(err);
            }
            return;
        };
        if unlocked.decrypted.read_only().is_none() && unlocked.inbox.is_none() {
            let Worker { done, ctx } = self.worker.clone();
            // The one-way handoff and terminal unlock still work if watching fails.
            unlocked.inbox = Inbox::new(move || {
                if done.send(Done::SaveReady).is_ok() {
                    ctx.request_repaint();
                }
            })
            .ok()
            .map(Box::new);
        }
        let inbox = unlocked.inbox.as_ref().map(|inbox| inbox.address());
        let database = unlocked.decrypted.database().clone();
        let alias = alias.to_string();
        let generation = self.keyring.generation;
        self.worker.spawn(move || Done::HandedOver { generation, upload, handoff: askpass::hand_over(&alias, &database, &config, inbox), alias });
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
        if matches!(self.dialog, Some(Dialog::Upload(_) | Dialog::Generate(_))) {
            self.dialog = None;
            self.error("SSH config changed. Check the destination and choose the key again.");
        }
        let fresh = Hosts::load();
        self.sync.changed(&self.hosts, &fresh);
        self.hosts = fresh;
        self.watch_config();
        // otherwise shown only while nothing is selected
        for err in self.hosts.errors() {
            if !self.errors.contains(err) {
                self.errors.push(err.clone());
            }
        }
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

    /// Watches where the config is read from, again when that changed or a directory appeared
    /// (an `Include`d directory created after loading).
    fn watch_config(&mut self) {
        let dirs = self.hosts.watch_dirs();
        if self.config_watch.as_ref().is_some_and(|watch| watch.dirs() == dirs) {
            return;
        }
        let Worker { done, ctx } = self.worker.clone();
        self.config_watch = ConfigWatch::new(dirs, move || {
            if done.send(Done::ConfigDirty).is_ok() {
                ctx.request_repaint();
            }
        });
    }

    /// Whether the config files differ on disk from what is shown, e.g. after editing them in
    /// another program.
    fn changed_on_disk(&self) -> bool {
        let fresh = Hosts::load();
        let files = |hosts: &Hosts| hosts.files().iter().map(|file| (file.path().to_path_buf(), file.config().clone())).collect::<Vec<_>>();
        files(&fresh) != files(&self.hosts)
    }

    pub(crate) fn updating_keyring(&self) -> bool {
        self.keyring.busy()
    }

    pub(crate) fn show_store(&mut self) {
        self.dialog = Some(Dialog::Store(StoreDialog::new(self)));
    }

    pub(crate) fn open_settings(&mut self) {
        self.dialog = Some(Dialog::Settings(SettingsDialog {
            terminal: self.settings.terminal.clone(),
            editor: self.settings.editor.clone(),
            retention: UnlockChoice::new(self.settings.keepass_unlock),
        }));
    }

    /// Shows the settings dialog; false once it closed.
    fn settings_dialog(&mut self, dialog: &mut SettingsDialog, ctx: &egui::Context) -> bool {
        let modal = egui::Modal::new(Id::unique("settings")).frame(theme::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(480.0);
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.spacing_mut().scroll.fade.strength = 0.0;
            if theme::dialog_title(ui, "Settings") {
                return Some(false);
            }
            let enter = egui::ScrollArea::vertical().max_height(ctx.content_rect().height() - 172.0).show(ui, |ui| {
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
                enter |= dialog.retention.show(ui);
                enter
            }).inner;
            let (save, cancel) = theme::footer(ui, |ui| {
                let save = theme::button_enabled(ui, dialog.retention.value().is_some(), Kind::Primary, None, "Save").clicked();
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
                let Some(mode) = dialog.retention.value() else { return true };
                let settings = Settings {
                    terminal: dialog.terminal.trim().to_owned(),
                    editor: dialog.editor.trim().to_owned(),
                    keepass_unlock: mode,
                    ..self.settings.clone()
                };
                if let Err(err) = self.configure(settings, None) {
                    self.error(err);
                    return true;
                }
                false
            }
            Some(false) => false,
            None => !modal.should_close(),
        }
    }

    pub(crate) fn can_open_sync(&self) -> bool {
        self.dialog.is_none() && !self.page.as_ref().is_some_and(Page::changed)
    }

    pub(crate) fn show_sync(&mut self, dialog: sync::Dialog) {
        self.dialog = Some(Dialog::Sync(Box::new(dialog)));
    }

    pub(crate) fn generate_identity(&mut self) {
        self.dialog = Some(Dialog::Generate(Box::new(generate::Generate::new(None))));
    }

    fn show_dialog(&mut self, ctx: &egui::Context) {
        let open = match self.dialog.take() {
            None => return,
            Some(Dialog::Generate(dialog)) => dialog.show(self, ctx),
            Some(Dialog::Upload(dialog)) => dialog.show(self, ctx),
            Some(Dialog::Sync(mut dialog)) => dialog.show(self, ctx).then_some(Dialog::Sync(dialog)),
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
        let modal = theme::dialog(ctx, Id::unique("unsaved"), 400.0, |ui| {
            if theme::dialog_title(ui, "Unsaved changes") {
                return Some(None);
            }
            let palette = &theme::DARK;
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

    fn notifications(&mut self, ctx: &egui::Context) {
        if let Some((_, at)) = &self.saved {
            let remaining = Duration::from_secs(2).saturating_sub(at.elapsed());
            if remaining.is_zero() {
                self.saved = None;
            } else {
                ctx.request_repaint_after(remaining);
            }
        }
        // The KeePass dialog shows its own keyring warning inline.
        let show_keyring = self.keyring.warning.is_some() && self.dialog.is_none();
        if self.errors.is_empty() && !show_keyring && self.writing.is_none() && self.saved.is_none() {
            return;
        }
        egui::Area::new(Id::unique("notifications")).anchor(Align2::RIGHT_BOTTOM, vec2(-16.0, -16.0)).order(egui::Order::Tooltip).show(ctx, |ui| {
            let palette = &theme::DARK;
            let status = self.writing.as_ref().map(|write| {
                let what = if write.password { "Saving password for" } else { "Updating KeePass for" };
                format!("{what} {}…", write.alias)
            });
            if let Some(text) = status.as_ref().or_else(|| self.saved.as_ref().map(|(text, _)| text)) {
                theme::dialog_frame(ui.ctx()).inner_margin(Margin::symmetric(14, 11)).corner_radius(8).show(ui, |ui| {
                    let label = theme::elided(ui, text, theme::medium(13.5), palette.text, 320.0);
                    let (rect, _) = ui.allocate_exact_size(vec2(26.0 + label.size().x, 20.0), Sense::hover());
                    let icon = Rect::from_center_size(rect.left_center() + vec2(8.0, 0.0), vec2(16.0, 16.0));
                    if self.writing.is_some() {
                        egui::Spinner::new().color(palette.accent).paint_at(ui, icon);
                    } else {
                        Icon::Check.paint(ui.painter(), icon, palette.accent);
                    }
                    ui.painter().galley(rect.left_center() + vec2(26.0, -label.size().y / 2.0), label, palette.text);
                });
            }
            let mut dismissed = None;
            let warning = self.keyring.warning.as_ref().filter(|_| show_keyring);
            for (index, error) in self.errors.iter().chain(warning).enumerate() {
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
                if index == self.errors.len() {
                    self.keyring.warning = None;
                } else {
                    self.errors.remove(index);
                }
            }
        });
    }

    /// The bar across the top: the search field above the sidebar, then what is selected, what
    /// can be done with it, and the app's own buttons.
    fn header(&mut self, ui: &mut Ui) {
        let palette = &theme::DARK;
        let rect = ui.max_rect();
        let left = Rect::from_min_max(rect.min, pos2(rect.left() + SIDEBAR_WIDTH, rect.bottom()));
        ui.painter().rect_filled(left, 0.0, palette.sidebar);
        ui.painter().vline(left.right() - 0.5, rect.y_range(), Stroke::new(1.0, palette.border));
        let search = left.shrink2(vec2(13.0, 10.0));
        ui.scope_builder(UiBuilder::new().max_rect(search).layout(Layout::left_to_right(Align::Center)), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let edit = TextEdit::singleline(&mut self.search).id(search_id()).hint_text(RichText::new("Search hosts").color(palette.faint));
            if theme::text_edit(ui, edit, Some(Icon::Search), search.width() - 36.0).changed() {
                self.search_folded.clear();
            }
            if theme::icon_button(ui, Icon::Plus, "New host").clicked() {
                self.new_host();
            }
        });

        let right = Rect::from_min_max(pos2(left.right() + 28.0, rect.top()), pos2(rect.right() - 20.0, rect.bottom()));
        ui.scope_builder(UiBuilder::new().max_rect(right).layout(Layout::right_to_left(Align::Center)), |ui| {
            if theme::icon_button(ui, Icon::Settings, "Settings").clicked() {
                self.open_settings();
            }
            let (icon, tip) = match (&self.lock, &self.settings.store) {
                (Lock::Unlocking, _) => (Icon::Lock, "Unlocking KeePass…"),
                (Lock::Unlocked(_), _) => (Icon::LockOpen, "KeePass unlocked"),
                (Lock::Locked, Some(_)) => (Icon::Lock, "KeePass locked"),
                (Lock::Locked, None) => (Icon::Lock, "Link a KeePass database"),
            };
            if matches!(self.lock, Lock::Unlocking) {
                ui.add_sized([28.0, 28.0], egui::Spinner::new().size(15.0).color(palette.muted));
            } else {
                let lock = theme::icon_button(ui, icon, tip);
                if matches!(self.lock, Lock::Locked) && self.settings.store.is_some() {
                    ui.painter().circle_filled(lock.rect.center() + vec2(10.0, 7.0), 2.5, palette.accent);
                }
                if lock.clicked() {
                    self.show_store();
                }
            }
            let reload = theme::icon_button_turned(ui, Icon::Refresh, "Reload ssh config", self.reload_spin(ui.ctx()));
            if reload.clicked() {
                self.reload();
            }
            self.reload_note(ui.ctx(), reload.rect);
            if matches!(self.page, Some(Page::File(_))) {
                ui.separator();
                self.actions(ui);
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                if let Some(page) = &mut self.page {
                    theme::icon(ui, Icon::File, 16.0, palette.lilac);
                    match page {
                        Page::Host(host) => {
                            let open = host.breadcrumb(ui, &self.hosts);
                            theme::alerts(ui, &host.alerts(self.settings.store.as_ref().map(|_| &self.lock)));
                            if let Some((path, line)) = open {
                                self.open_in_editor(&path, Some(line));
                            }
                        }
                        Page::File(file) => {
                            let path = display_path(file.path());
                            let alerts = file.alerts();
                            let space = if alerts.is_empty() { 0.0 } else { 28.0 + ui.spacing().item_spacing.x };
                            let label = theme::elided(ui, &path, theme::medium(15.0), palette.text, ui.available_width() - space);
                            let (rect, response) = ui.allocate_exact_size(label.size(), Sense::hover());
                            ui.painter().galley(rect.min, label, palette.text);
                            response.on_hover_text(path);
                            theme::alerts(ui, &alerts);
                        }
                    }
                }
            });
        });
    }

    /// The host banner and file toolbar both reserve the right edge for the current action.
    fn actions(&mut self, ui: &mut Ui) {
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
                let Some(alias) = page.alias().map(str::to_string) else { return };
                let enabled = self.writing_host() != Some(&alias);
                let connect = theme::button_enabled(ui, enabled, Kind::Primary, Some(Icon::Terminal), "Connect").clicked();
                if theme::button_enabled(ui, enabled, Kind::Secondary, Some(Icon::Key), "Upload public key").clicked() {
                    self.dialog = Some(Dialog::Upload(upload::Upload::new(alias, page)));
                } else if connect {
                    self.connect(&alias, None);
                }
            }
            Some(Page::File(page)) => {
                let path = page.path().to_path_buf();
                if theme::button(ui, Kind::Secondary, Some(Icon::Edit), "Open in editor").clicked() {
                    self.open_in_editor(&path, None);
                }
            }
            None => {}
        }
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
                let palette = &theme::DARK;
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
        let palette = &theme::DARK;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            // the previous row's block and its icon, to join hosts that share a block
            let mut previous: Option<((usize, usize), Rect)> = None;
            let rows = self.visible_rows();
            let enter = self.enter_target(ui.ctx(), &rows);
            for (index, row) in rows.into_iter().enumerate() {
                let selected = self.selected.as_ref() == Some(&row.selection);
                let (response, action, fold) = match &row.selection {
                    Selection::File(path) => {
                        if index > 0 {
                            ui.add_space(10.0);
                        }
                        let text = if !self.hosts.files().iter().any(|other| other.path() != path && other.path().file_name() == path.file_name())
                            && self.hosts.file_index(path) != Some(0)
                        {
                            path.file_name().unwrap_or_default().to_string_lossy().into_owned()
                        } else {
                            display_path(path)
                        };
                        let attention = self.sync.attention(path);
                        let row = theme::ListRow {
                            selected,
                            icon: if attention { Icon::Alert } else { Icon::File },
                            text: &text,
                            font: theme::medium(13.0),
                            text_color: if attention { palette.warning } else if selected { palette.text } else { palette.faint },
                            file: Some((row.count, self.is_folded(path))),
                            busy: false,
                            enter: false,
                            action: (Icon::Edit, "Open in your editor"),
                        };
                        let (response, action, fold) = row.show(ui);
                        (response.on_hover_text(display_path(path)), action, fold)
                    }
                    Selection::Host(alias) => {
                        let row = theme::ListRow {
                            selected,
                            icon: Icon::Server,
                            text: alias,
                            font: if selected { theme::medium(14.0) } else { egui::FontId::proportional(14.0) },
                            text_color: if selected { palette.text } else { palette.muted },
                            file: None,
                            busy: self.writing_host() == Some(alias),
                            enter: enter == Some(index),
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
                    Selection::File(path) if fold => {
                        let folded = if self.search.trim().is_empty() { &mut self.folded } else { &mut self.search_folded };
                        if !folded.insert(path.clone()) {
                            folded.remove(&path);
                        }
                    }
                    Selection::File(path) if action => self.open_in_editor(&path, None),
                    Selection::Host(alias) if action => self.connect(&alias, None),
                    selection if response.clicked() => self.select(selection),
                    _ => {}
                }
            }
        });
    }

    fn details(&mut self, ui: &mut Ui) {
        if matches!(self.page, Some(Page::Host(_))) {
            let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 82.0), Sense::hover());
            theme::horizon(ui, rect, &mut self.wave);
            let area = rect.shrink2(vec2(28.0, 0.0));
            ui.scope_builder(UiBuilder::new().max_rect(area).layout(Layout::right_to_left(Align::Center)), |ui| {
                self.actions(ui);
                if let Some(Page::Host(host)) = self.page.as_mut() {
                    let space = ui.available_rect_before_wrap();
                    host.identity(ui, space);
                }
            });
        }
        // each host and file keeps its own scroll position
        let shown = match (&self.page, &self.selected) {
            (Some(_), Some(Selection::Host(alias))) => format!("host {alias}"),
            (Some(_), Some(Selection::File(path))) => format!("file {}", path.display()),
            (Some(_), None) => "new host".into(),
            (None, _) => String::new(),
        };
        egui::ScrollArea::vertical().id_salt(shown).auto_shrink(false).show(ui, |ui| {
            egui::Frame::new().inner_margin(Margin { left: 28, right: 28, top: 0, bottom: 24 }).show(ui, |ui| match self.page {
                Some(_) => {
                    // pages read best as one column; the empty state centres in the whole panel
                    ui.set_max_width(ui.available_width().min(820.0));
                    self.show_page(ui)
                }
                None => self.nothing_selected(ui),
            });
        });
    }

    fn nothing_selected(&self, ui: &mut Ui) {
        let palette = &theme::DARK;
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
        if let Lock::Unlocked(unlocked) = &self.lock {
            if unlocked.lease.expired() {
                self.drop_unlock();
            } else if matches!(unlocked.lease.mode(), Retention::Timed { .. }) {
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
        let now = Instant::now();
        if now >= self.next_keyring_check {
            self.sync_keyring();
            self.next_keyring_check = now + KEYRING_CHECK;
        }
        ctx.request_repaint_after(self.next_keyring_check - now);

        // A watched change once a burst of writes settled, or back from another program, which
        // also covers filesystems that report no changes.
        let focused = ctx.input(|input| input.events.iter().any(|event| matches!(event, egui::Event::WindowFocused(true))));
        if focused || self.config_check_at.is_some_and(|at| at <= now) {
            self.config_check_at = None;
            if self.changed_on_disk() {
                self.reload_quietly();
            } else {
                self.watch_config();
            }
        } else if let Some(at) = self.config_check_at {
            ctx.request_repaint_after(at - now);
        }
        if ctx.cumulative_pass_nr() > 0 {
            if !self.storage_started {
                self.storage_started = true;
                self.worker.spawn(|| {
                    let cleanup = store::remove_legacy_index();
                    Done::Storage(cleanup.and(Settings::initialize()).and(store::migrate_backup_dir()))
                });
            }
            let reviewing = match &self.dialog {
                Some(Dialog::Sync(dialog)) => Some(dialog.path.clone()),
                _ => None,
            };
            self.tick_sync(&ctx, reviewing.as_deref());
        }
        self.refresh_store(&ctx);
        self.navigate(&ctx);
        if self.dialog.is_none() && self.page.as_ref().is_some_and(Page::can_save) && ctx.input_mut(|input| input.consume_key(Modifiers::COMMAND, Key::S)) {
            self.save_page();
        }
        let palette = &theme::DARK;
        egui::Panel::top("header").exact_size(57.0).frame(Frame::NONE.fill(palette.toolbar)).show(ui, |ui| self.header(ui));
        egui::Panel::left("sidebar")
            .resizable(false)
            .exact_size(SIDEBAR_WIDTH)
            .frame(Frame::NONE.fill(palette.sidebar).inner_margin(Margin::symmetric(10, 5)))
            .show(ui, |ui| self.sidebar(ui));
        egui::CentralPanel::default().frame(Frame::NONE.fill(palette.background)).show(ui, |ui| self.details(ui));
        self.show_dialog(&ctx);
        self.notifications(&ctx);
    }

    fn on_exit(&mut self, _: &egui::Context) {
        self.keyring.finish();
        if let Some(Dialog::Generate(dialog)) = &mut self.dialog {
            dialog.finish_write();
        }
        // Closing the window immediately after Save must not cut off the file replacement.
        if let Some(write) = self.writing.take() {
            let _ = write.thread.join();
        }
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
