//! The window: the config files and their hosts in the sidebar, the selected one's details beside
//! them. Drawn by egui on the CPU, so it starts without a GPU and looks the same everywhere.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use egui::{Align, Align2, Frame, Id, Key, Layout, Margin, Modifiers, Rect, RichText, Sense, Stroke, TextEdit, Ui, UiBuilder, pos2, vec2};
use egui_software_backend::{SoftwareBackend, SoftwareBackendAppConfiguration};

use sshore_core::hosts::{Host, Hosts};
use sshore_core::settings::Settings;
use sshore_core::ssh::Auth;
use sshore_core::store::{self, Decrypted, Index, StoreConfig, StoreKey, StoredEntry, never_save};
use sshore_core::{askpass, handover, keyring, launch};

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

#[derive(Clone, PartialEq, Eq)]
enum Selection {
    Host(String),
    File(PathBuf),
}

/// `ssh -G` output for the selected host.
enum Effective {
    Loading,
    Loaded(Loaded),
    Failed(String),
}

pub(crate) struct Loaded {
    values: Vec<(String, String)>,
    /// The user chose never to save this host's password.
    never_save: bool,
}

impl Loaded {
    fn value(&self, key: &str) -> Option<&str> {
        self.values.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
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
    Effective { alias: String, loaded: Result<Loaded, String> },
    HandedOver { alias: String, token: Result<handover::Token, String> },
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
    effective: Effective,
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
            effective: Effective::Loading,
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
            Done::Effective { alias, loaded } => {
                // a later selection replaced this lookup otherwise
                if self.selected == Some(Selection::Host(alias)) {
                    self.effective = match loaded {
                        Ok(loaded) => Effective::Loaded(loaded),
                        Err(err) => Effective::Failed(err),
                    };
                }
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

    /// Sidebar entries matching the search, in display order. A category matching the search
    /// shows all its hosts; a host matching it shows with its category.
    fn visible_entries(&self) -> Vec<Selection> {
        let query = self.search.trim().to_lowercase();
        let matches = |text: &str| text.to_lowercase().contains(&query);
        let mut entries = Vec::new();
        for (file_index, file) in self.hosts.files().iter().enumerate() {
            let category_matches = matches(&search_name(file.path()));
            let hosts: Vec<Selection> = self
                .hosts
                .hosts()
                .iter()
                .filter(|host| host.file() == file_index && (category_matches || matches(host.alias())))
                .map(|host| Selection::Host(host.alias().to_string()))
                .collect();
            if category_matches || !hosts.is_empty() {
                entries.push(Selection::File(file.path().to_path_buf()));
                entries.extend(hosts);
            }
        }
        entries
    }

    fn select(&mut self, selection: Selection) {
        match selection {
            Selection::Host(alias) => self.select_host(alias),
            Selection::File(path) => self.selected = Some(Selection::File(path)),
        }
    }

    fn select_host(&mut self, alias: String) {
        self.selected = Some(Selection::Host(alias.clone()));
        self.effective = Effective::Loading;
        self.worker.spawn(move || {
            let loaded = sshore_core::ssh::effective_config(&alias).map(|values| {
                let user = values.iter().find(|(key, _)| key == "user").map(|(_, user)| user.as_str()).unwrap_or_default();
                Loaded { never_save: never_save::contains(&alias, user), values }
            });
            Done::Effective { alias, loaded }
        });
    }

    /// Arrow keys and Enter. In the search field, Down enters the list and Enter connects when
    /// exactly one host matches; in the list, Up on the first entry returns to the search field.
    fn navigate(&mut self, ctx: &egui::Context) {
        if self.dialog.is_some() {
            return;
        }
        let pressed = |key| ctx.input_mut(|input| input.consume_key(Modifiers::NONE, key));
        let entries = self.visible_entries();
        if ctx.memory(|memory| memory.has_focus(search_id())) {
            if pressed(Key::ArrowDown)
                && let Some(first) = entries.first()
            {
                self.select(first.clone());
                ctx.memory_mut(|memory| memory.surrender_focus(search_id()));
            } else if pressed(Key::Enter) {
                let mut hosts = entries.iter().filter_map(|entry| match entry {
                    Selection::Host(alias) => Some(alias),
                    Selection::File(_) => None,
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

    fn edit(&mut self, path: &Path) {
        if let Err(err) = launch::open_in_editor(path, &self.settings) {
            self.error(err);
        }
    }

    /// Re-reads the ssh config; the reload button then spins once and says what changed.
    fn reload(&mut self) {
        let before = snapshot(&self.hosts);
        self.hosts = Hosts::load();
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
        // otherwise shown only while nothing is selected
        for err in self.hosts.errors() {
            if !self.errors.contains(err) {
                self.errors.push(err.clone());
            }
        }
        self.index = self.settings.store.as_ref().and_then(Index::load);
        self.reopen_store();
        match self.selected.clone() {
            Some(Selection::Host(alias)) if self.hosts.find(&alias).is_some() => self.select_host(alias),
            Some(Selection::File(path)) if self.hosts.files().iter().any(|file| file.path() == path) => {}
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
        ui.scope_builder(UiBuilder::new().max_rect(search), |ui| {
            let edit = TextEdit::singleline(&mut self.search).id(search_id()).hint_text(RichText::new("Search hosts").color(palette.faint));
            theme::text_edit(ui, edit, Some(Icon::Search), search.width());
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
            let title = match self.selected.clone() {
                Some(Selection::Host(alias)) if self.hosts.find(&alias).is_some() => {
                    if theme::button(ui, Kind::Primary, Some(Icon::Play), "Connect").clicked() {
                        self.connect(&alias);
                    }
                    alias
                }
                Some(Selection::File(path)) => {
                    if theme::button(ui, Kind::Secondary, Some(Icon::Edit), "Edit").clicked() {
                        self.edit(&path);
                    }
                    display_path(&path)
                }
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

    /// Each config file followed by its hosts.
    fn sidebar(&mut self, ui: &mut Ui) {
        let palette = theme::palette(ui);
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            for (index, entry) in self.visible_entries().into_iter().enumerate() {
                let selected = self.selected.as_ref() == Some(&entry);
                match entry {
                    Selection::File(path) => {
                        if index > 0 {
                            ui.add_space(10.0);
                        }
                        let text = display_path(&path);
                        let row = theme::ListRow {
                            selected,
                            icon: Icon::File,
                            text: &text,
                            font: theme::medium(12.5),
                            text_color: palette.muted,
                            indent: 0.0,
                            action: (Icon::Edit, "Edit in your editor"),
                        };
                        let (response, edit) = row.show(ui);
                        if edit {
                            self.edit(&path);
                        } else if response.clicked() {
                            self.selected = Some(Selection::File(path));
                        }
                    }
                    Selection::Host(alias) => {
                        let row = theme::ListRow {
                            selected,
                            icon: Icon::Server,
                            text: &alias,
                            font: egui::FontId::proportional(14.0),
                            text_color: palette.text,
                            indent: 10.0,
                            action: (Icon::Play, "Connect"),
                        };
                        let (response, connect) = row.show(ui);
                        if connect {
                            self.connect(&alias);
                        } else if response.clicked() {
                            self.select_host(alias);
                        }
                    }
                }
            }
        });
    }

    fn details(&mut self, ui: &mut Ui) {
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            egui::Frame::new().inner_margin(Margin { left: 24, right: 24, top: 10, bottom: 24 }).show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(720.0));
                match self.selected.clone() {
                    Some(Selection::Host(alias)) if self.hosts.find(&alias).is_some() => self.host(&alias, ui),
                    Some(Selection::File(path)) => self.file(&path, ui),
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
        let aliases: Vec<&str> = match self.hosts.files().iter().position(|file| file.path() == path) {
            Some(index) => self.hosts.hosts().iter().filter(|host| host.file() == index).map(Host::alias).collect(),
            None => Vec::new(),
        };
        let hosts = if aliases.is_empty() { "none".to_string() } else { aliases.join(", ") };
        theme::section(ui, "Config file");
        theme::properties(ui, &[("Path", path.display().to_string()), ("Hosts", hosts)]);
    }

    fn host(&mut self, alias: &str, ui: &mut Ui) {
        let Some(host) = self.hosts.find(alias) else { return };
        let file = &self.hosts.files()[host.file()];
        let description = host.block().description(file.config());
        let mut defined = vec![("Defined in".to_string(), display_path(file.path()))];
        for (keyword, args) in host.block().directives(file.config()) {
            defined.push((keyword.to_string(), args.join(" ")));
        }
        if !description.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new(description).color(theme::palette(ui).muted));
        }
        theme::section(ui, "Connection");
        self.effective(alias, ui);
        theme::section(ui, "Defined");
        theme::properties(ui, &defined);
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

    fn effective(&self, alias: &str, ui: &mut Ui) {
        let loaded = match &self.effective {
            Effective::Loading => {
                let muted = theme::palette(ui).muted;
                theme::card(ui, |ui| {
                    ui.add_space(9.0);
                    ui.label(RichText::new("Asking ssh…").color(muted));
                    ui.add_space(9.0);
                });
                return;
            }
            Effective::Failed(err) => {
                let danger = theme::palette(ui).danger;
                theme::card(ui, |ui| {
                    ui.add_space(9.0);
                    ui.label(RichText::new(err).color(danger));
                    ui.add_space(9.0);
                });
                return;
            }
            Effective::Loaded(loaded) => loaded,
        };
        const SHOWN: [(&str, &str); 4] = [("hostname", "Host name"), ("user", "User"), ("port", "Port"), ("proxyjump", "Jump hosts")];
        let mut items = Vec::new();
        for (key, label) in SHOWN {
            let value: Vec<&str> = loaded.values.iter().filter(|(k, _)| k == key).map(|(_, v)| v.as_str()).collect();
            if !value.is_empty() {
                items.push((label, value.join("\n")));
            }
        }
        let auth = Auth::of(&loaded.values);
        items.push(("Authentication", auth.describe().to_string()));
        if auth != Auth::PasswordOnly && auth != Auth::Other {
            items.push(("Keys", key_files(&loaded.values)));
        }
        if auth.uses_password() {
            items.push(("Password", self.password_status(alias, loaded.value("user").unwrap_or_default(), loaded.never_save)));
        }
        theme::properties(ui, &items);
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

/// The configured key files that exist, as ssh lists them (`~/...`); keys in an agent are
/// offered too unless `IdentitiesOnly` is set.
fn key_files(values: &[(String, String)]) -> String {
    let home = sshore_core::paths::home_dir();
    let files: Vec<&str> = values
        .iter()
        .filter(|(key, _)| key == "identityfile")
        .map(|(_, file)| file.as_str())
        .filter(|file| match (file.strip_prefix("~/"), &home) {
            (Some(rest), Some(home)) => home.join(rest).is_file(),
            _ => Path::new(file).is_file(),
        })
        .collect();
    let agent = !values.iter().any(|(key, value)| key == "identitiesonly" && value == "yes");
    match (files.is_empty(), agent) {
        (true, true) => "None found; keys in the agent".into(),
        (true, false) => "None found".into(),
        (false, true) => format!("{}\nand keys in the agent", files.join("\n")),
        (false, false) => files.join("\n"),
    }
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
