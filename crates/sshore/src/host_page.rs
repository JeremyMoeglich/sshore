//! A host's page: its own block as a form, and what the rest of the config adds to it.
//!
//! The form holds what the host's own block says; empty fields show what applies instead and
//! where it comes from. Edits are evaluated in memory as they are typed, so a value another block
//! overrides, or another host a save would change, is pointed out before anything is written.

use std::borrow::Cow;
use std::ops::Range;
use std::path::{Path, PathBuf};

use egui::{Align, Layout, RichText, TextEdit, Ui, vec2};
use sshore_core::config::{Block, ConfigFile};
use sshore_core::edit::{self, AuthChoice, HostEdit, Loaded, Problem};
use sshore_core::effective::{self, Auth, Destination, Effective, Files, Source, Value};
use sshore_core::hosts::Hosts;
use sshore_core::store;

use crate::app::{Done, Lock, Selection, Sshore, display_path, source_label};
use crate::icons::Icon;
use crate::key_picker::{self, Choice, Picker};
use crate::page::{Saved, breaks, include_loop, load, located, looping, overlay, problem_alerts};
use crate::theme;

/// Keys the form has fields for; values for them from elsewhere show in the fields.
const FORM_KEYS: &[&str] = &["hostname", "user", "port", "proxyjump", "identityfile"];

pub(crate) struct HostPage {
    /// The host's alias and file as saved; `None` for a new host.
    existing: Option<(String, PathBuf)>,
    /// The line (from 0) of the block that defines the host in its file.
    header: usize,
    /// The other hosts as they were, to tell which a save changes; read at the first change.
    others_before: Option<Vec<Other>>,
    /// The config already includes itself: not this edit's fault.
    looped_before: bool,
    /// The host has no HostName, so `Match host` lists compare its alias and name it.
    by_host: bool,
    original: HostEdit,
    edit: HostEdit,
    /// The file the host is saved to; another than its current one moves it.
    file: PathBuf,
    /// The config files as read when the page opened; saving refuses to overwrite later changes.
    loaded: Vec<Loaded>,
    /// A new password to save in KeePass; empty keeps the saved one.
    password: String,
    identities: Picker,
    browsing: Option<u64>,
    revealed_password: Option<egui::Id>,
    password_conflict: bool,
    /// Give the host its own `Host` line instead of the one it shares.
    alone: bool,
    plan: Result<Plan, String>,
    /// The last plan without an error, shown while the form has one.
    last_plan: Option<Plan>,
    /// What `plan` was made for.
    planned: Option<(HostEdit, PathBuf, bool)>,
    /// Delete was clicked once; the next click deletes.
    delete_armed: bool,
    /// Put the cursor into the name field at the next frame.
    focus_name: bool,
    show_other: bool,
    show_inherited: bool,
}

/// The result of saving the form, worked out but not written.
struct Plan {
    /// New contents for loaded files (indexes into `loaded`), the host's file first.
    writes: Vec<(usize, ConfigFile)>,
    /// The host's file and its lines there (description excluded), counted from 0.
    block: (PathBuf, Range<usize>),
    /// What applies to the host with the changes.
    effective: Effective,
    /// Problems in the host's lines, and new ones elsewhere in the files written.
    problems: Vec<Problem>,
    /// A new problem that makes ssh refuse the config: saving would break every connection.
    blocking: bool,
    /// Other hosts the save changes, as `web2 (Port)`.
    others: Vec<String>,
    /// Renaming: lines naming the host that are left as they are, as `config:9 (Host)`.
    untouched: Vec<String>,
}

impl Plan {
    /// Whether `source` is one of the host's own lines.
    fn own(&self, source: &Source) -> bool {
        matches!(source, Source::Line { file, line } if *file == self.block.0 && self.block.1.contains(&(line - 1)))
    }
}

/// What applies to a host, by keyword: values, and conditional ones with their condition.
type Signature = std::collections::BTreeMap<String, (String, Vec<String>)>;

fn signature(effective: &Effective) -> Signature {
    let mut signature = Signature::new();
    for value in effective.values() {
        signature.entry(value.key.clone()).or_insert_with(|| (value.keyword.clone(), Vec::new())).1.push(value.text());
    }
    for alternative in effective.alternatives() {
        let value = &alternative.value;
        signature.entry(value.key.clone()).or_insert_with(|| (value.keyword.clone(), Vec::new())).1.push(format!("{} if {}", value.text(), alternative.condition));
    }
    signature
}

/// The keywords whose values differ, as `Port, User`.
fn differences(before: &Signature, after: &Signature) -> String {
    let keys: std::collections::BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let changed: Vec<&str> = keys
        .into_iter()
        .filter(|key| before.get(*key).map(|(_, values)| values) != after.get(*key).map(|(_, values)| values))
        .filter_map(|key| before.get(key).or_else(|| after.get(key)).map(|(keyword, _)| keyword.as_str()))
        .collect();
    changed.join(", ")
}

/// Another host as it was before the edit.
struct Other {
    alias: String,
    host_name: String,
    signature: Signature,
    /// The blocks it reads, as file and header line (from 1).
    reads: Vec<(PathBuf, usize)>,
}

impl Other {
    fn read(alias: String, files: &Files) -> Self {
        let effective = effective::evaluate(Destination::host(&alias), files);
        let reads = effective.sections().iter().map(|section| (section.file.clone(), section.line)).collect();
        Self { host_name: effective.host_name(), signature: signature(&effective), reads, alias }
    }

    /// Whether editing the block at `before` (file, line from 1) into one headed by `patterns`,
    /// and the lines in `renamed` (blocks as file and line from 1, `None` for the top of a file),
    /// can change what applies to this host: only blocks that apply to a host change it.
    fn touched_by(&self, before: Option<&(PathBuf, usize)>, patterns: Option<&[String]>, renamed: &[Option<(PathBuf, usize)>]) -> bool {
        before.is_some_and(|before| self.reads.contains(before))
            || patterns.is_some_and(|patterns| effective::host_matches(&self.alias, patterns) || effective::host_matches(&self.host_name, patterns))
            || renamed.iter().any(|block| block.as_ref().is_none_or(|block| self.reads.contains(block)))
    }
}

impl HostPage {
    pub(crate) fn new_host(hosts: &Hosts, file: PathBuf) -> Result<Self, String> {
        Ok(Self::new(hosts, None, 0, HostEdit::default(), file, load(hosts)?))
    }

    pub(crate) fn open(hosts: &Hosts, alias: &str) -> Result<Self, String> {
        let host = hosts.find(alias).ok_or_else(|| format!("{alias} is no longer defined"))?;
        let file = hosts.files()[host.file()].path().to_path_buf();
        let loaded = load(hosts)?;
        let config = &loaded.iter().find(|loaded| loaded.path == file).ok_or("the host's file is gone")?.config;
        let original = HostEdit::read(config, host.block(), alias);
        Ok(Self::new(hosts, Some((alias.to_string(), file.clone())), host.block().header(), original, file, loaded))
    }

    fn new(hosts: &Hosts, existing: Option<(String, PathBuf)>, header: usize, original: HostEdit, file: PathBuf, loaded: Vec<Loaded>) -> Self {
        let files = overlay(&loaded, &[]);
        let looped_before = include_loop(&files).is_some();
        let by_host = existing.as_ref().is_some_and(|(alias, _)| effective::evaluate(Destination::host(alias), &files).get("hostname").is_none());
        let mut page = Self {
            focus_name: existing.is_none(),
            show_other: false,
            show_inherited: false,
            existing,
            header,
            others_before: None,
            looped_before,
            by_host,
            edit: original.clone(),
            original,
            file,
            loaded,
            password: String::new(),
            identities: Picker::default(),
            browsing: None,
            revealed_password: None,
            password_conflict: false,
            alone: false,
            plan: Err(String::new()),
            last_plan: None,
            planned: None,
            delete_armed: false,
        };
        page.refresh(hosts);
        page
    }

    pub(crate) fn title(&self) -> String {
        match &self.existing {
            Some((alias, _)) => alias.clone(),
            None => "New host".into(),
        }
    }

    pub(crate) fn alias(&self) -> Option<&str> {
        self.existing.as_ref().map(|(alias, _)| alias.as_str())
    }

    pub(crate) fn effective(&self) -> Option<&Effective> {
        self.plan.as_ref().ok().map(|plan| &plan.effective)
    }

    pub(crate) fn add_identity(&mut self, path: &Path, hosts: &Hosts) {
        self.identities.add_identity(&mut self.edit.identity_files, path);
        self.refresh(hosts);
    }

    pub(crate) fn picked_identity(&mut self, job: u64, file: Option<PathBuf>, hosts: &Hosts) {
        if self.browsing == Some(job) {
            self.browsing = None;
            if let Some(path) = file {
                self.add_identity(&path, hosts);
            }
        }
    }

    pub(crate) fn edits(&self, path: &Path) -> bool {
        self.file == path || self.existing.as_ref().is_some_and(|(_, p)| p == path)
    }

    pub(crate) fn changed(&self) -> bool {
        self.existing.is_none() || self.edit != self.original || self.file != self.existing_file() || self.alone || !self.password.is_empty()
    }

    pub(crate) fn can_save(&self) -> bool {
        !self.password_conflict && self.plan.as_ref().is_ok_and(|plan| !plan.blocking)
    }

    pub(crate) fn errors(&self) -> Vec<String> {
        self.shown().map(|plan| plan.effective.errors().to_vec()).unwrap_or_default()
    }

    /// The plan to show: the current one, or while the form has an error, the last good one.
    fn shown(&self) -> Option<&Plan> {
        self.plan.as_ref().ok().or(self.last_plan.as_ref())
    }

    /// The block that defines the host, as read.
    fn own_block(&self) -> Option<Block> {
        let (_, file) = self.existing.as_ref()?;
        let loaded = self.loaded.iter().find(|loaded| &loaded.path == file)?;
        loaded.config.blocks().into_iter().find(|block| block.header() == self.header)
    }

    fn existing_file(&self) -> PathBuf {
        self.existing.as_ref().map_or_else(|| self.file.clone(), |(_, file)| file.clone())
    }

    fn index(&self, path: &PathBuf) -> Result<usize, String> {
        self.loaded.iter().position(|loaded| &loaded.path == path).ok_or_else(|| format!("{} is not an ssh config file here", display_path(path)))
    }

    /// The other patterns on the host's `Host` line.
    fn sharing(&self) -> Vec<String> {
        let Some((alias, file)) = &self.existing else { return Vec::new() };
        let Some(loaded) = self.loaded.iter().find(|loaded| &loaded.path == file) else { return Vec::new() };
        let Some(block) = self.own_block() else { return Vec::new() };
        block.host_patterns(&loaded.config).unwrap_or_default().iter().filter(|pattern| *pattern != alias).cloned().collect()
    }

    /// Works the plan out again if the form changed.
    fn refresh(&mut self, hosts: &Hosts) {
        let current = (self.edit.clone(), self.file.clone(), self.alone);
        if self.planned.as_ref() == Some(&current) {
            return;
        }
        if self.others_before.is_none() && self.changed() {
            let files = overlay(&self.loaded, &[]);
            let old = self.alias().map(str::to_string);
            let others = hosts.hosts().iter().map(|host| host.alias().to_string()).filter(|alias| Some(alias) != old.as_ref());
            self.others_before = Some(others.map(|alias| Other::read(alias, &files)).collect());
        }
        let plan = self.make_plan(hosts);
        if let Ok(previous) = std::mem::replace(&mut self.plan, plan) {
            self.last_plan = Some(previous);
        }
        self.planned = Some(current);
    }

    fn make_plan(&self, hosts: &Hosts) -> Result<Plan, String> {
        let alias = self.edit.alias.trim();
        if alias.is_empty() {
            return Err("Give the host a name: what you type after ssh.".into());
        }
        if alias.contains(|c: char| c.is_whitespace() || "*?!,#=\"'\\".contains(c)) {
            return Err("A host name cannot contain spaces or any of * ? ! , # = \" ' \\.".into());
        }
        let other = ConfigFile::parse(&self.edit.other);
        let starts_block =
            other.lines().iter().filter_map(|line| line.directive()).find(|(keyword, _)| keyword.eq_ignore_ascii_case("Host") || keyword.eq_ignore_ascii_case("Match"));
        if let Some((keyword, _)) = starts_block {
            return Err(format!("{keyword} in Other settings would start another block; add rules on the file's page."));
        }
        let renamed = self.alias().is_none_or(|old| old != alias);
        if renamed && let Some(other) = hosts.find(alias) {
            return Err(format!("{alias} is already defined in {}.", display_path(hosts.files()[other.file()].path())));
        }
        let edit = HostEdit { alias: alias.to_string(), ..self.edit.clone() };
        let target = self.index(&self.file)?;
        let gone = || format!("{} is no longer in its file; discard and reload", self.original.alias);
        let (mut writes, header) = match &self.existing {
            Some((_, file)) if *file == self.file => {
                let config = &self.loaded[target].config;
                let block = self.own_block().ok_or_else(gone)?;
                let shared = block.host_patterns(config).is_some_and(|patterns| patterns.len() > 1);
                let (config, header) = match self.alone && shared {
                    true => edit::split_host(config, &block, &self.original, &edit)?,
                    false => edit::save_host(config, Some(&block), &self.original, &edit),
                };
                (vec![(target, config)], header)
            }
            Some((_, file)) => {
                let source = self.index(file)?;
                let config = &self.loaded[source].config;
                let block = self.own_block().ok_or_else(gone)?;
                let (source_config, target_config, header) = edit::move_host(config, &block, &self.original, &edit, &self.loaded[target].config)?;
                (vec![(target, target_config), (source, source_config)], header)
            }
            None => {
                let (config, header) = edit::save_host(&self.loaded[target].config, None, &HostEdit::default(), &edit);
                (vec![(target, config)], header)
            }
        };
        let end = writes[0].1.blocks().into_iter().find(|block| block.header() == header).map_or(header + 1, |block| block.body().end);
        let (renamed, untouched) = self.rename_mentions(alias, &mut writes, target, header..end);
        let config = &writes[0].1;
        let mut problems: Vec<Problem> = edit::check(config).into_iter().filter(|problem| (header..end).contains(&problem.line)).collect();
        // ssh reads every line of every file, so a problem anywhere breaks all hosts; those the
        // files already had do not stop saving
        let mut blocking = false;
        for (index, config) in &writes {
            for problem in edit::new_problems(&self.loaded[*index].config, config) {
                blocking |= problem.fatal;
                if *index != target || !(header..end).contains(&problem.line) {
                    problems.push(located(&self.loaded[*index].path, problem));
                }
            }
        }
        let files = overlay(&self.loaded, &writes);
        let effective = effective::evaluate(Destination::host(alias), &files);
        if !self.looped_before
            && let Some(err) = looping(&effective)
        {
            return Err(err);
        }
        let old = self.existing.as_ref().map(|(old, file)| (old.as_str(), (file.clone(), self.header + 1)));
        let patterns = config.blocks().into_iter().find(|block| block.header() == header).and_then(|block| block.host_patterns(config));
        let others = self
            .others_before
            .iter()
            .flatten()
            .filter(|other| other.alias != alias && other.touched_by(old.as_ref().map(|(_, block)| block), patterns, &renamed))
            .filter_map(|other| {
                let changed = differences(&other.signature, &signature(&effective::evaluate(Destination::host(&other.alias), &files)));
                (!changed.is_empty()).then(|| format!("{} ({changed})", other.alias))
            })
            .collect();
        Ok(Plan { writes, block: (self.file.clone(), header..end), effective, problems, blocking, others, untouched })
    }

    /// Renaming: rewrites the lines elsewhere that name the host exactly (jump hosts, `Host` and
    /// `Match` lists) in `writes`; `own` is its block in the target file. Returns the blocks
    /// changed, as read (file and line from 1, `None` for the top of a file), and the lines left as
    /// they are (patterns matching only one of the names, commands), as `config:9 (Host)`.
    fn rename_mentions(&self, alias: &str, writes: &mut Vec<(usize, ConfigFile)>, target: usize, own: Range<usize>) -> (Vec<Option<(PathBuf, usize)>>, Vec<String>) {
        let (mut renamed, mut untouched) = (Vec::new(), Vec::new());
        let Some((old, file)) = self.existing.as_ref().filter(|(old, _)| old != alias) else { return (renamed, untouched) };
        for (index, loaded) in self.loaded.iter().enumerate() {
            let own_before = self.own_block().filter(|_| loaded.path == *file).map_or(0..0, |block| block.header()..block.body().end);
            let found = edit::mentions(&loaded.config, own_before, old, alias, self.by_host);
            let blocks = loaded.config.blocks();
            for mention in &found {
                if mention.rewritten {
                    let block = blocks.iter().find(|block| block.header() <= mention.line && mention.line < block.body().end);
                    renamed.push(block.map(|block| (loaded.path.clone(), block.header() + 1)));
                } else {
                    let place = source_label(&Source::Line { file: loaded.path.clone(), line: mention.line + 1 });
                    let what = match mention.keyword.eq_ignore_ascii_case("ProxyCommand") {
                        true => "a command".to_string(),
                        false => format!("a {} pattern", mention.keyword),
                    };
                    untouched.push(format!("{place} ({what})"));
                }
            }
            if found.iter().any(|mention| mention.rewritten) {
                let position = writes.iter().position(|(written, _)| *written == index);
                let current = position.map_or(&loaded.config, |position| &writes[position].1);
                let own = if index == target { own.clone() } else { 0..0 };
                let config = edit::rename_mentions(current, own, old, alias, self.by_host);
                match position {
                    Some(position) => writes[position].1 = config,
                    None => writes.push((index, config)),
                }
            }
        }
        (renamed, untouched)
    }

    /// Lines outside the host's block that name it: jump hosts, `Match` lists, other blocks'
    /// `Host` patterns. As `config:9 (ProxyJump)`.
    fn references(&self) -> Vec<String> {
        let Some((alias, file)) = &self.existing else { return Vec::new() };
        let mut found = Vec::new();
        for loaded in &self.loaded {
            let own = self.own_block().filter(|_| loaded.path == *file).map_or(0..0, |block| block.header()..block.body().end);
            for mention in edit::mentions(&loaded.config, own, alias, alias, self.by_host) {
                found.push(format!("{} ({})", source_label(&Source::Line { file: loaded.path.clone(), line: mention.line + 1 }), mention.keyword));
            }
        }
        found
    }

    /// A refresh must never replace a draft or silently turn it into an
    /// overwrite of a password that changed after typing began.
    pub(crate) fn store_changed(&mut self, config: &store::StoreConfig, before: &store::Decrypted, after: &store::Decrypted) {
        self.revealed_password = None;
        if self.password.is_empty() {
            return;
        }
        let Some(plan) = self.shown() else { return };
        let alias = self.alias().unwrap_or_else(|| self.edit.alias.trim());
        let user = plan.effective.user();
        let old = store::password(before.database(), config, alias, &user);
        let new = store::password(after.database(), config, alias, &user);
        if new != old && new.as_ref().is_none_or(|(_, p)| p.as_str() != self.password) {
            self.password_conflict = true;
        }
    }

    pub(crate) fn restore_password(&mut self, alias: &str, user: &str, draft: String) {
        if self.alias() == Some(alias) && self.password.is_empty() && self.shown().is_some_and(|plan| plan.effective.user() == user) {
            self.password = draft;
            self.revealed_password = None;
        }
    }

    /// Writes the plan, and changes KeePass as needed in the background.
    pub(crate) fn save(&mut self, app: &mut Sshore) -> Result<Saved, String> {
        // Ctrl+S can come before this frame's form changes were planned
        self.refresh(app.hosts());
        let plan = self.plan.as_ref().map_err(Clone::clone)?;
        if plan.blocking {
            return Err("Fix the problems marked in red first.".into());
        }
        let alias = self.edit.alias.trim().to_string();
        let rename = self.alias().map(str::to_string).filter(|old| *old != alias);
        if (rename.is_some() || !self.password.is_empty()) && let Some(host) = app.writing_host() {
            return Err(format!("KeePass is still saving {host}. Try again when it finishes."));
        }
        if self.password_conflict {
            return Err("Choose which password to keep before saving.".into());
        }
        if !self.password.is_empty() {
            let Lock::Unlocked(unlocked) = &app.lock else { return Err("Unlock KeePass before saving the password.".into()) };
            if let Some(reason) = unlocked.decrypted.read_only() {
                return Err(reason.to_owned());
            }
        }
        // a move writes two files: both must be as read before either is written
        for (index, _) in &plan.writes {
            self.loaded[*index].unchanged()?;
        }
        for (written, (index, config)) in plan.writes.iter().enumerate() {
            if let Err(err) = self.loaded[*index].write(config) {
                // a move wrote the new place but could not remove the old one
                return Err(if written > 0 { format!("{err}. The host was added to its new file but is still in the old one.") } else { err });
            }
        }
        let user = plan.effective.user();
        let password = std::mem::take(&mut self.password);
        if let (Lock::Unlocked(unlocked), Some(config)) = (&app.lock, app.settings.store.clone())
            && unlocked.decrypted.read_only().is_none()
            && (rename.is_some() || !password.is_empty())
        {
            app.write_store(config, unlocked.decrypted.clone(), rename, alias.clone(), user, password);
        }
        Ok(Saved { select: Some(Selection::Host(alias)) })
    }

    fn delete(&mut self) -> Result<Saved, String> {
        let Some((alias, file)) = &self.existing else {
            return Ok(Saved { select: None });
        };
        let index = self.index(file)?;
        let config = &self.loaded[index].config;
        let block = self.own_block().ok_or("the host is no longer in its file; reload")?;
        let removed = edit::remove_host(config, &block, alias);
        if let Some(err) = breaks(config, &removed) {
            return Err(format!("Not deleted: ssh would then refuse the config at {err}"));
        }
        self.loaded[index].write(&removed)?;
        Ok(Saved { select: None })
    }

    pub(crate) fn breadcrumb(&mut self, ui: &mut Ui, hosts: &Hosts) -> Option<(PathBuf, usize)> {
        let palette = &theme::DARK;
        let path = display_path(&self.file);
        let width = ui.painter().layout_no_wrap(path.clone(), egui::FontId::proportional(13.0), palette.text).size().x + 38.0;
        ui.scope(|ui| {
            ui.spacing_mut().button_padding = vec2(3.0, 4.0);
            let inactive = &mut ui.visuals_mut().widgets.inactive;
            inactive.weak_bg_fill = palette.toolbar;
            inactive.bg_fill = palette.toolbar;
            inactive.bg_stroke = egui::Stroke::NONE;
            egui::ComboBox::from_id_salt("host-file")
                .selected_text(RichText::new(&path).size(13.0).color(palette.muted))
                .width(width.min((ui.available_width() - 112.0).max(80.0)))
                .truncate()
                .icon(|ui, rect, _, _| Icon::Down.paint(ui.painter(), rect, theme::DARK.muted))
                .show_ui(ui, |ui| {
                    let current = self.existing_file();
                    for loaded in &self.loaded {
                        if loaded.path == current || !hosts.files().iter().any(|file| file.path() == loaded.path && file.conditional()) {
                            ui.selectable_value(&mut self.file, loaded.path.clone(), display_path(&loaded.path));
                        }
                    }
                })
                .response
                .on_hover_text(format!("Move to another file\n{path}"));
        });
        let (_, file) = self.existing.as_ref()?;
        if *file != self.file {
            return None;
        }
        let line = self.header + 1;
        if theme::source_link(ui, line) { Some((file.clone(), line)) } else { None }
    }

    pub(crate) fn identity(&mut self, ui: &mut Ui, space: egui::Rect) {
        let rect = space.shrink2(vec2(0.0, 12.0));
        ui.scope_builder(egui::UiBuilder::new().id_salt(("identity", self.alias())).max_rect(rect).layout(Layout::top_down(Align::Min)), |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let name = theme::inline_edit(ui, TextEdit::singleline(&mut self.edit.alias).id_salt("edit-alias").font(theme::medium(26.0)).hint_text("New host"));
            if std::mem::take(&mut self.focus_name) {
                name.request_focus();
            }
            let color = theme::DARK.muted;
            // Fit a single line without scrolling. The scroll fade would paint a
            // flat rectangle over the pattern when a longer description wraps.
            ui.spacing_mut().interact_size.y = 20.0;
            ui.spacing_mut().scroll.fade.strength = 0.0;
            egui::ScrollArea::vertical().id_salt("host-description").max_height(24.0).min_scrolled_height(20.0).show(ui, |ui| {
                ui.add_space(2.0); // Keep the focus outline inside the scroll area's clip.
                theme::inline_edit(
                    ui,
                    TextEdit::multiline(&mut self.edit.description)
                        .id_salt("edit-description")
                        .desired_rows(1)
                        .text_color(color)
                        .hint_text("Add a description"),
                );
            });
        });
    }

    pub(crate) fn alerts(&self, store: Option<&Lock>) -> Vec<theme::Alert> {
        let mut alerts = match &self.plan {
            Ok(plan) => {
                let mut alerts = problem_alerts(&plan.problems);
                if !plan.others.is_empty() {
                    alerts.push(theme::Alert { message: format!("Saving also changes {}.", plan.others.join(", ")), fatal: false });
                }
                if self.alias().is_some_and(|old| old != self.edit.alias.trim()) {
                    let advice = match store {
                        Some(Lock::Locked | Lock::Unlocking) => Some("Unlock KeePass before saving to rename matching entries too."),
                        Some(Lock::Unlocked(db)) if db.decrypted.read_only().is_some() => Some("KeePass is read-only. Rename matching entries separately."),
                        _ => None,
                    };
                    if let Some(message) = advice {
                        alerts.push(theme::Alert { message: message.into(), fatal: false });
                    }
                }
                if !plan.untouched.is_empty() {
                    let message = format!("Check these references manually. They will stay unchanged. {}", plan.untouched.join(", "));
                    alerts.push(theme::Alert { message, fatal: false });
                }
                alerts
            }
            Err(err) => vec![theme::Alert { message: err.clone(), fatal: true }],
        };
        if self.existing.as_ref().is_some_and(|(_, file)| *file != self.file) {
            alerts.push(theme::Alert { message: "Saving moves this host into the selected file.".into(), fatal: false });
        }
        alerts
    }

    pub(crate) fn show(&mut self, app: &mut Sshore, ui: &mut Ui) -> Option<Saved> {
        let palette = &theme::DARK;
        self.sharing_note(ui);
        let plan = self.plan.as_ref().ok().or(self.last_plan.as_ref());
        theme::section(ui, Icon::Network, "Connection");
        let width = ui.available_width();
        let small = (width * 0.21).max(108.0);
        let user = width * 0.44;
        let field = |ui: &mut Ui, width, label, key, text: &mut String, fallback: &str| {
            column(ui, width, label, |ui, caption| {
                let jumps = key == "proxyjump";
                if jumps {
                    jump_help(ui, caption);
                }
                let inherited = plan.and_then(|plan| inherited(plan, key));
                let choose = jumps && (inherited.is_none() || !text.is_empty());
                let placeholder = inherited.unwrap_or_else(|| fallback.to_string());
                let edit = TextEdit::singleline(text).id_salt(key).hint_text(RichText::new(&placeholder).color(palette.faint));
                let action = choose.then_some((Icon::Down, "Choose a jump host"));
                let (response, clicked) = theme::text_edit_with(ui, edit, jumps.then_some(Icon::Route), action, width);
                if choose {
                    jump_menu(&response, clicked, app.hosts(), self.edit.alias.trim(), text);
                } else if text.is_empty() {
                    response.on_hover_text(placeholder);
                }
                if let Some(plan) = plan {
                    value_notes(ui, plan, key, !text.trim().is_empty());
                }
            });
        };
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 14.0;
            field(ui, width - small - 14.0, "Host name", "hostname", &mut self.edit.host_name, "Name or address");
            field(ui, small, "Port", "port", &mut self.edit.port, "22");
        });
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 14.0;
            field(ui, user, "User", "user", &mut self.edit.user, "User to log in as");
            field(ui, width - user - 14.0, "Jump hosts", "proxyjump", &mut self.edit.jumps, "Direct connection");
        });
        theme::section(ui, Icon::Key, "Authentication");
        let options = [(AuthChoice::KeyThenPassword, "Key, then password"), (AuthChoice::KeyOnly, "Key only"), (AuthChoice::Password, "Password")];
        theme::segmented(ui, &mut self.edit.auth, &options);
        if let Some(plan) = plan {
            let applies = Auth::of(&plan.effective);
            let chosen = match self.edit.auth {
                AuthChoice::KeyThenPassword => Auth::KeyThenPassword,
                AuthChoice::KeyOnly => Auth::KeyOnly,
                AuthChoice::Password => Auth::PasswordOnly,
            };
            if applies != chosen {
                theme::note(ui, &format!("Applies: {}, because of inherited settings.", applies.describe()), palette.warning);
            }
        }
        let password_width = if matches!(app.lock, Lock::Unlocked(_)) { width * 0.4 } else { small.max(136.0) };
        let keys_width = width - password_width - 14.0;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 14.0;
            column(ui, keys_width, "Private key paths", |ui, _| {
                let placeholder = plan.map_or_else(String::new, inherited_keys);
                let (field, choice) = self.identities.show(ui, &mut self.edit.identity_files, &placeholder, plan.map(|p| &p.effective), false);
                if field.changed() || choice.is_some() {
                    self.browsing = None;
                }
                match choice {
                    Some(Choice::Browse) => {
                        let job = app.next_job();
                        self.browsing = Some(job);
                        let pick = key_picker::file_dialog(false).pick_file();
                        app.worker.spawn(move || Done::IdentityFile(job, pollster::block_on(pick).map(|file| file.path().to_owned())));
                    }
                    Some(Choice::Generate) => app.generate_identity(),
                    Some(Choice::File(_)) | None => { field.on_hover_text(placeholder); }
                }
                if let Some(plan) = plan {
                    value_notes(ui, plan, "identityfile", false);
                }
            });
            if let Some(plan) = plan {
                column(ui, password_width, "Password", |ui, _| {
                    let user = plan.effective.user();
                    // A pending rename moves the existing entry on save.
                    let alias = self.existing.as_ref().map_or_else(|| self.edit.alias.trim(), |(alias, _)| alias.as_str());
                    password_field(app, ui, (&mut self.password, &mut self.revealed_password), (alias, &user), password_width);
                });
            }
        });
        if self.password.is_empty() {
            self.password_conflict = false;
        }
        if self.password_conflict && matches!(app.lock, Lock::Unlocked(_)) {
            ui.horizontal_wrapped(|ui| {
                theme::icon(ui, Icon::Info, 16.0, palette.warning);
                theme::note(ui, "Password changed elsewhere.", palette.warning);
                if ui.link("Use KeePass").clicked() {
                    self.password.clear();
                    self.revealed_password = None;
                    self.password_conflict = false;
                }
                if ui.link("Keep my edit").clicked() {
                    self.password_conflict = false;
                }
            });
        }
        ui.checkbox(&mut self.edit.identities_only, RichText::new("Only use the listed keys").size(13.0).color(palette.muted));
        ui.add_space(4.0);
        let lines = self.edit.other.lines().count();
        let count = if lines == 0 {
            String::new()
        } else if lines == 1 {
            "1 line".into()
        } else {
            format!("{lines} lines")
        };
        theme::disclosure(ui, "Other settings", &count, &mut self.show_other);
        if self.show_other {
            theme::code_edit(ui, "edit-other", &mut self.edit.other, "Additional ssh_config lines");
        }
        if let Some(plan) = plan {
            for value in plan.effective.shadowed().iter().filter(|value| plan.own(&value.source) && !FORM_KEYS.contains(&value.key.as_str())) {
                theme::note(ui, &not_applied(&plan.effective, value), palette.warning);
            }
            let rows = from_elsewhere(plan);
            if !rows.is_empty() {
                theme::disclosure(ui, "Inherited settings", &format!("{} settings", rows.items.len()), &mut self.show_inherited);
                if self.show_inherited {
                    theme::note(
                        ui,
                        "The first value usually wins. Key files, forwards and SendEnv add up. Click a source to open it in your editor.",
                        palette.muted,
                    );
                    if let Some(Source::Line { file, line }) = rows.show(ui) {
                        app.open_in_editor(&file, Some(line));
                    }
                }
            }
        }

        let mut saved = None;
        if self.existing.is_some() {
            ui.add_space(16.0);
            if self.delete_armed {
                let references = self.references();
                if !references.is_empty() {
                    theme::note(ui, &format!("Still named by {}; those lines stay as they are.", references.join(", ")), palette.warning);
                    ui.add_space(4.0);
                }
                let sharing = self.sharing();
                if !sharing.is_empty() {
                    let keep = if sharing.len() == 1 { "keeps" } else { "keep" };
                    theme::note(ui, &format!("Removes only the name; {} {keep} the settings.", sharing.join(" ")), palette.muted);
                    ui.add_space(4.0);
                }
            }
            let (label, kind) = if self.delete_armed { ("Click again to delete", theme::Kind::Danger) } else { ("Delete host", theme::Kind::Secondary) };
            if theme::button(ui, kind, Some(Icon::Trash), label).clicked() {
                if self.delete_armed {
                    match self.delete() {
                        Ok(done) => saved = Some(done),
                        Err(err) => app.error(err),
                    }
                }
                self.delete_armed = !self.delete_armed;
            }
        }
        // The toolbar reads this plan before the form is drawn on the next pass.
        self.refresh(app.hosts());
        saved
    }

    /// Under the name: the other hosts on its `Host` line, and other blocks naming it.
    fn sharing_note(&mut self, ui: &mut Ui) {
        let palette = &theme::DARK;
        let sharing = self.sharing();
        let name = self.alias().unwrap_or_default().to_string();
        if !sharing.is_empty() {
            let others = sharing.join(" ");
            let moving = self.existing.as_ref().is_some_and(|(_, file)| *file != self.file);
            let text = if moving {
                format!("Only {name} moves. Settings for {others} stay here.")
            } else if self.alone {
                format!("Editing {name} separately. Settings for {others} stay unchanged.")
            } else {
                format!("These settings also apply to {others}.")
            };
            ui.horizontal(|ui| {
                theme::icon(ui, Icon::Split, 16.0, palette.lilac);
                let action = if self.alone { "Keep sharing".to_string() } else { format!("Edit {name} alone") };
                let link_width = if moving { 0.0 } else { ui.painter().layout_no_wrap(action.clone(), egui::FontId::proportional(14.0), palette.lilac).size().x + 12.0 };
                let label = theme::elided(ui, &text, egui::FontId::proportional(13.0), palette.lilac, ui.available_width() - link_width);
                let (rect, response) = ui.allocate_exact_size(label.size(), egui::Sense::hover());
                ui.painter().galley(rect.min, label, palette.lilac);
                response.on_hover_text(text);
                if !moving && ui.link(action).clicked() {
                    self.alone = !self.alone;
                }
            });
        }
        let Some((alias, file)) = &self.existing else { return };
        let mut also = Vec::new();
        for loaded in &self.loaded {
            let own = (&loaded.path == file).then_some(self.header);
            for block in loaded.config.blocks() {
                if Some(block.header()) != own && block.host_patterns(&loaded.config).is_some_and(|patterns| patterns.iter().any(|pattern| pattern == alias)) {
                    let at = source_label(&Source::Line { file: loaded.path.clone(), line: block.header() + 1 });
                    also.push(format!("{} ({at})", loaded.config.lines()[block.header()].text().trim()));
                }
            }
        }
        if !also.is_empty() {
            theme::note(ui, &format!("Also named by {}: settings there count where this block sets nothing.", also.join(", ")), palette.muted);
        }
    }
}

/// Offer password editing while unlocked, or a link to the KeePass dialog.
fn password_field(
    app: &mut Sshore,
    ui: &mut Ui,
    (password, revealed): (&mut String, &mut Option<egui::Id>),
    (alias, user): (&str, &str),
    width: f32,
) {
    let palette = &theme::DARK;
    if app.writing_host() == Some(alias) {
        *revealed = None;
        let mut status = "Saving to KeePass…";
        let edit = TextEdit::singleline(&mut status).interactive(false).text_color(palette.muted);
        theme::text_edit(ui, edit, Some(Icon::Lock), width);
        return;
    }
    match (&app.lock, &app.settings.store) {
        (Lock::Unlocked(unlocked), Some(config)) => {
            let entry = unlocked.decrypted.host_entry(config, alias, user);
            let saved = entry.as_ref().and_then(|entry| entry.get_password()).filter(|p| !p.is_empty());
            let id = ui.make_persistent_id(("edit-password", &config.database, &config.group, alias, user));
            let read_only = unlocked.decrypted.read_only();
            let response = password_edit(ui, id, password, revealed, saved, read_only.is_some(), width);
            if let Some(reason) = read_only {
                response.on_hover_text(reason);
            } else if password.is_empty() && let Some(title) = entry.as_ref().and_then(|entry| entry.get_title()) {
                response.on_hover_text(format!("KeePass entry “{title}”"));
            }
        }
        _ => {
            *revealed = None;
            let (label, tip) = if app.settings.store.is_none() {
                ("Link KeePass", "Link a KeePass database to save passwords.")
            } else {
                ("Unlock KeePass", "Unlock KeePass to check for a saved password.")
            };
            let clicked = ui
                .horizontal(|ui| {
                    ui.set_height(theme::CONTROL_HEIGHT);
                    theme::icon(ui, Icon::Lock, 15.0, theme::DARK.lilac);
                    ui.link(RichText::new(label).size(13.0)).on_hover_text(tip).clicked()
                })
                .inner;
            if clicked {
                app.show_store();
            }
        }
    }
}

fn password_edit(
    ui: &mut Ui, id: egui::Id, draft: &mut String, revealed: &mut Option<egui::Id>, saved: Option<&str>, read_only: bool, width: f32,
) -> egui::Response {
    let showing = *revealed == Some(id);
    let has_draft = !read_only && !draft.is_empty();
    let toggle = (has_draft || saved.is_some()).then_some(if showing { (Icon::EyeOff, "Hide password") } else { (Icon::Eye, "Show password") });

    // Typing over the mask replaces the password. Only borrow the saved text for an
    // explicit reveal, and only promote it to a draft if the user actually edits it.
    let mut value = if showing { saved.unwrap_or_default() } else { "" };
    let mut editable = Cow::Borrowed(value);
    let edit = if read_only {
        TextEdit::singleline(&mut value)
    } else if showing && !has_draft {
        TextEdit::singleline(&mut editable)
    } else {
        TextEdit::singleline(draft)
    };
    let hint = if saved.is_some() { "••••••••" } else if read_only { "Read-only" } else { "Enter password" };
    let edit = edit.id(id).password(!showing).hint_text(hint);
    let (response, clicked) = theme::text_edit_with(ui, edit, read_only.then_some(Icon::Lock), toggle, width);
    if let Cow::Owned(text) = editable && text != value {
        *draft = text;
    }
    // The widget outlives the unlock. Never let Undo recover a revealed password.
    if let Some(mut state) = TextEdit::load_state(ui.ctx(), id) {
        state.clear_undoer();
        TextEdit::store_state(ui.ctx(), id, state);
    }
    // Clearing an edit restores the mask, never the previous plaintext.
    let cleared = !read_only && response.changed() && draft.is_empty();
    *revealed = (showing ^ clicked && !cleared).then_some(id);
    response
}

fn column(ui: &mut Ui, width: f32, label: &str, add: impl FnOnce(&mut Ui, egui::Response)) {
    ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
        ui.set_width(width);
        ui.spacing_mut().item_spacing.y = 5.0;
        let caption = ui.label(RichText::new(label).size(13.0).color(theme::DARK.muted));
        add(ui, caption);
    });
}

fn jump_help(ui: &mut Ui, caption: egui::Response) {
    // Keep the label row the same height as the adjacent User field.
    let rect = egui::Rect::from_center_size(caption.rect.right_center() + vec2(13.0, 0.0), vec2(20.0, 20.0));
    let info = ui.interact(rect, caption.id.with("help"), egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
    let popup = egui::Popup::from_toggle_button_response(&info).width(300.0);
    let active = popup.is_open() || info.hovered() || info.has_focus();
    Icon::Info.paint(ui.painter(), rect.shrink(3.0), if active { theme::DARK.lilac } else { theme::DARK.faint });
    let explain = |ui: &mut Ui| {
        ui.set_width(300.0);
        ui.label("A jump host proxies your SSH connection when you can’t reach the destination directly.");
        ui.label(RichText::new("You  →  Jump host  →  Destination").font(theme::medium(14.0)).color(theme::DARK.lilac));
    };
    if !popup.is_open() && !info.clicked() {
        info.on_hover_ui(explain);
    }
    popup.show(explain);
}

fn jump_menu(field: &egui::Response, clicked: bool, hosts: &Hosts, destination: &str, jumps: &mut String) {
    egui::Popup::from_response(field)
        .open_memory(clicked.then_some(egui::SetOpenCommand::Toggle))
        .width(field.rect.width())
        .show(|ui| {
            ui.set_width(field.rect.width() - egui::Frame::popup(ui.style()).total_margin().sum().x);
            ui.spacing_mut().item_spacing.y = 2.0;
            let direct = jumps.trim().is_empty() || jumps.trim().eq_ignore_ascii_case("none");
            ui.horizontal(|ui| {
                theme::note(ui, if direct { "Choose a jump host" } else { "Add a jump host" }, theme::DARK.muted);
                if !direct {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.link("Clear").clicked() {
                            jumps.clear();
                        }
                    });
                }
            });
            egui::ScrollArea::vertical().max_height(180.0).auto_shrink([false, true]).show(ui, |ui| {
                for host in hosts.hosts() {
                    let name = host.alias();
                    if name.eq_ignore_ascii_case(destination) || name.eq_ignore_ascii_case("none") || name.contains([',', '@', ':']) || !edit::is_jump_list(name)
                        || jumps.split(',').any(|hop| hop.trim().eq_ignore_ascii_case(name))
                    {
                        continue;
                    }
                    let row = egui::Button::selectable(false, name).truncate();
                    if ui.add_sized([ui.available_width(), 30.0], row).clicked() {
                        if direct {
                            jumps.clear();
                        } else if !jumps.trim_end().ends_with(',') {
                            jumps.push(',');
                        }
                        jumps.push_str(name);
                        return;
                    }
                }
            });
            if ui.link("Enter manually").clicked() {
                field.request_focus();
            }
        });
}

/// What applies to `key` when the form leaves it empty, and where it comes from.
fn inherited(plan: &Plan, key: &str) -> Option<String> {
    let effective = &plan.effective;
    let value = match key {
        "hostname" => effective.host_name(),
        "user" => effective.user(),
        "port" => effective.port(),
        "proxyjump" if let Some(cmd) = effective.get("proxycommand") => return Some(format!("ProxyCommand · {}", source_label(&cmd.source))),
        _ => effective.get(key)?.text(),
    };
    if key == "port" && effective.get(key).is_none() {
        return Some(value);
    }
    let source = effective.get(key).map_or(Source::Default, |value| value.source.clone());
    Some(format!("{value} · {}", source_label(&source)))
}

fn inherited_keys(plan: &Plan) -> String {
    let files: Vec<String> = plan.effective.identity_files().iter().filter(|file| file.is_file()).map(|file| display_path(file)).collect();
    if files.is_empty() { "Key files; none of ssh's defaults exist".into() } else { format!("{} · inherited", files.join(", ")) }
}

/// Under a field: that another block's value wins over the one entered, and what conditions
/// may set.
fn value_notes(ui: &mut Ui, plan: &Plan, key: &str, set_here: bool) {
    let palette = &theme::DARK;
    let effective = &plan.effective;
    let winner = match key {
        // a ProxyCommand found first excludes ProxyJump
        "proxyjump" => effective.get("proxycommand").or_else(|| effective.get(key)),
        _ => effective.get(key),
    };
    if set_here
        && let Some(winner) = winner
        && !plan.own(&winner.source)
    {
        let value = if winner.key == key { effective.expand(winner) } else { format!("{} {}", winner.keyword, winner.text()) };
        theme::note(ui, &format!("Not applied: {} sets {value} first.", source_label(&winner.source)), palette.warning);
    }
    for alternative in effective.alternatives_for(key) {
        let text = format!("{}, if {} · {}", effective.expand(&alternative.value), alternative.condition, source_label(&alternative.value.source));
        theme::note(ui, &text, palette.muted);
    }
}

/// That one of the host's own lines is not used, and why.
fn not_applied(effective: &Effective, value: &Value) -> String {
    match effective.winner(value) {
        Some(winner) => format!("Not applied: {} {}; {} sets {} first.", value.keyword, value.text(), source_label(&winner.source), effective.expand(winner)),
        None => format!("Not applied: {} {}; a later SendEnv removes it.", value.keyword, value.text()),
    }
}

/// What applies to the host from outside its own block, by keyword in the order ssh found it,
/// with what conditions may set.
fn from_elsewhere(plan: &Plan) -> Rows {
    let effective = &plan.effective;
    let foreign = |value: &&Value| !plan.own(&value.source) && !FORM_KEYS.contains(&value.key.as_str());
    let values = effective.values().iter().chain(effective.alternatives().iter().map(|alternative| &alternative.value));
    let mut keys: Vec<(&str, &str)> = Vec::new();
    for value in values.filter(foreign) {
        if !keys.iter().any(|(key, _)| *key == value.key) {
            keys.push((&value.key, &value.keyword));
        }
    }
    let mut rows = Rows::default();
    for (key, keyword) in keys {
        let mut lines: Vec<Line> = effective.all(key).filter(foreign).map(|value| Line::from(value.text(), &value.source)).collect();
        lines.extend(effective.alternatives_for(key).filter(|alternative| !plan.own(&alternative.value.source)).map(|alternative| Line {
            text: match effective.expand(&alternative.value) {
                none if none.eq_ignore_ascii_case("none") => format!("None, if {}", alternative.condition),
                value => format!("{value}, if {}", alternative.condition),
            },
            muted: true,
            source: Some(alternative.value.source.clone()),
        }));
        rows.push(keyword, lines);
    }
    rows
}

/// Rows of a properties card, with where their values come from.
#[derive(Default)]
struct Rows {
    items: Vec<theme::Property>,
    sources: Vec<Vec<Option<Source>>>,
}

/// One line of a value and where it comes from.
struct Line {
    text: String,
    muted: bool,
    source: Option<Source>,
}

impl Line {
    fn from(text: String, source: &Source) -> Self {
        Self { text, muted: false, source: Some(source.clone()) }
    }
}

impl Rows {
    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn push(&mut self, key: &str, lines: Vec<Line>) {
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
        self.items.push(theme::Property { key: key.to_string(), lines });
    }

    /// Draws the card; returns the source clicked.
    fn show(&self, ui: &mut Ui) -> Option<Source> {
        let (row, line) = theme::property_rows(ui, &self.items)?;
        self.sources[row][line].clone()
    }
}

#[test]
fn eye_reveals_the_current_password_without_creating_a_draft() {
    use egui::{Context, Event, Id, Modifiers, PointerButton, RawInput, Rect, Shape};

    let ctx = Context::default();
    theme::install(&ctx);
    let mut draft = String::new();
    let mut revealed = None;
    let mut frame = |user, saved, read_only, events| {
        let id = Id::unique(("password", user));
        let input = RawInput { events, ..Default::default() };
        let mut rect = Rect::NOTHING;
        let mut output = ctx.run_ui(input, |ui| {
            rect = password_edit(ui, id, &mut draft, &mut revealed, saved, read_only, 180.0).rect;
        });
        output.textures_delta.clear();
        let text: String = output.shapes.iter().filter_map(|s| match &s.shape {
            Shape::Text(t) => Some(t.galley.text()),
            _ => None,
        }).collect();
        (rect, text, draft.clone())
    };
    let click = |pos| {
        let button = |pressed| Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE };
        vec![Event::PointerMoved(pos), button(true), button(false)]
    };
    let saved = Some("saved-value");
    let (field, text, _) = frame("me", saved, false, vec![]);
    assert_eq!(text, "••••••••");
    let eye = field.right_center() - vec2(18.0, 0.0);
    frame("me", saved, false, click(eye));
    assert_eq!(frame("me", saved, false, vec![]), (field, "saved-value".into(), String::new()));
    frame("me", saved, false, click(eye));
    assert_eq!(frame("me", saved, false, vec![]), (field, "••••••••".into(), String::new()));

    let key = |key, modifiers| Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers };
    let select_all = || key(egui::Key::A, Modifiers::COMMAND);
    frame("me", saved, false, click(eye));
    frame("me", saved, false, vec![]);
    frame("me", saved, false, click(field.center()));
    assert_eq!(frame("me", saved, false, vec![select_all(), Event::Text("edited".into())]).2, "edited");
    frame("me", saved, false, vec![select_all(), key(egui::Key::Backspace, Modifiers::NONE)]);
    assert_eq!(frame("me", saved, false, vec![]), (field, "••••••••".into(), String::new()));

    frame("me", saved, false, click(eye));
    assert_eq!(frame("other", Some("other-value"), true, vec![]).1, "••••••••");
    frame("other", Some("other-value"), true, click(eye));
    assert_eq!(frame("other", Some("other-value"), true, vec![]).1, "other-value");
    frame("other", Some("other-value"), true, click(field.center()));
    assert_eq!(frame("other", Some("other-value"), true, vec![Event::Text("x".into())]).2, "");

    frame("me", saved, false, vec![]);
    frame("me", saved, false, click(field.center()));
    assert_eq!(frame("me", saved, false, vec![Event::Text("new".into())]).2, "new");
    frame("me", saved, false, click(eye));
    assert_eq!(frame("me", saved, false, vec![]), (field, "new".into(), "new".into()));
}
