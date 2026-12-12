//! A host's page: its own block as a form, and what the rest of the config adds to it.
//!
//! The form holds what the host's own block says; empty fields show what applies instead and
//! where it comes from. Edits are evaluated in memory as they are typed, so a value another block
//! overrides, or another host a save would change, is pointed out before anything is written.

use std::ops::Range;
use std::path::{Path, PathBuf};

use egui::{RichText, TextEdit, Ui};
use sshore_core::config::{Block, ConfigFile};
use sshore_core::edit::{self, AuthChoice, HostEdit, Loaded, Problem};
use sshore_core::effective::{self, Auth, Destination, Effective, Files, Source, Value};
use sshore_core::hosts::Hosts;
use sshore_core::store::{self, never_save};

use crate::app::{Done, Lock, Selection, Sshore, display_path, source_label};
use crate::icons::Icon;
use crate::page::{Saved, breaks, include_loop, load, located, looping, overlay, problem_notes};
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
    show_password: bool,
    /// Give the host its own `Host` line instead of the one it shares.
    alone: bool,
    /// The user chose never to save this host's password.
    never_save: bool,
    plan: Result<Plan, String>,
    /// The last plan without an error, shown while the form has one.
    last_plan: Option<Plan>,
    /// What `plan` was made for.
    planned: Option<(HostEdit, PathBuf, bool)>,
    /// Delete was clicked once; the next click deletes.
    delete_armed: bool,
    /// Put the cursor into the name field at the next frame.
    focus_name: bool,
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
            show_password: false,
            alone: false,
            never_save: false,
            plan: Err(String::new()),
            last_plan: None,
            planned: None,
            delete_armed: false,
        };
        page.refresh(hosts);
        if let (Some((alias, _)), Some(plan)) = (&page.existing, page.shown()) {
            page.never_save = never_save::contains(alias, &plan.effective.user());
        }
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

    pub(crate) fn changed(&self) -> bool {
        self.existing.is_none() || self.edit != self.original || self.file != self.existing_file() || self.alone || !self.password.is_empty()
    }

    pub(crate) fn can_save(&self) -> bool {
        self.plan.as_ref().is_ok_and(|plan| !plan.blocking)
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

    /// Writes the plan, and changes KeePass as needed in the background.
    pub(crate) fn save(&mut self, app: &mut Sshore) -> Result<Saved, String> {
        // Ctrl+S can come before this frame's form changes were planned
        self.refresh(app.hosts());
        let plan = self.plan.as_ref().map_err(Clone::clone)?;
        if plan.blocking {
            return Err("Fix the problems marked in red first.".into());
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
        let alias = self.edit.alias.trim().to_string();
        let user = plan.effective.user();
        let rename = self.alias().map(str::to_string).filter(|old| *old != alias);
        let password = std::mem::take(&mut self.password);
        if let (Lock::Unlocked(unlocked), Some(config)) = (&app.lock, app.settings.store.clone())
            && (rename.is_some() || !password.is_empty())
        {
            let key = unlocked.key.clone();
            let alias = alias.clone();
            app.worker.spawn(move || {
                let mut result = Ok(());
                if let Some(old) = rename {
                    result = store::rename_host(&config, &key, &old, &alias).map(drop).map_err(|err| format!("KeePass entries not renamed: {err}"));
                }
                if result.is_ok() && !password.is_empty() {
                    result = store::save_password(&config, &key, &alias, &user, &password).map(drop).map_err(|err| format!("Password not saved: {err}"));
                }
                Done::StoreChanged(result)
            });
        } else if let Some(old) = &rename
            && app.settings.store.as_ref().is_some_and(|config| {
                store::Index::load(config).is_some_and(|entries| entries.iter().any(|entry| entry.title == *old || entry.title.ends_with(&format!("@{old}"))))
            })
        {
            app.error(format!("The saved password is still under \"{old}\" in KeePass: unlock and rename the host again, or rename the entry yourself."));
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

    pub(crate) fn show(&mut self, app: &mut Sshore, ui: &mut Ui) -> Option<Saved> {
        self.refresh(app.hosts());
        let palette = theme::palette(ui);
        let width = ui.available_width() - 140.0 - 12.0 - 32.0;
        let hint = |text: &str| RichText::new(text).color(palette.faint);

        if let Ok(plan) = &self.plan
            && !plan.others.is_empty()
        {
            ui.add_space(8.0);
            theme::note(ui, &format!("Saving also changes {}.", plan.others.join(", ")), palette.warning);
        }
        theme::section(ui, "Host");
        theme::card(ui, |ui| {
            theme::form_row(ui, true, "Name", |ui| {
                let name = theme::text_edit(ui, TextEdit::singleline(&mut self.edit.alias).id_salt("edit-alias").hint_text(hint("What you type after ssh")), None, width);
                if std::mem::take(&mut self.focus_name) {
                    name.request_focus();
                }
                if self.alias().is_some_and(|old| old != self.edit.alias.trim())
                    && let Some(plan) = self.shown()
                    && !plan.untouched.is_empty()
                {
                    let text = format!(
                        "Not rewritten, check these yourself: {}.",
                        plan.untouched.join(", ")
                    );
                    theme::note(ui, &text, palette.warning);
                }
                self.sharing_note(ui);
            });
            theme::form_row(ui, false, "Description", |ui| {
                let edit = TextEdit::multiline(&mut self.edit.description).id_salt("edit-description").desired_rows(1).hint_text(hint("A comment above the Host line"));
                theme::text_edit(ui, edit, None, width);
            });
            theme::form_row(ui, false, "File", |ui| {
                egui::ComboBox::from_id_salt("host-file").width(width).selected_text(display_path(&self.file)).show_ui(ui, |ui| {
                    // a file read only for some hosts may not be read for this one
                    let conditional = |path: &Path| app.hosts().files().iter().any(|file| file.path() == path && file.conditional());
                    let current = self.existing_file();
                    for loaded in self.loaded.iter().filter(|loaded| !conditional(&loaded.path) || loaded.path == current) {
                        ui.selectable_value(&mut self.file, loaded.path.clone(), display_path(&loaded.path));
                    }
                });
                if self.existing.as_ref().is_some_and(|(_, file)| *file != self.file) {
                    theme::note(ui, "Saving moves the host into this file.", palette.muted);
                }
            });
        });

        let plan = self.plan.as_ref().ok().or(self.last_plan.as_ref());
        theme::section(ui, "Connection");
        theme::card(ui, |ui| {
            let fields: [(&str, &str, &mut String, &str); 4] = [
                ("Host name", "hostname", &mut self.edit.host_name, "Name or address to connect to"),
                ("User", "user", &mut self.edit.user, "User to log in as"),
                ("Port", "port", &mut self.edit.port, "22"),
                ("Jump hosts", "proxyjump", &mut self.edit.jumps, "Hosts to connect through, e.g. bastion"),
            ];
            for (index, (label, key, text, fallback)) in fields.into_iter().enumerate() {
                theme::form_row(ui, index == 0, label, |ui| {
                    let placeholder = plan.and_then(|plan| inherited(plan, key)).unwrap_or_else(|| fallback.to_string());
                    theme::text_edit(ui, TextEdit::singleline(text).id_salt(key).hint_text(hint(&placeholder)), None, width);
                    if let Some(plan) = plan {
                        value_notes(ui, plan, key, !text.trim().is_empty());
                    }
                });
            }
        });

        theme::section(ui, "Authentication");
        theme::card(ui, |ui| {
            theme::form_row(ui, true, "Method", |ui| {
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
                        theme::note(ui, &format!("Applies: {}, because of settings from the rest of the config (below).", applies.describe()), palette.warning);
                    }
                }
            });
            theme::form_row(ui, false, "Keys", |ui| {
                let placeholder = plan.map_or_else(String::new, inherited_keys);
                let edit = TextEdit::multiline(&mut self.edit.identity_files).id_salt("edit-keys").desired_rows(1).hint_text(hint(&placeholder));
                theme::text_edit(ui, edit, None, width);
                ui.checkbox(&mut self.edit.identities_only, "Only these keys, not others from the agent");
                if let Some(plan) = plan {
                    value_notes(ui, plan, "identityfile", false);
                }
            });
            if let Some(plan) = plan {
                let user = plan.effective.user();
                let alias = self.edit.alias.trim().to_string();
                password_row(app, ui, (&mut self.password, &mut self.show_password), (&alias, &user, self.never_save), width);
            }
        });

        theme::section(ui, "Other settings");
        theme::card(ui, |ui| {
            ui.add_space(8.0);
            let edit = TextEdit::multiline(&mut self.edit.other)
                .id_salt("edit-other")
                .font(egui::TextStyle::Monospace)
                .desired_rows(3)
                .hint_text(hint("Any other ssh_config lines for this host, e.g. ForwardAgent yes"));
            theme::text_edit(ui, edit, None, ui.available_width());
            ui.add_space(4.0);
            if let Some(plan) = plan {
                for value in plan.effective.shadowed().iter().filter(|value| plan.own(&value.source) && !FORM_KEYS.contains(&value.key.as_str())) {
                    theme::note(ui, &not_applied(&plan.effective, value), palette.warning);
                }
            }
            match &self.plan {
                Ok(plan) => problem_notes(ui, &plan.problems),
                Err(err) if !err.is_empty() => theme::note(ui, err, palette.danger),
                Err(_) => {}
            }
            ui.add_space(4.0);
        });

        if let Some(plan) = plan {
            let rows = from_elsewhere(plan);
            if !rows.is_empty() {
                theme::section(ui, "From the rest of the config");
                theme::note(
                    ui,
                    "Rules and other blocks that apply to this host. For most settings the first value ssh finds wins; key files, \
                     forwards and SendEnv add up. Click a place to open it in your editor.",
                    palette.muted,
                );
                ui.add_space(6.0);
                if let Some(Source::Line { file, line }) = rows.show(ui) {
                    app.open_in_editor(&file, Some(line));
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
        saved
    }

    /// Under the name: the other hosts on its `Host` line, and other blocks naming it.
    fn sharing_note(&mut self, ui: &mut Ui) {
        let palette = theme::palette(ui);
        let sharing = self.sharing();
        let name = self.alias().unwrap_or_default().to_string();
        if !sharing.is_empty() {
            let others = sharing.join(" ");
            let keep = if sharing.len() == 1 { "keeps" } else { "keep" };
            let all = if sharing.len() == 1 { "both" } else { "all of them" };
            if self.existing.as_ref().is_some_and(|(_, file)| *file != self.file) {
                theme::note(ui, &format!("Moves {name} alone, with a copy of the settings; {others} {keep} them here."), palette.muted);
            } else if self.alone {
                let text = format!("{name} gets its own Host line, above the shared one, starting with the same settings; {others} {keep} them as they are.");
                theme::note(ui, &text, palette.muted);
                if theme::button(ui, theme::Kind::Secondary, None, "Keep sharing").clicked() {
                    self.alone = false;
                }
            } else {
                theme::note(ui, &format!("Shares its Host line with {others}: the settings below apply to {all}."), palette.warning);
                if theme::button(ui, theme::Kind::Secondary, Some(Icon::Split), &format!("Edit {name} alone")).clicked() {
                    self.alone = true;
                }
            }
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

/// The KeePass password: a field for a new one while unlocked, else where it comes from.
fn password_row(app: &Sshore, ui: &mut Ui, (password, show_password): (&mut String, &mut bool), (alias, user, never_save): (&str, &str, bool), width: f32) {
    let palette = theme::palette(ui);
    theme::form_row(ui, false, "Password", |ui| match (&app.lock, &app.settings.store) {
        (Lock::Unlocked(unlocked), Some(config)) => {
            let entry =
                unlocked.decrypted.contents.entries(&config.group).and_then(|entries| store::find_entry(entries, alias, user).map(|entry| entry.title.clone()));
            let placeholder = match &entry {
                Some(title) => format!("Saved in KeePass entry \"{title}\"; type to replace"),
                None => "Not saved; type it to save it in KeePass".into(),
            };
            let edit = TextEdit::singleline(password).id_salt("edit-password").password(!*show_password).hint_text(RichText::new(placeholder).color(palette.faint));
            let toggle = if *show_password { (Icon::EyeOff, "Hide password") } else { (Icon::Eye, "Show password") };
            if theme::text_edit_with(ui, edit, None, Some(toggle), width).1 {
                *show_password = !*show_password;
            }
        }
        _ => {
            ui.add_space(4.0);
            ui.label(RichText::new(app.password_status(alias, user, never_save)).color(palette.text));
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
        _ => effective.get(key)?.text(),
    };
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
    let palette = theme::palette(ui);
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
