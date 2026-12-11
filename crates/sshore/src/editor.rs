//! Editing in the details pane: a host's settings as a form, a rule or a config file as text.
//!
//! The host form shows what the host's own block says. While it is edited, the changed files are
//! evaluated in memory, so empty fields show what applies instead and a value that another
//! block overrides says so before anything is written. The rule editor shows which hosts the
//! rule applies to as it is edited.

use std::ops::Range;
use std::path::{Path, PathBuf};

use egui::{RichText, TextEdit, Ui};
use sshore_core::config::{Block, ConfigFile, Line};
use sshore_core::edit::{self, AuthChoice, BlockEdit, HostEdit, Loaded, Problem};
use sshore_core::effective::{self, Auth, Destination, Effective, Files, Source};
use sshore_core::hosts::Hosts;
use sshore_core::store;

use crate::app::{Done, Lock, Selection, Sshore, display_path, rule_label, source_label};
use crate::icons::Icon;
use crate::theme;

pub(crate) enum Editor {
    Host(Box<HostEditor>),
    Block(Box<BlockEditor>),
    File(FileEditor),
}

impl Editor {
    pub(crate) fn title(&self) -> String {
        match self {
            Self::Host(editor) => match &editor.existing {
                Some((alias, _)) => format!("Edit {alias}"),
                None => "New host".into(),
            },
            Self::Block(editor) => format!("Edit {}", editor.label()),
            Self::File(editor) => format!("Edit {}", display_path(&editor.loaded.path)),
        }
    }

    /// Whether anything was changed.
    pub(crate) fn changed(&self) -> bool {
        match self {
            Self::Host(editor) => {
                editor.existing.is_none()
                    || editor.edit != editor.original
                    || editor.file != editor.existing_file()
                    || editor.alone
                    || !editor.password.is_empty()
            }
            Self::Block(editor) => editor.edit != editor.original,
            Self::File(editor) => editor.text != editor.loaded.config.to_text(),
        }
    }

    /// Whether Save would write: changed, and nothing ssh would refuse.
    pub(crate) fn can_save(&self) -> bool {
        self.changed()
            && match self {
                Self::Host(editor) => editor.plan.as_ref().is_ok_and(|plan| !plan.blocking),
                Self::Block(editor) => editor.plan.as_ref().is_ok_and(|plan| !plan.blocking),
                Self::File(editor) => !editor.blocking,
            }
    }
}

/// What a save did: what to select afterwards, if anything.
pub(crate) struct Saved {
    pub select: Option<Selection>,
}

pub(crate) struct HostEditor {
    /// The host's alias and file before editing; `None` for a new host.
    existing: Option<(String, PathBuf)>,
    /// The line (from 0) of the block that defines the host in its file.
    header: usize,
    /// What applies to the other hosts before the edit, to tell which a save changes.
    others_before: Vec<Other>,
    /// The config already includes itself: not this edit's fault.
    looped_before: bool,
    original: HostEdit,
    edit: HostEdit,
    /// The file the host is saved to; another than its current one moves it.
    file: PathBuf,
    /// The config files as read when editing began; saving refuses to overwrite later changes.
    loaded: Vec<Loaded>,
    /// A new password to save in KeePass; empty keeps the saved one.
    password: String,
    show_password: bool,
    /// Give the host its own `Host` line instead of the one it shares.
    alone: bool,
    plan: Result<Plan, String>,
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

/// The files as `overlay` texts, with `writes` in place of their current content.
fn overlay(loaded: &[Loaded], writes: &[(usize, ConfigFile)]) -> Vec<(PathBuf, String)> {
    loaded
        .iter()
        .enumerate()
        .map(|(index, loaded)| {
            let config = writes.iter().find(|(written, _)| *written == index).map_or(&loaded.config, |(_, config)| config);
            (loaded.path.clone(), config.to_text())
        })
        .collect()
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

    /// Whether editing the block at `before` (file, line from 1) into one headed by `patterns`
    /// can change what applies to this host: only blocks that apply to a host change it.
    fn touched_by(&self, before: Option<&(PathBuf, usize)>, patterns: Option<&[String]>) -> bool {
        before.is_some_and(|before| self.reads.contains(before))
            || patterns.is_some_and(|patterns| effective::host_matches(&self.alias, patterns) || effective::host_matches(&self.host_name, patterns))
    }
}

/// An `Include` loop in `files`, which ssh refuses (it reads every include, even of blocks that
/// do not apply, so any destination finds it).
fn include_loop(files: &Files) -> Option<String> {
    looping(&effective::evaluate(Destination::host("sshore.invalid"), files))
}

/// The include loop `effective` ran into, said for the editor.
fn looping(effective: &Effective) -> Option<String> {
    let err = effective.errors().iter().find(|err| err.ends_with(": includes nested too deeply"))?;
    let path = err.trim_end_matches(": includes nested too deeply");
    Some(format!("The config would include itself, at {}; ssh refuses to read it then.", display_path(Path::new(path))))
}

/// What ssh would newly refuse in `after`, as `line 3: ...`.
fn breaks(before: &ConfigFile, after: &ConfigFile) -> Option<String> {
    edit::new_problems(before, after).into_iter().find(|problem| problem.fatal).map(|problem| format!("line {}: {}", problem.line + 1, problem.message))
}

fn load(hosts: &Hosts) -> Result<Vec<Loaded>, String> {
    let loaded: Vec<Loaded> = hosts.files().iter().map(|file| Loaded::read(file.path())).collect::<Result<_, _>>()?;
    // what is shown must be what is edited: line numbers point into these files
    if loaded.iter().zip(hosts.files()).any(|(loaded, file)| loaded.config != *file.config()) {
        return Err("The config changed on disk since it was loaded; reload first.".into());
    }
    Ok(loaded)
}

impl HostEditor {
    pub(crate) fn new_host(hosts: &Hosts, file: PathBuf) -> Result<Self, String> {
        let loaded = load(hosts)?;
        let files = Files { overlay: overlay(&loaded, &[]), ..Files::standard() };
        let mut editor = Self {
            existing: None,
            header: 0,
            others_before: hosts.hosts().iter().map(|host| Other::read(host.alias().to_string(), &files)).collect(),
            looped_before: include_loop(&files).is_some(),
            original: HostEdit::default(),
            edit: HostEdit::default(),
            file,
            loaded,
            password: String::new(),
            show_password: false,
            alone: false,
            plan: Err(String::new()),
            planned: None,
            delete_armed: false,
            focus_name: true,
        };
        editor.refresh(hosts);
        Ok(editor)
    }

    pub(crate) fn edit_host(hosts: &Hosts, alias: &str) -> Result<Self, String> {
        let host = hosts.find(alias).ok_or_else(|| format!("{alias} is no longer defined"))?;
        let file = hosts.files()[host.file()].path().to_path_buf();
        let loaded = load(hosts)?;
        let config = &loaded.iter().find(|loaded| loaded.path == file).ok_or("the host's file is gone")?.config;
        let original = HostEdit::read(config, host.block(), alias);
        let files = Files { overlay: overlay(&loaded, &[]), ..Files::standard() };
        let others = hosts.hosts().iter().map(|host| host.alias().to_string()).filter(|other| other != alias);
        let mut editor = Self {
            existing: Some((alias.to_string(), file.clone())),
            header: host.block().header(),
            others_before: others.map(|other| Other::read(other, &files)).collect(),
            looped_before: include_loop(&files).is_some(),
            edit: original.clone(),
            original,
            file,
            loaded,
            password: String::new(),
            show_password: false,
            alone: false,
            plan: Err(String::new()),
            planned: None,
            delete_armed: false,
            focus_name: false,
        };
        editor.refresh(hosts);
        Ok(editor)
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

    /// Other blocks that name the host itself, as `Host web1 (config:40)`.
    fn also_named(&self) -> Vec<String> {
        let Some((alias, file)) = &self.existing else { return Vec::new() };
        let mut found = Vec::new();
        for loaded in &self.loaded {
            let own = (&loaded.path == file).then_some(self.header);
            for block in loaded.config.blocks() {
                if Some(block.header()) != own && block.host_patterns(&loaded.config).is_some_and(|patterns| patterns.iter().any(|pattern| pattern == alias)) {
                    let at = source_label(&Source::Line { file: loaded.path.clone(), line: block.header() + 1 });
                    found.push(format!("{} ({at})", loaded.config.lines()[block.header()].text().trim()));
                }
            }
        }
        found
    }

    /// Works the plan out again if the form changed.
    fn refresh(&mut self, hosts: &Hosts) {
        let current = (self.edit.clone(), self.file.clone(), self.alone);
        if self.planned.as_ref() != Some(&current) {
            self.plan = self.make_plan(hosts);
            self.planned = Some(current);
        }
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
            return Err(format!("{keyword} in Other settings would start another block; edit the file for that."));
        }
        let renamed = self.existing.as_ref().is_none_or(|(old, _)| old != alias);
        if renamed && let Some(other) = hosts.find(alias) {
            return Err(format!("{alias} is already defined in {}.", display_path(hosts.files()[other.file()].path())));
        }
        let edit = HostEdit { alias: alias.to_string(), ..self.edit.clone() };
        let target = self.index(&self.file)?;
        let gone = || format!("{} is no longer in its file; cancel and reload", self.original.alias);
        let (writes, header) = match &self.existing {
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
        let config = &writes[0].1;
        let end = config.blocks().into_iter().find(|block| block.header() == header).map_or(header + 1, |block| block.body().end);
        let mut problems: Vec<Problem> = edit::check(config).into_iter().filter(|problem| (header..end).contains(&problem.line)).collect();
        // ssh reads every line of every file, so a problem anywhere breaks all hosts; those the
        // files already had do not stop saving
        let mut blocking = false;
        for (index, config) in &writes {
            for problem in edit::new_problems(&self.loaded[*index].config, config) {
                blocking |= problem.fatal;
                if *index != target || !(header..end).contains(&problem.line) {
                    let at = source_label(&Source::Line { file: self.loaded[*index].path.clone(), line: problem.line + 1 });
                    problems.push(Problem { message: format!("{at}: {}", problem.message), ..problem });
                }
            }
        }
        let files = Files { overlay: overlay(&self.loaded, &writes), ..Files::standard() };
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
            .filter(|other| other.alias != alias && Some(other.alias.as_str()) != old.as_ref().map(|(old, _)| *old))
            .filter(|other| other.touched_by(old.as_ref().map(|(_, block)| block), patterns))
            .filter_map(|other| {
                let changed = differences(&other.signature, &signature(&effective::evaluate(Destination::host(&other.alias), &files)));
                (!changed.is_empty()).then(|| format!("{} ({changed})", other.alias))
            })
            .collect();
        Ok(Plan { writes, block: (self.file.clone(), header..end), effective, problems, blocking, others })
    }

    /// Lines outside the host's block that name it: jump hosts, `Match host` lists, other
    /// blocks' `Host` patterns. As `config:9 (ProxyJump)`.
    fn references(&self) -> Vec<String> {
        let Some((alias, file)) = &self.existing else { return Vec::new() };
        let mut found = Vec::new();
        for loaded in &self.loaded {
            let own = (&loaded.path == file).then(|| self.own_block().map(|block| block.header()..block.body().end)).flatten();
            for (index, line) in loaded.config.lines().iter().enumerate() {
                let Some((keyword, args)) = line.directive() else { continue };
                if own.as_ref().is_some_and(|own| own.contains(&index))
                    || !["proxyjump", "match", "host"].contains(&keyword.to_ascii_lowercase().as_str())
                {
                    continue;
                }
                let names = args.iter().flat_map(|arg| arg.split(',')).map(|name| {
                    let name = name.trim_start_matches('!').trim_start_matches("ssh://");
                    let name = name.rsplit_once('@').map_or(name, |(_, host)| host);
                    name.split(':').next().unwrap_or_default()
                });
                if names.into_iter().any(|name| name == alias) {
                    found.push(format!("{} ({keyword})", source_label(&Source::Line { file: loaded.path.clone(), line: index + 1 })));
                }
            }
        }
        found
    }

    /// Writes the plan, and changes KeePass as needed in the background.
    fn save(&mut self, app: &mut Sshore) -> Result<Saved, String> {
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
        let rename = self.existing.as_ref().map(|(old, _)| old.clone()).filter(|old| *old != alias);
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

    fn show(&mut self, app: &mut Sshore, ui: &mut Ui) -> Option<Saved> {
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
                if self.existing.as_ref().is_some_and(|(old, _)| old != self.edit.alias.trim()) {
                    let references = self.references();
                    if !references.is_empty() {
                        theme::note(ui, &format!("The old name stays in {}; change those yourself if needed.", references.join(", ")), palette.warning);
                    }
                }
                let sharing = self.sharing();
                let name = self.existing.as_ref().map_or("", |(old, _)| old.as_str());
                let moving = self.existing.as_ref().is_some_and(|(_, file)| *file != self.file);
                if !sharing.is_empty() {
                    let others = sharing.join(" ");
                    let keep = if sharing.len() == 1 { "keeps" } else { "keep" };
                    let all = if sharing.len() == 1 { "both" } else { "all of them" };
                    if moving {
                        theme::note(ui, &format!("Moves {name} alone, with a copy of the settings; {others} {keep} them here."), palette.muted);
                    } else if self.alone {
                        theme::note(
                            ui,
                            &format!("{name} gets its own Host line, above the shared one, starting with the same settings; {others} {keep} them as they are."),
                            palette.muted,
                        );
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
                let also = self.also_named();
                if !also.is_empty() {
                    theme::note(ui, &format!("Also named by {}: settings there count where this block sets nothing.", also.join(", ")), palette.muted);
                }
            });
            theme::form_row(ui, false, "Description", |ui| {
                theme::text_edit(
                    ui,
                    TextEdit::multiline(&mut self.edit.description).id_salt("edit-description").desired_rows(1).hint_text(hint("A comment above the Host line")),
                    None,
                    width,
                );
            });
            theme::form_row(ui, false, "File", |ui| {
                let selected = display_path(&self.file);
                egui::ComboBox::from_id_salt("host-file").width(width).selected_text(selected).show_ui(ui, |ui| {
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

        let plan = self.plan.as_ref().ok();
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
            theme::form_row(ui, false, "Authentication", |ui| {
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
                        theme::note(
                            ui,
                            &format!("Applies: {}, because of settings elsewhere (see Settings when not editing).", applies.describe()),
                            palette.warning,
                        );
                    }
                }
            });
            theme::form_row(ui, false, "Keys", |ui| {
                let placeholder = plan.map_or_else(String::new, inherited_keys);
                theme::text_edit(ui, TextEdit::multiline(&mut self.edit.identity_files).id_salt("edit-keys").desired_rows(1).hint_text(hint(&placeholder)), None, width);
                ui.checkbox(&mut self.edit.identities_only, "Only these keys, not others from the agent");
                if let Some(plan) = plan {
                    value_notes(ui, plan, "identityfile", false);
                }
            });
            if let Some(user) = plan.map(|plan| plan.effective.user()) {
                password_row(app, ui, (&mut self.password, &mut self.show_password), self.edit.alias.trim(), &user, width);
            }
        });

        theme::section(ui, "Other settings");
        theme::card(ui, |ui| {
            ui.add_space(8.0);
            let edit = TextEdit::multiline(&mut self.edit.other).id_salt("edit-other")
                .font(egui::TextStyle::Monospace)
                .desired_rows(4)
                .hint_text(hint("Any other ssh_config lines for this host, e.g. ForwardAgent yes"));
            theme::text_edit(ui, edit, None, ui.available_width());
            ui.add_space(4.0);
            match &self.plan {
                Ok(plan) => {
                    for problem in &plan.problems {
                        theme::note(ui, &problem.message, if problem.fatal { palette.danger } else { palette.warning });
                    }
                }
                Err(err) if !err.is_empty() => theme::note(ui, err, palette.danger),
                Err(_) => {}
            }
            ui.add_space(4.0);
        });

        let mut saved = None;
        if self.existing.is_some() {
            ui.add_space(16.0);
            let (label, kind) = if self.delete_armed { ("Click again to delete", theme::Kind::Danger) } else { ("Delete host", theme::Kind::Secondary) };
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
}

/// The KeePass password: what is saved, and a field for a new one.
fn password_row(app: &Sshore, ui: &mut Ui, (password, show_password): (&mut String, &mut bool), alias: &str, user: &str, width: f32) {
    let palette = theme::palette(ui);
    let Some(config) = &app.settings.store else {
        return;
    };
    theme::form_row(ui, false, "Password", |ui| match &app.lock {
        Lock::Unlocked(unlocked) => {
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
        _ => theme::note(ui, "Unlock KeePass to see or change the saved password.", palette.muted),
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

fn in_block(plan: &Plan, source: &Source) -> bool {
    matches!(source, Source::Line { file, line } if *file == plan.block.0 && plan.block.1.contains(&(line - 1)))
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
        && !in_block(plan, &winner.source)
    {
        let value = if winner.key == key { effective.expand(winner) } else { format!("{} {}", winner.keyword, winner.text()) };
        theme::note(ui, &format!("Not applied: {} sets {value} first.", source_label(&winner.source)), palette.warning);
    }
    for alternative in effective.alternatives_for(key) {
        let text = format!("{}, if {} · {}", effective.expand(&alternative.value), alternative.condition, source_label(&alternative.value.source));
        theme::note(ui, &text, palette.muted);
    }
}

/// A rule (a block without a host of its own, or a file's lines before its first block) as text.
pub(crate) struct BlockEditor {
    /// The rule's file as read when editing began; saving refuses to overwrite later changes.
    loaded: Loaded,
    /// The block's header line then (from 0); `None` for the lines before the first block.
    header: Option<usize>,
    original: BlockEdit,
    edit: BlockEdit,
    /// The config's hosts, to tell which the rule applies to.
    aliases: Vec<String>,
    /// The other files, to evaluate the edit with.
    files: Vec<Loaded>,
    /// The config already includes itself: not this edit's fault.
    looped_before: bool,
    plan: Result<BlockPlan, String>,
    /// What `plan` was made for.
    planned: Option<BlockEdit>,
    delete_armed: bool,
}

/// The result of saving the rule, worked out but not written.
struct BlockPlan {
    config: ConfigFile,
    /// The line the block starts at in it.
    at: usize,
    /// Problems in the rule's lines, and new ones elsewhere in the file.
    problems: Vec<Problem>,
    /// A new problem that makes ssh refuse the config.
    blocking: bool,
    /// The hosts it applies to, with the condition, if any.
    applies: Vec<(String, Option<String>)>,
}

impl BlockEditor {
    pub(crate) fn open(hosts: &Hosts, path: &Path, header: Option<usize>) -> Result<Self, String> {
        let files = load(hosts)?;
        let loaded = files.iter().find(|loaded| loaded.path == path).ok_or("The rule's file is no longer read; reload.")?.clone();
        let block = Self::find(&loaded.config, header)?;
        let original = BlockEdit::read(&loaded.config, block.as_ref());
        let aliases = hosts.hosts().iter().map(|host| host.alias().to_string()).collect();
        let looped_before = include_loop(&Files { overlay: overlay(&files, &[]), ..Files::standard() }).is_some();
        let mut editor = Self {
            loaded,
            header,
            edit: original.clone(),
            original,
            aliases,
            files,
            looped_before,
            plan: Err(String::new()),
            planned: None,
            delete_armed: false,
        };
        editor.refresh();
        Ok(editor)
    }

    fn find(config: &ConfigFile, header: Option<usize>) -> Result<Option<Block>, String> {
        match header {
            Some(header) => match config.blocks().into_iter().find(|block| block.header() == header) {
                Some(block) => Ok(Some(block)),
                None => Err("The rule is no longer where it was; cancel and reload.".into()),
            },
            None => Ok(None),
        }
    }

    fn label(&self) -> String {
        let block = Self::find(&self.loaded.config, self.header).ok().flatten();
        rule_label(&self.loaded.config, block.as_ref())
    }

    fn refresh(&mut self) {
        if self.planned.as_ref() != Some(&self.edit) {
            self.plan = self.make_plan();
            self.planned = Some(self.edit.clone());
        }
    }

    fn make_plan(&self) -> Result<BlockPlan, String> {
        let block = Self::find(&self.loaded.config, self.header)?;
        let header = Line::parse(self.edit.header.trim());
        let patterns = match (&block, header.directive()) {
            (None, _) => Vec::new(),
            (Some(_), Some((keyword, args))) if keyword.eq_ignore_ascii_case("Host") => args.to_vec(),
            (Some(_), Some((keyword, _))) if keyword.eq_ignore_ascii_case("Match") => Vec::new(),
            (Some(_), _) => return Err("The first line must start with Host or Match, such as Host *.example.com".into()),
        };
        let body = ConfigFile::parse(&self.edit.body);
        let starts_block =
            body.lines().iter().filter_map(|line| line.directive()).find(|(keyword, _)| keyword.eq_ignore_ascii_case("Host") || keyword.eq_ignore_ascii_case("Match"));
        if let Some((keyword, _)) = starts_block {
            return Err(format!("{keyword} in the settings would start another block; edit the file for that."));
        }
        let (config, at) = edit::save_block(&self.loaded.config, block.as_ref(), &self.original, &self.edit);
        let lines = match block {
            Some(_) => at..config.blocks().into_iter().find(|block| block.header() == at).map_or(at + 1, |block| block.body().end),
            None => 0..config.blocks().first().map_or(config.lines().len(), |first| first.description_lines().start),
        };
        let mut problems: Vec<Problem> = edit::check(&config).into_iter().filter(|problem| lines.contains(&problem.line)).collect();
        let mut blocking = false;
        for problem in edit::new_problems(&self.loaded.config, &config) {
            blocking |= problem.fatal;
            if !lines.contains(&problem.line) {
                let at = source_label(&Source::Line { file: self.loaded.path.clone(), line: problem.line + 1 });
                problems.push(Problem { message: format!("{at}: {}", problem.message), ..problem });
            }
        }
        let index = self.files.iter().position(|loaded| loaded.path == self.loaded.path).expect("the rule's file is loaded");
        let files = Files { overlay: overlay(&self.files, &[(index, config.clone())]), ..Files::standard() };
        if !self.looped_before
            && let Some(err) = include_loop(&files)
        {
            return Err(err);
        }
        let mut aliases = self.aliases.clone();
        aliases.extend(patterns.into_iter().filter(|pattern| sshore_core::config::is_concrete_pattern(pattern) && !self.aliases.contains(pattern)));
        let line = if self.header.is_some() { at + 1 } else { 0 };
        let applies = aliases
            .into_iter()
            .filter_map(|alias| {
                let effective = effective::evaluate(Destination::host(&alias), &files);
                let section = effective.sections().iter().find(|section| section.file == self.loaded.path && section.line == line)?;
                Some((alias, section.condition.clone()))
            })
            .collect();
        Ok(BlockPlan { config, at, problems, blocking, applies })
    }

    fn save(&mut self) -> Result<Saved, String> {
        self.refresh();
        let plan = self.plan.as_ref().map_err(Clone::clone)?;
        if plan.blocking {
            return Err("Fix the problems marked in red first.".into());
        }
        self.loaded.write(&plan.config)?;
        Ok(Saved { select: Some(Selection::Rule(self.loaded.path.clone(), self.header.map(|_| plan.at))) })
    }

    fn delete(&mut self) -> Result<Saved, String> {
        let Some(block) = Self::find(&self.loaded.config, self.header)? else { return Ok(Saved { select: None }) };
        let removed = edit::remove_block(&self.loaded.config, &block);
        if let Some(err) = breaks(&self.loaded.config, &removed) {
            return Err(format!("Not deleted: ssh would then refuse the config at {err}"));
        }
        self.loaded.write(&removed)?;
        Ok(Saved { select: Some(Selection::File(self.loaded.path.clone())) })
    }

    fn show(&mut self, app: &mut Sshore, ui: &mut Ui) -> Option<Saved> {
        self.refresh();
        let palette = theme::palette(ui);
        let width = ui.available_width() - 140.0 - 12.0 - 32.0;
        let hint = |text: &str| RichText::new(text).color(palette.faint);

        theme::section(ui, if self.header.is_some() { "Rule" } else { "Top of file" });
        theme::card(ui, |ui| {
            if self.header.is_some() {
                theme::form_row(ui, true, "Applies where", |ui| {
                    let edit = TextEdit::singleline(&mut self.edit.header).id_salt("edit-header").font(egui::TextStyle::Monospace).hint_text(hint("Host *.example.com"));
                    theme::text_edit(ui, edit, None, width);
                });
                theme::form_row(ui, false, "Description", |ui| {
                    let edit = TextEdit::multiline(&mut self.edit.description).id_salt("edit-description").desired_rows(1).hint_text(hint("A comment above the line"));
                    theme::text_edit(ui, edit, None, width);
                });
            }
            theme::form_row(ui, self.header.is_none(), "Applies to", |ui| {
                let text = match &self.plan {
                    Ok(plan) if plan.applies.is_empty() => "No host in your config".to_string(),
                    Ok(plan) => plan
                        .applies
                        .iter()
                        .map(|(alias, condition)| match condition {
                            Some(condition) => format!("{alias} (only if {condition})"),
                            None => alias.clone(),
                        })
                        .collect::<Vec<_>>()
                        .join(", "),
                    Err(_) => String::new(),
                };
                ui.add(egui::Label::new(RichText::new(text).color(palette.text)).wrap());
                let note = match self.header {
                    Some(_) => "Read where it stands: for most settings, values found earlier win over it and it wins over those found later.",
                    None => "Lines before the first Host or Match apply to every host that reads this file.",
                };
                theme::note(ui, note, palette.muted);
            });
        });

        theme::section(ui, "Settings");
        theme::card(ui, |ui| {
            ui.add_space(8.0);
            let edit = TextEdit::multiline(&mut self.edit.body).id_salt("edit-body")
                .font(egui::TextStyle::Monospace)
                .desired_rows(6)
                .hint_text(hint("ssh_config lines, e.g. ServerAliveInterval 30"));
            theme::text_edit(ui, edit, None, ui.available_width());
            ui.add_space(4.0);
            match &self.plan {
                Ok(plan) => {
                    for problem in &plan.problems {
                        theme::note(ui, &problem.message, if problem.fatal { palette.danger } else { palette.warning });
                    }
                }
                Err(err) if !err.is_empty() => theme::note(ui, err, palette.danger),
                Err(_) => {}
            }
            ui.add_space(4.0);
        });

        let mut saved = None;
        if self.header.is_some() {
            ui.add_space(16.0);
            let (label, kind) = if self.delete_armed { ("Click again to delete", theme::Kind::Danger) } else { ("Delete rule", theme::Kind::Secondary) };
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
}

pub(crate) struct FileEditor {
    loaded: Loaded,
    text: String,
    problems: Vec<Problem>,
    /// A problem ssh would refuse that the file did not have: saving would break every connection.
    blocking: bool,
    /// An include loop the text makes, which ssh refuses.
    looped: Option<String>,
    looped_before: bool,
    /// The text `problems` are for.
    checked: String,
}

impl FileEditor {
    pub(crate) fn open(path: &std::path::Path) -> Result<Self, String> {
        let loaded = Loaded::read(path)?;
        let text = loaded.config.to_text();
        let problems = edit::check(&loaded.config);
        let looped_before = include_loop(&Files::standard()).is_some();
        Ok(Self { checked: text.clone(), text, loaded, problems, blocking: false, looped: None, looped_before })
    }

    fn recheck(&mut self) {
        if self.checked != self.text {
            let config = ConfigFile::parse(&self.text);
            self.problems = edit::check(&config);
            self.looped = match self.looped_before {
                true => None,
                false => include_loop(&Files { overlay: vec![(self.loaded.path.clone(), config.to_text())], ..Files::standard() }),
            };
            self.blocking = self.looped.is_some() || edit::new_problems(&self.loaded.config, &config).iter().any(|problem| problem.fatal);
            self.checked = self.text.clone();
        }
    }

    fn save(&mut self) -> Result<Saved, String> {
        self.recheck();
        if self.blocking {
            return Err("Fix the problems marked in red first.".into());
        }
        self.loaded.write(&ConfigFile::parse(&self.text))?;
        Ok(Saved { select: None })
    }

    fn show(&mut self, ui: &mut Ui) {
        self.recheck();
        let palette = theme::palette(ui);
        ui.add_space(12.0);
        // above the text, so they stay in sight in a long file
        if let Some(err) = &self.looped {
            theme::note(ui, err, palette.danger);
        }
        for problem in &self.problems {
            let color = if problem.fatal { palette.danger } else { palette.warning };
            theme::note(ui, &format!("Line {}: {}", problem.line + 1, problem.message), color);
        }
        if !self.problems.is_empty() {
            ui.add_space(6.0);
        }
        let edit = TextEdit::multiline(&mut self.text).id_salt("edit-file").font(egui::TextStyle::Monospace).code_editor().desired_rows(24);
        theme::text_edit(ui, edit, None, ui.available_width());
    }
}

impl Sshore {
    /// Draws the editor; closes it once it saved (or deleted), then selects what it saved.
    pub(crate) fn show_editor(&mut self, ui: &mut Ui) {
        let Some(mut editor) = self.editor.take() else {
            return;
        };
        let saved = match &mut editor {
            Editor::Host(host) => host.show(self, ui),
            Editor::Block(block) => block.show(self, ui),
            Editor::File(file) => {
                file.show(ui);
                None
            }
        };
        self.editor = Some(editor);
        if let Some(saved) = saved {
            self.finish_editing(saved);
        }
    }

    /// Saves what the editor holds.
    pub(crate) fn save_editor(&mut self) {
        let Some(mut editor) = self.editor.take() else {
            return;
        };
        let saved = match &mut editor {
            Editor::Host(host) => host.save(self),
            Editor::Block(block) => block.save(),
            Editor::File(file) => file.save(),
        };
        self.editor = Some(editor);
        match saved {
            Ok(saved) => self.finish_editing(saved),
            Err(err) => self.error(err),
        }
    }

    fn finish_editing(&mut self, saved: Saved) {
        self.editor = None;
        self.reload_quietly();
        if let Some(selection) = saved.select {
            let selection = self.sidebar_selection(selection);
            self.select(selection);
        }
    }
}
