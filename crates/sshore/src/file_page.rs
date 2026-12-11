//! A config file's page: its rules, edited as text where they stand, with the hosts each one
//! applies to.
//!
//! A rule is anything in the file that is not a host's own block: the lines before the first
//! block, `Host` patterns, `Match` blocks, and more settings for hosts named before. Hosts have
//! their own pages; here they show only where they stand, because that decides what a rule does
//! to them: for most settings the first value ssh finds wins, so a rule above a host overrides
//! it and a rule below gives defaults.

use std::path::Path;

use egui::{RichText, TextEdit, Ui};
use sshore_core::config::{Block, ConfigFile, Line, is_concrete_pattern};
use sshore_core::edit::{self, BlockEdit, Loaded, Problem};
use sshore_core::effective::{self, Destination, Effective, Section, Value};
use sshore_core::hosts::Hosts;

use crate::app::{Selection, Sshore};
use crate::icons::Icon;
use crate::page::{Saved, include_loop, load, located, overlay, problem_notes};
use crate::theme;

pub(crate) struct FilePage {
    /// The file as read when the page opened; saving refuses to overwrite later changes.
    loaded: Loaded,
    /// All config files, to evaluate the edits with.
    files: Vec<Loaded>,
    /// The hosts in the config, to tell which each rule applies to.
    aliases: Vec<String>,
    parts: Vec<Part>,
    /// The config already includes itself: not this edit's fault.
    looped_before: bool,
    plan: FilePlan,
    /// What `plan` was made for.
    planned: Option<Vec<Part>>,
}

/// The file in reading order.
#[derive(Debug, Clone, PartialEq)]
enum Part {
    /// Blocks that define hosts, which have their own pages: each block's names.
    Hosts(Vec<String>),
    Rule(Rule),
}

#[derive(Debug, Clone, PartialEq)]
struct Rule {
    place: Place,
    original: BlockEdit,
    edit: BlockEdit,
    /// Removed when saving.
    deleted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    /// The lines before the first block.
    Top,
    /// The block whose header is at this line (from 0) of the file as read.
    Block(usize),
    /// Added at the end of the file.
    New,
}

impl Rule {
    fn changed(&self) -> bool {
        self.deleted || self.place == Place::New || self.edit != self.original
    }

    /// Why the header cannot be written as it is.
    fn header_error(&self) -> Option<String> {
        if self.deleted || self.place == Place::Top {
            return None;
        }
        match Line::parse(self.edit.header.trim()).directive() {
            Some((keyword, _)) if keyword.eq_ignore_ascii_case("Host") || keyword.eq_ignore_ascii_case("Match") => None,
            _ => Some("Say where it applies: Host and patterns, or Match and criteria.".into()),
        }
    }

    /// Why the settings cannot be written as they are.
    fn body_error(&self) -> Option<String> {
        let body = ConfigFile::parse(&self.edit.body);
        let starts_block =
            body.lines().iter().filter_map(|line| line.directive()).find(|(keyword, _)| keyword.eq_ignore_ascii_case("Host") || keyword.eq_ignore_ascii_case("Match"));
        starts_block.filter(|_| !self.deleted).map(|(keyword, _)| format!("{keyword} in the settings would start another rule; add one with Add rule."))
    }

    /// The `Host` patterns of its header; `None` for `Match` and the top of the file.
    fn host_patterns(&self) -> Option<Vec<String>> {
        let header = Line::parse(self.edit.header.trim());
        header.directive().filter(|(keyword, _)| keyword.eq_ignore_ascii_case("Host")).map(|(_, patterns)| patterns.to_vec())
    }
}

/// The edits worked out: the file to write and what each rule does.
#[derive(Default)]
struct FilePlan {
    config: ConfigFile,
    /// Something ssh would refuse that the file did not have: saving would break every connection.
    blocking: bool,
    /// Above the rules: an include loop, and new problems outside them.
    problems: Vec<Problem>,
    /// By part.
    rules: Vec<RulePlan>,
}

#[derive(Default, Clone)]
struct RulePlan {
    /// Why the header or the settings cannot be written.
    header_error: Option<String>,
    body_error: Option<String>,
    problems: Vec<Problem>,
    /// The hosts it applies to, with the condition, if any.
    applies: Vec<(String, Option<String>)>,
    /// Its values hosts do not use: keyword, whether a value found earlier wins (else a later
    /// SendEnv removes it), and the hosts.
    unused: Vec<(String, bool, Vec<String>)>,
    /// Values of hosts' own blocks it wins over, as `db's own ProxyJump`.
    overrides: Vec<String>,
    /// Hosts a `Host` rule does not apply to although their HostName matches it.
    missed: Vec<String>,
}

impl FilePage {
    pub(crate) fn open(hosts: &Hosts, path: &Path) -> Result<Self, String> {
        let files = load(hosts)?;
        let loaded = files.iter().find(|loaded| loaded.path == path).ok_or("The file is no longer read; reload.")?.clone();
        let index = hosts.file_index(path).ok_or("The file is no longer read; reload.")?;
        let config = &loaded.config;
        let defines = |block: &Block| hosts.hosts().iter().any(|host| host.file() == index && host.block().header() == block.header());
        let top = BlockEdit::read(config, None);
        let mut parts = Vec::new();
        // the main config is where settings for every host go, so it always offers its top
        if index == 0 || !top.body.is_empty() {
            parts.push(Part::Rule(Rule { place: Place::Top, edit: top.clone(), original: top, deleted: false }));
        }
        for block in config.blocks() {
            if defines(&block) {
                let names = block.host_patterns(config).unwrap_or_default().join(" ");
                match parts.last_mut() {
                    Some(Part::Hosts(blocks)) => blocks.push(names),
                    _ => parts.push(Part::Hosts(vec![names])),
                }
            } else {
                let original = BlockEdit::read(config, Some(&block));
                parts.push(Part::Rule(Rule { place: Place::Block(block.header()), edit: original.clone(), original, deleted: false }));
            }
        }
        let looped_before = include_loop(&overlay(&files, &[])).is_some();
        let aliases = hosts.hosts().iter().map(|host| host.alias().to_string()).collect();
        let mut page = Self { loaded, files, aliases, parts, looped_before, plan: FilePlan::default(), planned: None };
        page.refresh();
        Ok(page)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.loaded.path
    }

    pub(crate) fn changed(&self) -> bool {
        self.parts.iter().any(|part| matches!(part, Part::Rule(rule) if rule.changed()))
    }

    pub(crate) fn can_save(&self) -> bool {
        !self.plan.blocking
    }

    fn refresh(&mut self) {
        if self.planned.as_ref() != Some(&self.parts) {
            self.plan = self.make_plan();
            self.planned = Some(self.parts.clone());
        }
    }

    fn make_plan(&self) -> FilePlan {
        let mut plan = FilePlan { rules: vec![RulePlan::default(); self.parts.len()], ..FilePlan::default() };
        let mut rules: Vec<(usize, &Rule)> = Vec::new();
        for (index, part) in self.parts.iter().enumerate() {
            if let Part::Rule(rule) = part {
                let rule_plan = &mut plan.rules[index];
                (rule_plan.header_error, rule_plan.body_error) = (rule.header_error(), rule.body_error());
                plan.blocking |= rule_plan.header_error.is_some() || rule_plan.body_error.is_some();
                rules.push((index, rule));
            }
        }
        let valid = |index: usize| plan.rules[index].header_error.is_none() && plan.rules[index].body_error.is_none();

        // blocks from the bottom up, so the lines above stay where they were read; then the top,
        // then new rules at the end
        let mut config = self.loaded.config.clone();
        let mut blocks: Vec<(usize, usize, &Rule)> = rules
            .iter()
            .filter_map(|(index, rule)| match rule.place {
                Place::Block(header) => Some((*index, header, *rule)),
                _ => None,
            })
            .collect();
        blocks.sort_by_key(|(_, header, _)| std::cmp::Reverse(*header));
        for (index, header, rule) in blocks {
            let Some(block) = config.blocks().into_iter().find(|block| block.header() == header) else { continue };
            if rule.deleted {
                config = edit::remove_block(&config, &block);
            } else if valid(index) && rule.edit != rule.original {
                config = edit::save_block(&config, Some(&block), &rule.original, &rule.edit).0;
            }
        }
        for (index, rule) in &rules {
            if rule.place == Place::Top && valid(*index) && rule.edit != rule.original {
                config = edit::save_block(&config, None, &rule.original, &rule.edit).0;
            }
        }
        for (index, rule) in &rules {
            if rule.place == Place::New && valid(*index) {
                config = edit::add_block(&config, &rule.edit).0;
            }
        }

        // where each part ended up: its lines (from 0), and the line its section starts at (from
        // 1; 0 for the top), which is how an evaluation names it
        let blocks = config.blocks();
        let top_end = blocks.first().map_or(config.lines().len(), |first| first.description_lines().start);
        let mut next = 0;
        let mut placed: Vec<Option<(std::ops::Range<usize>, usize)>> = vec![None; self.parts.len()];
        for (index, part) in self.parts.iter().enumerate() {
            match part {
                Part::Hosts(names) => next += names.len(),
                Part::Rule(rule) if rule.place == Place::Top => placed[index] = Some((0..top_end, 0)),
                Part::Rule(rule) if rule.deleted || (rule.place == Place::New && !valid(index)) => {}
                Part::Rule(_) => {
                    if let Some(block) = blocks.get(next) {
                        placed[index] = Some((block.description_lines().start..block.body().end, block.header() + 1));
                    }
                    next += 1;
                }
            }
        }

        let new = edit::new_problems(&self.loaded.config, &config);
        plan.blocking |= new.iter().any(|problem| problem.fatal);
        let part_of = |line: usize| placed.iter().position(|placed| placed.as_ref().is_some_and(|(lines, _)| lines.contains(&line)));
        for problem in edit::check(&config) {
            if let Some(index) = part_of(problem.line) {
                plan.rules[index].problems.push(problem);
            }
        }
        plan.problems.extend(new.into_iter().filter(|problem| part_of(problem.line).is_none()).map(|problem| located(&self.loaded.path, problem)));

        let index = self.files.iter().position(|loaded| loaded.path == self.loaded.path).expect("the page's file is loaded");
        let files = overlay(&self.files, &[(index, config.clone())]);
        if !self.looped_before
            && let Some(err) = include_loop(&files)
        {
            plan.problems.push(Problem { line: 0, message: err, fatal: true });
            plan.blocking = true;
        }

        // a Host rule naming a host not defined anywhere else applies to it too
        let mut aliases = self.aliases.clone();
        for (_, rule) in &rules {
            for pattern in rule.host_patterns().unwrap_or_default() {
                if is_concrete_pattern(&pattern) && !aliases.contains(&pattern) {
                    aliases.push(pattern);
                }
            }
        }
        for alias in &aliases {
            let effective = effective::evaluate(Destination::host(alias), &files);
            for (index, placed) in placed.iter().enumerate() {
                let Some((_, line)) = placed else { continue };
                let Some(section) = effective.sections().iter().find(|section| section.file == self.loaded.path && section.line == *line) else {
                    // Host compares the name typed, which surprises when the HostName matches instead
                    if let Part::Rule(rule) = &self.parts[index]
                        && let Some(patterns) = rule.host_patterns()
                        && effective::host_matches(&effective.host_name(), &patterns)
                    {
                        plan.rules[index].missed.push(alias.clone());
                    }
                    continue;
                };
                let rule = &mut plan.rules[index];
                rule.applies.push((alias.clone(), section.condition.clone()));
                for value in effective.shadowed().iter().filter(|value| section.contains(&value.source)) {
                    let earlier = effective.winner(value).is_some();
                    match rule.unused.iter_mut().find(|(keyword, known, _)| *keyword == value.keyword && *known == earlier) {
                        Some((_, _, hosts)) => hosts.push(alias.clone()),
                        None => rule.unused.push((value.keyword.clone(), earlier, vec![alias.clone()])),
                    }
                }
                rule.overrides.extend(overridden(&effective, section, alias).into_iter().map(|keyword| format!("{alias}'s own {keyword}")));
            }
        }
        plan.config = config;
        plan
    }

    pub(crate) fn save(&mut self) -> Result<Saved, String> {
        self.refresh();
        if self.plan.blocking {
            return Err("Fix the problems marked in red first.".into());
        }
        self.loaded.write(&self.plan.config)?;
        Ok(Saved { select: Some(Selection::File(self.loaded.path.clone())) })
    }

    pub(crate) fn show(&mut self, _app: &mut Sshore, ui: &mut Ui) -> Option<Saved> {
        self.refresh();
        let palette = theme::palette(ui);
        ui.add_space(8.0);
        theme::note(
            ui,
            "ssh reads this file from the top. A rule gives its settings to the hosts it applies to, and for most settings \
             the first value found wins: a rule above a host overrides it, one below gives defaults. Hosts have their own pages.",
            palette.muted,
        );
        if !self.plan.problems.is_empty() {
            ui.add_space(6.0);
            problem_notes(ui, &self.plan.problems);
        }
        let mut remove = None;
        for index in 0..self.parts.len() {
            ui.add_space(12.0);
            let plan = &self.plan.rules[index];
            match &mut self.parts[index] {
                Part::Hosts(blocks) => hosts_row(ui, blocks),
                Part::Rule(rule) if rule.deleted => {
                    let undo = theme::card(ui, |ui| {
                        ui.add_space(4.0);
                        let undo = ui
                            .horizontal(|ui| {
                                ui.label(RichText::new(rule.original.header.as_str()).monospace().strikethrough().color(palette.muted));
                                ui.label(RichText::new("removed when you save").color(palette.muted));
                                theme::button(ui, theme::Kind::Secondary, None, "Undo").clicked()
                            })
                            .inner;
                        ui.add_space(4.0);
                        undo
                    });
                    if undo {
                        rule.deleted = false;
                    }
                }
                Part::Rule(rule) => {
                    if rule_card(ui, index, rule, plan) {
                        match rule.place {
                            Place::New => remove = Some(index),
                            _ => rule.deleted = true,
                        }
                    }
                }
            }
        }
        if let Some(index) = remove {
            self.parts.remove(index);
        }
        ui.add_space(16.0);
        if theme::button(ui, theme::Kind::Secondary, Some(Icon::Plus), "Add rule").clicked() {
            let rule = Rule { place: Place::New, original: BlockEdit::default(), edit: BlockEdit::default(), deleted: false };
            self.parts.push(Part::Rule(rule));
        }
        ui.add_space(4.0);
        theme::note(
            ui,
            "New rules go at the end of the file, where values found earlier win over theirs: they give defaults. \
             To place one elsewhere, open the file in your editor.",
            palette.muted,
        );
        None
    }
}

/// The host blocks between rules, to show where they stand.
fn hosts_row(ui: &mut Ui, blocks: &[String]) {
    let palette = theme::palette(ui);
    ui.horizontal_top(|ui| {
        ui.add_space(16.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(15.0, 15.0), egui::Sense::hover());
        Icon::Server.paint(ui.painter(), rect, palette.faint);
        let text = if blocks.len() == 1 { format!("Host {}", blocks[0]) } else { format!("Hosts {}", blocks.join(" · ")) };
        ui.add(egui::Label::new(RichText::new(text).color(palette.muted)).wrap());
    });
}

/// A rule's card; true when Delete was clicked.
fn rule_card(ui: &mut Ui, index: usize, rule: &mut Rule, plan: &RulePlan) -> bool {
    let palette = theme::palette(ui);
    let width = ui.available_width() - 140.0 - 12.0 - 32.0;
    let hint = |text: &str| RichText::new(text).color(palette.faint);
    let id = |what: &'static str| ("rule", index, what);
    let mut delete = false;
    theme::card(ui, |ui| {
        if rule.place == Place::Top {
            theme::form_row(ui, true, "Top of file", |ui| {
                ui.add_space(4.0);
                theme::note(ui, "Lines before the first Host or Match: they apply to every host that reads this file.", palette.muted);
            });
        } else {
            theme::form_row(ui, true, "Applies where", |ui| {
                let edit = TextEdit::singleline(&mut rule.edit.header).id_salt(id("header")).font(egui::TextStyle::Monospace).hint_text(hint("Host *.example.com"));
                theme::text_edit(ui, edit, None, width);
                if let Some(err) = &plan.header_error {
                    theme::note(ui, err, palette.danger);
                }
            });
            theme::form_row(ui, false, "Description", |ui| {
                let edit = TextEdit::multiline(&mut rule.edit.description).id_salt(id("description")).desired_rows(1).hint_text(hint("A comment above the rule"));
                theme::text_edit(ui, edit, None, width);
            });
        }
        theme::form_row(ui, false, "Settings", |ui| {
            let rows = rule.edit.body.lines().count().clamp(2, 12);
            let edit = TextEdit::multiline(&mut rule.edit.body)
                .id_salt(id("body"))
                .font(egui::TextStyle::Monospace)
                .desired_rows(rows)
                .hint_text(hint("ssh_config lines, e.g. ServerAliveInterval 30"));
            theme::text_edit(ui, edit, None, width);
            if let Some(err) = &plan.body_error {
                theme::note(ui, err, palette.danger);
            }
            problem_notes(ui, &plan.problems);
        });
        theme::form_row(ui, false, "Applies to", |ui| {
            ui.add_space(4.0);
            let text = match plan.applies.is_empty() {
                true => "No host in your config".to_string(),
                false => plan
                    .applies
                    .iter()
                    .map(|(alias, condition)| match condition {
                        Some(condition) => format!("{alias} (only if {condition})"),
                        None => alias.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
            };
            ui.add(egui::Label::new(RichText::new(text).color(palette.text)).wrap());
            for (keyword, earlier, hosts) in &plan.unused {
                let whom = if hosts.len() == plan.applies.len() { "any of them".to_string() } else { hosts.join(", ") };
                let why = if *earlier { "a value found earlier wins" } else { "a later SendEnv removes it" };
                theme::note(ui, &format!("{keyword} is not used for {whom}: {why}."), palette.muted);
            }
            if !plan.overrides.is_empty() {
                theme::note(ui, &format!("Wins over {}, which come later.", plan.overrides.join(", ")), palette.muted);
            }
            if !plan.missed.is_empty()
                && let Some(patterns) = rule.host_patterns()
            {
                let text = format!(
                    "Not {}: their HostName matches, but Host compares the name typed after ssh. Match host {} would compare the HostName.",
                    plan.missed.join(", "),
                    patterns.join(",")
                );
                theme::note(ui, &text, palette.warning);
            }
        });
        if rule.place != Place::Top {
            ui.add_space(4.0);
            delete = theme::button(ui, theme::Kind::Secondary, Some(Icon::Trash), "Delete rule").clicked();
            ui.add_space(8.0);
        }
    });
    delete
}

/// The keywords of `alias`'s own blocks that lose to `section`'s values, which come first.
fn overridden(effective: &Effective, section: &Section, alias: &str) -> Vec<String> {
    let own = |value: &Value| effective.sections().iter().any(|own| own.contains(&value.source) && own.header.as_deref().is_some_and(|header| names(header, alias)));
    let mut keywords: Vec<String> = Vec::new();
    for value in effective.shadowed().iter().filter(|value| effective.winner(value).is_some_and(|winner| section.contains(&winner.source)) && own(value)) {
        if !keywords.iter().any(|known| known.eq_ignore_ascii_case(&value.keyword)) {
            keywords.push(value.keyword.clone());
        }
    }
    keywords
}

/// Whether a `Host` line names `alias` itself, not by pattern.
fn names(header: &str, alias: &str) -> bool {
    match Line::parse(header).directive() {
        Some((keyword, patterns)) => keyword.eq_ignore_ascii_case("Host") && patterns.iter().any(|pattern| pattern == alias),
        None => false,
    }
}
