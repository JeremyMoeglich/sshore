//! A config file's page: its rules, edited as text where they stand, with the hosts each one
//! applies to.
//!
//! A rule is anything in the file that is not a host's own block: the lines before the first
//! block, `Host` patterns, `Match` blocks, and more settings for hosts named before. Hosts have
//! their own pages; here they show only where they stand, because that decides what a rule does
//! to them: for most settings the first value ssh finds wins, so a rule above a host overrides
//! it and a rule below gives defaults.

use std::path::Path;

use egui::{Align, Layout, RichText, Stroke, TextEdit, Ui, vec2};
use sshore_core::config::{Block, ConfigFile, Line, is_concrete_pattern};
use sshore_core::edit::{self, BlockEdit, Loaded, Problem};
use sshore_core::effective::{self, Destination, Effective, Section, Value};
use sshore_core::hosts::Hosts;

use crate::app::{Selection, Sshore};
use crate::icons::Icon;
use crate::page::{Saved, include_loop, load, located, overlay, problem_alerts, problem_notes};
use crate::theme;

pub(crate) struct FilePage {
    /// The file as read when the page opened; saving refuses to overwrite later changes.
    loaded: Loaded,
    /// All config files, to evaluate the edits with.
    files: Vec<Loaded>,
    /// The hosts in the config, to tell which each rule applies to.
    aliases: Vec<String>,
    parts: Vec<Part>,
    expanded: Option<usize>,
    focus_new: bool,
    reveal: bool,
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
        let starts_block = body
            .lines()
            .iter()
            .filter_map(|line| line.directive())
            .find(|(keyword, _)| keyword.eq_ignore_ascii_case("Host") || keyword.eq_ignore_ascii_case("Match"));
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
    alias_count: usize,
    /// Something ssh would refuse that the file did not have: saving would break every connection.
    blocking: bool,
    /// Above the rules: an include loop, and new problems outside them.
    problems: Vec<Problem>,
    /// By part.
    rules: Vec<RulePlan>,
}

#[derive(Default, Clone)]
struct RulePlan {
    /// Header line in the file as it will be written, or zero for the top.
    line: Option<usize>,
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
        let mut page = Self {
            loaded,
            files,
            aliases,
            parts,
            expanded: None,
            focus_new: false,
            reveal: false,
            looped_before,
            plan: FilePlan::default(),
            planned: None,
        };
        page.refresh();
        page.expanded = page
            .plan
            .rules
            .iter()
            .position(|p| !p.problems.is_empty() || !p.missed.is_empty())
            .or_else(|| page.parts.iter().position(|part| matches!(part, Part::Rule(_))));
        Ok(page)
    }

    /// Saving can add or remove lines and merge adjacent groups of hosts.
    pub(crate) fn restore_expanded(&mut self, before: &Self) {
        if let Some(selected) = before.expanded
            && let Some(line) = before.plan.rules[selected].line
            && let Some(index) = self.plan.rules.iter().position(|rule| rule.line == Some(line))
        {
            self.expanded = Some(index);
            self.reveal = true;
        }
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
                plan.blocking |= !rule_plan.valid();
                rules.push((index, rule));
            }
        }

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
            } else if plan.rules[index].valid() && rule.edit != rule.original {
                config = edit::save_block(&config, Some(&block), &rule.original, &rule.edit).0;
            }
        }
        for (index, rule) in &rules {
            if rule.place == Place::Top && plan.rules[*index].valid() && rule.edit != rule.original {
                config = edit::save_block(&config, None, &rule.original, &rule.edit).0;
            }
        }
        for (index, rule) in &rules {
            if rule.place == Place::New && plan.rules[*index].valid() {
                config = edit::add_block(&config, &rule.edit).0;
            }
        }

        // where each part ended up: its lines (from 0), and the line its section starts at (from
        // 1; 0 for the top), which is how an evaluation names it
        let blocks = config.blocks();
        let top_end = blocks.first().map_or(config.lines().len(), |first| first.description_lines().start);
        let mut next = 0;
        let mut ranges = vec![0..0; self.parts.len()];
        for (index, part) in self.parts.iter().enumerate() {
            match part {
                Part::Hosts(names) => next += names.len(),
                Part::Rule(rule) if rule.place == Place::Top => {
                    ranges[index] = 0..top_end;
                    plan.rules[index].line = Some(0);
                }
                Part::Rule(rule) if rule.deleted || (rule.place == Place::New && !plan.rules[index].valid()) => {}
                Part::Rule(_) => {
                    if let Some(block) = blocks.get(next) {
                        ranges[index] = block.description_lines().start..block.body().end;
                        plan.rules[index].line = Some(block.header() + 1);
                    }
                    next += 1;
                }
            }
        }

        let new = edit::new_problems(&self.loaded.config, &config);
        plan.blocking |= new.iter().any(|problem| problem.fatal);
        let part_of = |line: usize| ranges.iter().position(|lines| lines.contains(&line));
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
        for (index, rule) in &rules {
            if plan.rules[*index].line.is_none() {
                continue;
            }
            for pattern in rule.host_patterns().unwrap_or_default() {
                if is_concrete_pattern(&pattern) && !aliases.contains(&pattern) {
                    aliases.push(pattern);
                }
            }
        }
        plan.alias_count = aliases.len();
        for alias in &aliases {
            let effective = effective::evaluate(Destination::host(alias), &files);
            for (index, rule_plan) in plan.rules.iter_mut().enumerate() {
                let Some(line) = rule_plan.line else { continue };
                let Some(section) = effective.sections().iter().find(|section| section.file == self.loaded.path && section.line == line) else {
                    // Host compares the name typed, which surprises when the HostName matches instead
                    if let Part::Rule(rule) = &self.parts[index]
                        && let Some(patterns) = rule.host_patterns()
                        && effective::host_matches(&effective.host_name(), &patterns)
                    {
                        rule_plan.missed.push(alias.clone());
                    }
                    continue;
                };
                rule_plan.applies.push((alias.clone(), section.condition.clone()));
                for value in effective.shadowed().iter().filter(|value| section.contains(&value.source)) {
                    let earlier = effective.winner(value).is_some();
                    match rule_plan.unused.iter_mut().find(|(keyword, known, _)| *keyword == value.keyword && *known == earlier) {
                        Some((_, _, hosts)) => hosts.push(alias.clone()),
                        None => rule_plan.unused.push((value.keyword.clone(), earlier, vec![alias.clone()])),
                    }
                }
                rule_plan.overrides.extend(overridden(&effective, section, alias).into_iter().map(|keyword| format!("{alias}'s own {keyword}")));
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

    pub(crate) fn alerts(&self) -> Vec<theme::Alert> {
        problem_alerts(&self.plan.problems)
    }

    pub(crate) fn show(&mut self, app: &mut Sshore, ui: &mut Ui) -> Option<Saved> {
        app.sync_row(ui, self.path(), self.changed());
        let palette = &theme::DARK;
        ui.horizontal(|ui| {
            ui.set_height(52.0);
            ui.label(RichText::new("Rules").font(theme::medium(22.0)));
            ui.label(RichText::new("In file order").size(13.0).color(palette.faint));
            let help = theme::icon_button(ui, Icon::Info, "How rule order works");
            egui::Popup::from_toggle_button_response(&help).width(300.0).show(|ui| {
                ui.set_width(300.0);
                ui.label("SSH reads from the top. For most settings the first value wins. New rules go at the end. Use your editor to change their position.");
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::button(ui, theme::Kind::Secondary, Some(Icon::Plus), "Add rule").clicked() {
                    self.expanded = Some(self.parts.len());
                    self.parts.push(Part::Rule(Rule { place: Place::New, original: BlockEdit::default(), edit: BlockEdit::default(), deleted: false }));
                    self.focus_new = true;
                    self.refresh();
                }
                if sshore_core::sync::target(&self.loaded.config).is_none() {
                    let button = theme::button_enabled(ui, !self.changed(), theme::Kind::Secondary, Some(Icon::Refresh), "Sync file");
                    if button.on_disabled_hover_text("Save or discard your changes first").clicked() {
                        app.open_sync(self.path());
                    }
                }
            });
        });
        if !self.parts.iter().any(|part| matches!(part, Part::Rule(_))) {
            theme::note(ui, "This file only defines hosts. Add a rule to set defaults for them.", palette.muted);
        }
        let mut remove = None;
        for (index, part) in self.parts.iter_mut().enumerate() {
            let plan = &self.plan.rules[index];
            match part {
                Part::Hosts(blocks) => hosts_row(ui, blocks),
                Part::Rule(rule) if rule.deleted => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(rule.original.header.as_str()).monospace().strikethrough().color(palette.muted));
                        if ui.link("Undo removal").clicked() {
                            rule.deleted = false;
                            self.expanded = Some(index);
                        }
                    });
                }
                Part::Rule(rule) => {
                    let expanded = self.expanded == Some(index);
                    let new = expanded && std::mem::take(&mut self.focus_new);
                    let card = ui.push_id(("rule", index), |ui| rule_card(ui, rule, plan, self.plan.alias_count, expanded, new));
                    if expanded && (std::mem::take(&mut self.reveal) || new) {
                        card.response.scroll_to_me(None);
                    }
                    match card.inner {
                        Some(Action::Toggle) => {
                            self.expanded = (!expanded).then_some(index);
                            self.reveal = !expanded;
                        }
                        Some(Action::Delete) => {
                            if rule.place == Place::New {
                                remove = Some(index);
                            } else {
                                rule.deleted = true;
                            }
                            self.expanded = None;
                        }
                        Some(Action::Open(line)) => app.open_in_editor(&self.loaded.path, Some(line)),
                        None => {}
                    }
                }
            }
        }
        if let Some(index) = remove {
            self.parts.remove(index);
        }
        self.refresh();
        None
    }
}

fn hosts_row(ui: &mut Ui, blocks: &[String]) {
    let palette = &theme::DARK;
    let response = ui
        .horizontal(|ui| {
            ui.set_height(20.0);
            ui.add_space(44.0);
            theme::icon(ui, Icon::Server, 14.0, palette.faint);
            ui.add(egui::Label::new(RichText::new(blocks.join("  ·  ")).size(12.5).color(palette.muted)).wrap());
        })
        .response;
    let rect = response.rect.expand2(vec2(0.0, ui.spacing().item_spacing.y));
    let x = rect.left() + 21.0;
    let stroke = Stroke::new(1.0, palette.border);
    ui.painter().vline(x, rect.y_range(), stroke);
    ui.painter().hline(x..=x + 15.0, rect.center().y, stroke);
}

enum Action {
    Toggle,
    Open(usize),
    Delete,
}

impl RulePlan {
    fn valid(&self) -> bool {
        self.header_error.is_none() && self.body_error.is_none()
    }

    fn summary(&self, total: usize) -> (String, bool) {
        if !self.valid() || !self.problems.is_empty() {
            return ("Check rule".into(), true);
        }
        let conditions = self.applies.iter().any(|(_, condition)| condition.is_some());
        let text = match self.applies.len() {
            0 => "No matches".to_owned(),
            1 => self.applies[0].0.clone(),
            n if n == total && !conditions => "All hosts".to_owned(),
            n => format!("{n} hosts"),
        };
        (if conditions { format!("{text} · Conditional") } else { text }, !self.missed.is_empty() || self.applies.is_empty())
    }
}

fn rule_card(ui: &mut Ui, rule: &mut Rule, plan: &RulePlan, total: usize, expanded: bool, new: bool) -> Option<Action> {
    let palette = &theme::DARK;
    let mut action = None;
    let line = match rule.place {
        Place::Top => Some(1),
        Place::Block(header) => Some(header + 1),
        Place::New => None,
    };
    let frame = egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0, if expanded { palette.selected.lerp_to_gamma(palette.lilac, 0.18) } else { palette.border }))
        .corner_radius(8)
        .inner_margin(egui::Margin::symmetric(12, 4));
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.set_height(35.0);
            ui.spacing_mut().item_spacing.x = 5.0;
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if expanded && rule.place != Place::Top && theme::icon_button(ui, Icon::Trash, "Remove rule on save").clicked() {
                    action = Some(Action::Delete);
                }
                if let Some(line) = line {
                    if theme::source_link(ui, line) {
                        action = Some(Action::Open(line));
                    }
                    ui.add_space(8.0);
                }
                let (summary, warn) = plan.summary(total);
                let width = (ui.available_width() * 0.36).min(160.0);
                let color = if warn { palette.warning } else { palette.muted };
                let galley = theme::elided(ui, &summary, egui::FontId::proportional(12.5), color, width);
                let (rect, response) = ui.allocate_exact_size(galley.size(), egui::Sense::hover());
                ui.painter().galley(rect.min, galley, color);
                response.on_hover_text(&summary);
                if warn {
                    theme::icon(ui, Icon::Alert, 14.0, color);
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    let arrow = if expanded { Icon::Down } else { Icon::Right };
                    if theme::icon_button(ui, arrow, if expanded { "Collapse rule" } else { "Expand rule" }).clicked() {
                        action = Some(Action::Toggle);
                    }
                    if expanded && rule.place != Place::Top {
                        let edit = TextEdit::singleline(&mut rule.edit.header)
                            .id_salt("header")
                            .align(egui::Align2::LEFT_CENTER)
                            .font(egui::FontId::monospace(13.0))
                            .hint_text("Host *.example.com");
                        let response = theme::inline_edit(ui, edit);
                        if new {
                            response.request_focus();
                        }
                    } else {
                        let (label, font) = match rule.place {
                            Place::Top => ("Top of file", theme::medium(14.0)),
                            _ if rule.edit.header.is_empty() => ("New rule", theme::medium(14.0)),
                            _ => (rule.edit.header.as_str(), egui::FontId::monospace(13.0)),
                        };
                        let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), egui::Sense::click());
                        let color = if response.hovered() || response.has_focus() { palette.lilac } else { palette.text };
                        let galley = theme::elided(ui, label, font, color, rect.width());
                        ui.painter().galley(rect.left_center() - vec2(0.0, galley.size().y / 2.0), galley, color);
                        if response.on_hover_text(label).clicked() {
                            action = Some(Action::Toggle);
                        }
                    }
                });
            });
        });
        if !expanded {
            return;
        }
        if rule.place != Place::Top {
            let edit =
                TextEdit::multiline(&mut rule.edit.description).id_salt("description").desired_rows(1).text_color(palette.muted).hint_text("Add a description");
            ui.spacing_mut().interact_size.y = 20.0;
            theme::inline_edit(ui, edit);
        }
        theme::code_edit(ui, "body", &mut rule.edit.body, "Add SSH settings");
        if let Some(err) = &plan.header_error {
            theme::note(ui, err, palette.danger);
        }
        if let Some(err) = &plan.body_error {
            theme::note(ui, err, palette.danger);
        }
        problem_notes(ui, &plan.problems);
        rule_effect(ui, rule, plan, total);
        ui.add_space(1.0);
    });
    action
}

/// Host takes separate arguments. Match host takes one comma-separated pattern list.
/// Offer the shortcut only where joining them cannot change quoting or split a literal comma.
fn match_header(header: &str, patterns: &[String]) -> Option<String> {
    if header.contains(['#', '\\', '"', '\''])
        || patterns.is_empty()
        || patterns.iter().any(|p| p.is_empty() || p.contains(|c: char| c.is_whitespace() || ",\"'#=".contains(c)))
    {
        return None;
    }
    Some(format!("Match host {}", patterns.join(",")))
}

fn rule_effect(ui: &mut Ui, rule: &mut Rule, plan: &RulePlan, total: usize) {
    let palette = &theme::DARK;
    if !plan.missed.is_empty()
        && let Some(patterns) = rule.host_patterns()
    {
        let header = match_header(&rule.edit.header, &patterns);
        ui.horizontal(|ui| {
            theme::icon(ui, Icon::Alert, 16.0, palette.warning);
            let width = ui.available_width() - if header.is_some() { 151.0 } else { 0.0 };
            ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(width);
                theme::note(ui, &format!("Host checks aliases. The addresses of {} match {}.", plan.missed.join(", "), patterns.join(" ")), palette.warning);
            });
            if let Some(header) = header
                && theme::button(ui, theme::Kind::Secondary, None, "Use Match host").on_hover_text(&header).clicked()
            {
                rule.edit.header = header;
            }
        });
    }
    if plan.applies.len() == total && total > 0 && plan.applies.iter().all(|(_, condition)| condition.is_none()) {
        let detail = if rule.place == Place::Top {
            "These settings come before the first host. For most options the first value wins."
        } else {
            "This rule applies to every listed host. Earlier values usually take precedence."
        };
        theme::note(ui, detail, palette.muted);
    } else if !plan.applies.is_empty() {
        let hosts: Vec<_> = plan
            .applies
            .iter()
            .map(|(alias, condition)| match condition {
                Some(condition) => format!("{alias} (only if {condition})"),
                None => alias.clone(),
            })
            .collect();
        theme::note(ui, &format!("Applies to {}.", hosts.join(", ")), palette.muted);
    }
    for (keyword, earlier, hosts) in &plan.unused {
        let whom = if hosts.len() == plan.applies.len() { "all matching hosts".to_owned() } else { hosts.join(", ") };
        let why = if *earlier { "an earlier value wins" } else { "a later SendEnv removes it" };
        theme::note(ui, &format!("{keyword} is unused for {whom} because {why}."), palette.muted);
    }
    if !plan.overrides.is_empty() {
        theme::note(ui, &format!("Takes precedence over {}.", plan.overrides.join(", ")), palette.muted);
    }
}

/// The keywords of `alias`'s own blocks that lose to `section`'s values, which come first.
fn overridden(effective: &Effective, section: &Section, alias: &str) -> Vec<String> {
    let own =
        |value: &Value| effective.sections().iter().any(|own| own.contains(&value.source) && own.header.as_deref().is_some_and(|header| names(header, alias)));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_suggestion_joins_patterns_without_losing_syntax() {
        let patterns = vec!["*.lan".into(), "!test.lan".into()];
        assert_eq!(match_header("Host *.lan !test.lan", &patterns).as_deref(), Some("Match host *.lan,!test.lan"));
        assert!(match_header("Host *.lan # keep", &patterns[..1]).is_none());
        assert!(match_header("Host a,b", &["a,b".into()]).is_none());
        assert!(match_header(r"Host a\ b", &["a b".into()]).is_none());
        assert!(match_header("Host", &[]).is_none());
    }

    #[test]
    fn conditional_rules_never_claim_to_apply_to_every_host() {
        let mut plan = RulePlan::default();
        assert_eq!(plan.summary(2), ("No matches".into(), true));
        plan.applies = vec![("db".into(), None), ("web".into(), None)];
        assert_eq!(plan.summary(2), ("All hosts".into(), false));
        plan.applies[0].1 = Some("at work".into());
        assert_eq!(plan.summary(2), ("2 hosts · Conditional".into(), false));
        plan.body_error = Some("Invalid setting".into());
        assert_eq!(plan.summary(2), ("Check rule".into(), true));
    }
}
