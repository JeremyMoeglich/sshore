//! Changing ssh config files: a host's block through [`HostEdit`], and writing files safely.
//!
//! Edits patch the parsed file: lines whose values did not change stay byte for byte, changed
//! values replace their lines in place, and only new ones are added. A host's other lines
//! (comments, every keyword the editor has no field for) are edited as text.

use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::config::{Block, ConfigFile, Line, LineKind, is_known_keyword, is_old_keyword};
use crate::effective::host_matches;
use crate::paths;

/// Config backups kept per file.
const BACKUPS: usize = 10;

/// How a host authenticates, as the editor offers it. The server decides in the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthChoice {
    /// ssh's default: no directive.
    #[default]
    KeyThenPassword,
    /// `PasswordAuthentication no`, `KbdInteractiveAuthentication no`.
    KeyOnly,
    /// `PubkeyAuthentication no`.
    Password,
}

/// A host's own settings: what its block says (not what applies; see
/// [`effective`](crate::effective)).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostEdit {
    pub alias: String,
    /// The comment above the `Host` line.
    pub description: String,
    pub host_name: String,
    pub user: String,
    pub port: String,
    /// `ProxyJump`: comma separated.
    pub jumps: String,
    pub auth: AuthChoice,
    /// `IdentityFile`s, one per line.
    pub identity_files: String,
    pub identities_only: bool,
    /// The block's other lines, as text.
    pub other: String,
}

/// The directives the editor has fields for, in the order it writes new ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    HostName,
    User,
    Port,
    Jumps,
    Auth,
    IdentityFiles,
    IdentitiesOnly,
}

const FIELDS: [Field; 7] = [Field::HostName, Field::User, Field::Port, Field::Jumps, Field::Auth, Field::IdentityFiles, Field::IdentitiesOnly];

fn field_of(keyword: &str) -> Option<Field> {
    Some(match keyword.to_ascii_lowercase().as_str() {
        "hostname" => Field::HostName,
        "user" => Field::User,
        "port" => Field::Port,
        "proxyjump" => Field::Jumps,
        "pubkeyauthentication" | "passwordauthentication" | "kbdinteractiveauthentication" | "challengeresponseauthentication" => Field::Auth,
        "identityfile" => Field::IdentityFiles,
        "identitiesonly" => Field::IdentitiesOnly,
        _ => return None,
    })
}

fn flag(args: &[String]) -> bool {
    !matches!(args.first().map(|arg| arg.to_ascii_lowercase()).as_deref(), Some("no" | "false"))
}

impl HostEdit {
    /// The settings of `alias`'s `block` in `file`.
    pub fn read(file: &ConfigFile, block: &Block, alias: &str) -> Self {
        let mut edit = Self { alias: alias.to_string(), description: block.description(file), ..Self::default() };
        let (mut pubkey, mut password) = (None, None);
        let mut seen = Vec::new();
        let mut identity_files = Vec::new();
        let mut other = Vec::new();
        for line in &file.lines()[own_lines(file, block)] {
            let Some((keyword, args, field)) = line.directive().and_then(|(keyword, args)| Some((keyword, args, field_of(keyword)?))) else {
                other.push(line.text().trim());
                continue;
            };
            let value = args.join(" ");
            // within a block too, the first value wins
            let first = !seen.contains(&keyword.to_ascii_lowercase());
            seen.push(keyword.to_ascii_lowercase());
            match field {
                Field::HostName if first => edit.host_name = value,
                Field::User if first => edit.user = value,
                Field::Port if first => edit.port = value,
                Field::Jumps if first => edit.jumps = value,
                Field::IdentitiesOnly if first => edit.identities_only = flag(args),
                Field::IdentityFiles => identity_files.push(value),
                Field::Auth if first => match keyword.to_ascii_lowercase().as_str() {
                    "pubkeyauthentication" => pubkey = Some(flag(args)),
                    "passwordauthentication" => password = Some(flag(args)),
                    _ => {}
                },
                _ => {}
            }
        }
        edit.auth = match (pubkey, password) {
            (Some(false), _) => AuthChoice::Password,
            (_, Some(false)) => AuthChoice::KeyOnly,
            _ => AuthChoice::KeyThenPassword,
        };
        edit.identity_files = identity_files.join("\n");
        while other.last().is_some_and(|line| line.is_empty()) {
            other.pop();
        }
        edit.other = other.join("\n");
        edit
    }

    fn changed(&self, original: &Self, field: Field) -> bool {
        match field {
            Field::HostName => self.host_name.trim() != original.host_name.trim(),
            Field::User => self.user.trim() != original.user.trim(),
            Field::Port => self.port.trim() != original.port.trim(),
            Field::Jumps => normalize_jumps(&self.jumps) != normalize_jumps(&original.jumps),
            Field::Auth => self.auth != original.auth,
            Field::IdentityFiles => list(&self.identity_files) != list(&original.identity_files),
            Field::IdentitiesOnly => self.identities_only != original.identities_only,
        }
    }

    /// The directive lines for `field`.
    fn lines(&self, field: Field, indent: &str) -> Vec<Line> {
        let line = |keyword: &str, value: &str| directive(indent, keyword, value);
        let single = |keyword: &str, value: &str| if value.trim().is_empty() { Vec::new() } else { vec![line(keyword, value.trim())] };
        match field {
            Field::HostName => single("HostName", &self.host_name),
            Field::User => single("User", &self.user),
            Field::Port => single("Port", &self.port),
            Field::Jumps => single("ProxyJump", &normalize_jumps(&self.jumps)),
            Field::Auth => match self.auth {
                AuthChoice::KeyThenPassword => Vec::new(),
                AuthChoice::KeyOnly => vec![line("PasswordAuthentication", "no"), line("KbdInteractiveAuthentication", "no")],
                AuthChoice::Password => vec![line("PubkeyAuthentication", "no")],
            },
            Field::IdentityFiles => list(&self.identity_files).into_iter().map(|file| line("IdentityFile", file)).collect(),
            Field::IdentitiesOnly => if self.identities_only { vec![line("IdentitiesOnly", "yes")] } else { Vec::new() },
        }
    }

    /// The host's lines: description, `Host` line and body. `original` is what the host was
    /// (`HostEdit::default()` for a new host), `block` where it was in `file`. `alone`: the
    /// `Host` line names only this host, even if the block names others.
    fn block_lines(&self, original: &Self, existing: Option<(&ConfigFile, &Block)>, alone: bool) -> Vec<Line> {
        let mut out = Vec::new();
        // description
        match existing {
            Some((file, block)) if self.description.trim_end() == original.description.trim_end() => {
                out.extend(file.lines()[block.description_lines()].iter().cloned());
            }
            _ => out.extend(self.description.trim_end().lines().map(|line| Line::parse(format!("# {}", line.trim_end()).trim_end()))),
        }
        // header
        match existing {
            Some((file, block)) => {
                let header = &file.lines()[block.header()];
                let (_, patterns) = header.directive().expect("a block header is a directive");
                if self.alias == original.alias && !(alone && patterns.len() > 1) {
                    out.push(header.clone());
                } else {
                    let patterns: Vec<&str> = match alone {
                        true => vec![self.alias.as_str()],
                        false => patterns.iter().map(|pattern| if *pattern == original.alias { self.alias.as_str() } else { pattern.as_str() }).collect(),
                    };
                    out.push(header_with(header, &patterns));
                }
            }
            None => out.push(Line::parse(&format!("Host {}", quote(&self.alias)))),
        }
        // body
        let own: &[Line] = existing.map_or(&[], |(file, block)| &file.lines()[own_lines(file, block)]);
        let indent = own.iter().find(|line| line.directive().is_some()).map_or("  ".to_string(), |line| indentation(line.text()).to_string());
        let other_changed = self.other.trim_end() != original.other.trim_end();
        let other: Vec<Line> = match other_changed {
            true => self.other.trim_end().lines().map(|line| if line.trim().is_empty() { Line::parse("") } else { Line::parse(&format!("{indent}{}", line.trim())) }).collect(),
            false => Vec::new(),
        };
        // changed other lines go where the first of them was
        let mut other = Some(other);
        let mut written: Vec<Field> = Vec::new();
        // where fields new to the block go: after the block's last field line
        let mut after_fields = None;
        for line in own {
            match line.directive().and_then(|(keyword, _)| field_of(keyword)) {
                Some(field) if self.changed(original, field) => {
                    if !written.contains(&field) {
                        written.push(field);
                        out.extend(self.lines(field, &indent));
                    }
                    after_fields = Some(out.len());
                }
                Some(_) => {
                    out.push(line.clone());
                    after_fields = Some(out.len());
                }
                None if other_changed => out.extend(other.take().unwrap_or_default()),
                None => out.push(line.clone()),
            }
        }
        let new_fields: Vec<Line> = FIELDS
            .into_iter()
            .filter(|field| !written.contains(field) && self.changed(original, *field))
            .flat_map(|field| self.lines(field, &indent))
            .collect();
        let at = after_fields.unwrap_or_else(|| out.iter().position(is_header).map_or(out.len(), |header| header + 1));
        out.splice(at..at, new_fields);
        out.extend(other.unwrap_or_default());
        out
    }
}

/// `header` naming `patterns` instead, keeping its keyword, indentation and trailing comment.
fn header_with(header: &Line, patterns: &[&str]) -> Line {
    with_args(header, patterns)
}

/// The directive `line` with `args` instead, keeping its keyword, indentation and trailing comment.
fn with_args(line: &Line, args: &[impl AsRef<str>]) -> Line {
    let (keyword, _) = line.directive().expect("a directive");
    let args: Vec<String> = args.iter().map(|arg| quote(arg.as_ref())).collect();
    let comment = line.comment().map(|comment| format!(" {comment}")).unwrap_or_default();
    Line::parse(&format!("{}{keyword} {}{comment}", indentation(line.text()), args.join(" ")))
}

fn is_header(line: &Line) -> bool {
    line.directive().is_some_and(|(keyword, _)| keyword.eq_ignore_ascii_case("Host") || keyword.eq_ignore_ascii_case("Match"))
}

/// `a, b` → `a,b`.
fn normalize_jumps(jumps: &str) -> String {
    jumps.split(',').map(str::trim).filter(|spec| !spec.is_empty()).collect::<Vec<_>>().join(",")
}

fn list(text: &str) -> Vec<&str> {
    text.lines().map(str::trim).filter(|line| !line.is_empty()).collect()
}

fn indentation(text: &str) -> &str {
    &text[..text.len() - text.trim_start().len()]
}

fn directive(indent: &str, keyword: &str, value: &str) -> Line {
    Line::parse(&format!("{indent}{keyword} {}", quote(value)))
}

/// `value` as one ssh_config argument: quoted when it has spaces or quotes, or would start a
/// comment.
fn quote(value: &str) -> String {
    if !value.is_empty() && !value.starts_with('#') && !value.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\')) {
        return value.to_string();
    }
    let escaped: String = value.chars().flat_map(|c| if matches!(c, '"' | '\\') { vec!['\\', c] } else { vec![c] }).collect();
    format!("\"{escaped}\"")
}

/// The block's own body lines: up to the next block's description, without trailing blank lines.
fn own_lines(file: &ConfigFile, block: &Block) -> Range<usize> {
    let body = block.body();
    let next = file.blocks().into_iter().find(|other| other.header() == body.end).map_or(body.end, |next| next.description_lines().start);
    let mut end = next.max(body.start);
    while end > body.start && matches!(file.lines()[end - 1].kind(), LineKind::Blank) {
        end -= 1;
    }
    body.start..end
}

/// The lines a host occupies: its description, `Host` line and own body.
fn host_range(file: &ConfigFile, block: &Block) -> Range<usize> {
    block.description_lines().start..own_lines(file, block).end
}

/// `file` with `alias`'s host saved: its `block` changed from `original` to `edit`, or, without a
/// block, added as a new host. Returns the new file and the line of the host's `Host` line.
pub fn save_host(file: &ConfigFile, block: Option<&Block>, original: &HostEdit, edit: &HostEdit) -> (ConfigFile, usize) {
    match block {
        Some(block) => {
            let range = host_range(file, block);
            let new = edit.block_lines(original, Some((file, block)), false);
            let header = range.start + new.iter().position(is_header).unwrap_or(0);
            let mut lines = file.lines().to_vec();
            lines.splice(range, new);
            (ConfigFile::from_lines(lines), header)
        }
        None => insert(file, edit.block_lines(&HostEdit::default(), None, false), edit),
    }
}

/// Moves `original`'s host from its `block` in `source` to `target`, saved as `edit`: its lines go
/// along as they are, except what was edited. Returns the new source, the new target and the
/// line of the host's `Host` line in it.
pub fn move_host(
    source: &ConfigFile,
    block: &Block,
    original: &HostEdit,
    edit: &HostEdit,
    target: &ConfigFile,
) -> Result<(ConfigFile, ConfigFile, usize), String> {
    separable(source, block, original, edit)?;
    let lines = edit.block_lines(original, Some((source, block)), true);
    let (target, header) = insert(target, lines, edit);
    Ok((remove_host(source, block, &original.alias), target, header))
}

/// Gives `original`'s host, which shares its `block` with other patterns, a block of its own
/// right above, saved as `edit`; the shared block keeps the others. What applies to each host
/// stays the same, except what was edited. Returns the new file and the line of the host's own
/// `Host` line.
pub fn split_host(file: &ConfigFile, block: &Block, original: &HostEdit, edit: &HostEdit) -> Result<(ConfigFile, usize), String> {
    separable(file, block, original, edit)?;
    let copy = edit.block_lines(original, Some((file, block)), true);
    let mut lines = remove_host(file, block, &original.alias).lines().to_vec();
    let at = host_range(file, block).start;
    let header = at + copy.iter().position(is_header).unwrap_or(0);
    let len = copy.len();
    lines.splice(at..at, copy);
    lines.insert(at + len, Line::parse(""));
    Ok((ConfigFile::from_lines(lines), header))
}

/// Whether the host can leave its block: the patterns staying behind must not match it, or their
/// settings would still apply to it.
fn separable(file: &ConfigFile, block: &Block, original: &HostEdit, edit: &HostEdit) -> Result<(), String> {
    let patterns = block.host_patterns(file).unwrap_or_default();
    if !host_matches(&original.alias, patterns) {
        return Err(format!("Its Host line ({}) does not apply to {}; edit the file to change it.", patterns.join(" "), original.alias));
    }
    let rest: Vec<String> = patterns.iter().filter(|pattern| **pattern != original.alias).cloned().collect();
    if !rest.is_empty() && host_matches(edit.alias.trim(), &rest) {
        return Err(format!(
            "The rest of its Host line ({}) also matches {}, so those settings would still apply to it; edit the file to separate them.",
            rest.join(" "),
            edit.alias.trim()
        ));
    }
    Ok(())
}

/// `file` without `alias`: its block goes, or, when the block also names other hosts, its
/// pattern.
pub fn remove_host(file: &ConfigFile, block: &Block, alias: &str) -> ConfigFile {
    let mut lines = file.lines().to_vec();
    let patterns = block.host_patterns(file).unwrap_or_default();
    let rest: Vec<String> = patterns.iter().filter(|pattern| *pattern != alias).map(|pattern| quote(pattern)).collect();
    if !rest.is_empty() {
        let rest: Vec<&str> = patterns.iter().filter(|pattern| *pattern != alias).map(String::as_str).collect();
        lines[block.header()] = header_with(&lines[block.header()], &rest);
        return ConfigFile::from_lines(lines);
    }
    remove_range(lines, host_range(file, block))
}

/// A line outside a host's own block that names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mention {
    /// Counted from 0.
    pub line: usize,
    pub keyword: String,
    /// The line names the host exactly, and renaming it rewrites the name. Otherwise a pattern on
    /// the line matches one of the old and new names and not the other, or a `ProxyCommand` names
    /// the host: a shell command, left as it is.
    pub rewritten: bool,
}

/// The lines of `file` outside `own` (the host's block) that renaming host `old` to `new` touches:
/// those naming `old` exactly in a jump host list, a `Host` line, a `Match originalhost` list or,
/// with `by_host` (the host has no HostName, so `Match host` compares its alias), a `Match host`
/// list; those whose patterns match one name and not the other; and `ProxyCommand`s naming it.
/// With `new == old`, the lines naming the host.
pub fn mentions(file: &ConfigFile, own: Range<usize>, old: &str, new: &str, by_host: bool) -> Vec<Mention> {
    let lines = file.lines().iter().enumerate().filter(|(index, _)| !own.contains(index));
    lines
        .filter_map(|(index, line)| {
            let (renamed, pattern) = rename_line(line, old, new, by_host);
            let keyword = line.directive()?.0.to_string();
            (renamed.is_some() || pattern).then_some(Mention { line: index, keyword, rewritten: renamed.is_some() })
        })
        .collect()
}

/// `file` with host `old` renamed to `new` in the lines [`mentions`] finds naming it exactly.
pub fn rename_mentions(file: &ConfigFile, own: Range<usize>, old: &str, new: &str, by_host: bool) -> ConfigFile {
    let lines = file.lines().iter().enumerate();
    let lines = lines.map(|(index, line)| match own.contains(&index) {
        true => line.clone(),
        false => rename_line(line, old, new, by_host).0.unwrap_or_else(|| line.clone()),
    });
    ConfigFile::from_lines(lines.collect())
}

/// `line` with `old` renamed to `new` where it names it exactly, and whether it names the host
/// in a way left alone: a pattern matching one name and not the other, or a `ProxyCommand`.
fn rename_line(line: &Line, old: &str, new: &str, by_host: bool) -> (Option<Line>, bool) {
    let Some((keyword, args)) = line.directive() else { return (None, false) };
    let mut args = args.to_vec();
    let mut renamed = false;
    let mut pattern = false;
    match keyword.to_ascii_lowercase().as_str() {
        "proxyjump" => {
            for arg in &mut args {
                let specs: Vec<String> = arg.split(',').map(|spec| {
                    let host = jump_host(spec);
                    match spec[host.clone()] == *old {
                        true => {
                            renamed = true;
                            format!("{}{new}{}", &spec[..host.start], &spec[host.end..])
                        }
                        false => spec.to_string(),
                    }
                }).collect();
                *arg = specs.join(",");
            }
        }
        "proxycommand" => pattern = args.iter().any(|arg| arg.rsplit_once('@').map_or(arg.as_str(), |(_, host)| host) == old),
        "host" => {
            let before = host_matches(old, &args);
            for arg in &mut args {
                if arg.strip_prefix('!').unwrap_or(arg) == old {
                    renamed = true;
                    *arg = if arg.starts_with('!') { format!("!{new}") } else { new.to_string() };
                }
            }
            pattern = !renamed && before != host_matches(new, &args);
        }
        "match" => {
            let mut index = 0;
            while index < args.len() {
                let word = args[index].clone();
                let criterion = word.trim_start_matches('!');
                let (name, inline) = match criterion.split_once('=') {
                    Some((name, list)) => (name.to_ascii_lowercase(), Some(list)),
                    None => (criterion.to_ascii_lowercase(), None),
                };
                index += 1;
                if matches!(name.as_str(), "all" | "canonical" | "final") {
                    continue;
                }
                let list = match inline {
                    Some(list) => list.to_string(),
                    None if index < args.len() => {
                        index += 1;
                        args[index - 1].clone()
                    }
                    None => break,
                };
                if !(name == "originalhost" || name == "host" && by_host) {
                    continue;
                }
                // Match compares host names lowercased
                let items: Vec<String> = list.split(',').map(|item| {
                    let negated = item.starts_with('!');
                    match item.trim_start_matches('!').eq_ignore_ascii_case(old) {
                        true => {
                            renamed = true;
                            format!("{}{new}", if negated { "!" } else { "" })
                        }
                        false => item.to_string(),
                    }
                }).collect();
                let lower = |list: &[String]| list.iter().map(|item| item.to_lowercase()).collect::<Vec<_>>();
                let before: Vec<String> = list.split(',').map(str::to_string).collect();
                pattern |= host_matches(&old.to_lowercase(), &lower(&before)) != host_matches(&new.to_lowercase(), &lower(&items));
                let items = items.join(",");
                match inline {
                    Some(_) => args[index - 1] = format!("{}={items}", word.split_once('=').map_or(word.as_str(), |(name, _)| name)),
                    None => args[index - 1] = items,
                }
            }
            pattern &= !renamed;
        }
        _ => {}
    }
    (renamed.then(|| with_args(line, &args)), pattern)
}

/// Where the host is in a `ProxyJump` spec: `[ssh://][user@]host[:port]`, `host` maybe in brackets.
fn jump_host(spec: &str) -> Range<usize> {
    let scheme = if spec.starts_with("ssh://") { 6 } else { 0 };
    let start = spec[scheme..].rfind('@').map_or(scheme, |at| scheme + at + 1);
    let rest = &spec[start..];
    if rest.starts_with('[')
        && let Some(close) = rest.find(']')
    {
        return start + 1..start + close;
    }
    start..rest.rfind(':').map_or(spec.len(), |colon| start + colon)
}

/// `file` without `block`: its description, header and lines.
pub fn remove_block(file: &ConfigFile, block: &Block) -> ConfigFile {
    remove_range(file.lines().to_vec(), host_range(file, block))
}

fn remove_range(mut lines: Vec<Line>, range: Range<usize>) -> ConfigFile {
    let at = range.start;
    lines.drain(range);
    // one blank line was on each side
    if at > 0 && at < lines.len() && is_blank(&lines[at - 1]) && is_blank(&lines[at]) {
        lines.remove(at);
    }
    while lines.last().is_some_and(is_blank) {
        lines.pop();
    }
    while lines.first().is_some_and(is_blank) {
        lines.remove(0);
    }
    ConfigFile::from_lines(lines)
}

/// Whether `block` could apply to `edit`'s host: its `Host` patterns match the alias, or it is a
/// `Match` whose `host` and `originalhost` lists do not rule the host out. Other criteria are
/// not decided here.
fn may_apply(file: &ConfigFile, block: &Block, edit: &HostEdit) -> bool {
    if let Some(patterns) = block.host_patterns(file) {
        return host_matches(&edit.alias, patterns);
    }
    let Some((_, args)) = file.lines()[block.header()].directive() else { return true };
    let names = [edit.alias.trim(), edit.host_name.trim()];
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let (negated, word) = word.strip_prefix('!').map_or((false, word.as_str()), |word| (true, word));
        let (criterion, inline) = word.split_once('=').map_or((word, None), |(criterion, value)| (criterion, Some(value)));
        let criterion = criterion.to_ascii_lowercase();
        if matches!(criterion.as_str(), "all" | "canonical" | "final") {
            continue;
        }
        let Some(list) = inline.or_else(|| words.next().map(String::as_str)) else { return true };
        if matches!(criterion.as_str(), "host" | "originalhost") {
            let matched = names.iter().any(|name| !name.is_empty() && crate::effective::pattern_list_match(name, list));
            if matched == negated {
                return false;
            }
        }
    }
    true
}

fn is_blank(line: &Line) -> bool {
    matches!(line.kind(), LineKind::Blank)
}

/// Adds `edit`'s host's lines before the first block that could also apply to it (`Host *`,
/// `Match`), so that block's values do not win over the host's own; else before the blocks at the
/// end that name no host; else at the end.
fn insert(file: &ConfigFile, new: Vec<Line>, edit: &HostEdit) -> (ConfigFile, usize) {
    let blocks = file.blocks();
    let names_host = |block: &Block| block.host_patterns(file).is_some_and(|patterns| patterns.iter().any(|pattern| crate::config::is_concrete_pattern(pattern)));
    let trailing_rules = blocks.iter().rposition(names_host).map_or(0, |last_host| last_host + 1);
    let applies = blocks.iter().position(|block| may_apply(file, block, edit));
    let rules_from = applies.map_or(trailing_rules, |first| first.min(trailing_rules));
    let mut lines = file.lines().to_vec();
    let mut at = match blocks.get(rules_from) {
        Some(rule) => rule.description_lines().start,
        None => lines.len(),
    };
    while at > 0 && is_blank(&lines[at - 1]) {
        at -= 1;
    }
    let mut insert = Vec::new();
    if at > 0 {
        insert.push(Line::parse(""));
    }
    let header = at + insert.len() + new.iter().position(is_header).unwrap_or(0);
    insert.extend(new);
    if at < lines.len() {
        insert.push(Line::parse(""));
    }
    // keep the blank line that separated what follows
    let after = lines[at..].iter().take_while(|line| is_blank(line)).count();
    if after > 0 && at < lines.len() {
        insert.pop();
    }
    lines.splice(at..at, insert);
    (ConfigFile::from_lines(lines), header)
}

/// A block, or a file's lines before its first block, as text: what the rule editor changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockEdit {
    /// The comment above the header.
    pub description: String,
    /// The header line, e.g. `Host *.home.lan` or `Match host db exec "..."`; empty for a file's
    /// lines before its first block.
    pub header: String,
    /// The lines in the block, as text.
    pub body: String,
}

impl BlockEdit {
    /// `block` in `file`, or without a block, the lines before the first one.
    pub fn read(file: &ConfigFile, block: Option<&Block>) -> Self {
        let (description, header) = match block {
            Some(block) => (block.description(file), file.lines()[block.header()].text().trim().to_string()),
            None => (String::new(), String::new()),
        };
        let mut body: Vec<&str> = file.lines()[body_range(file, block)].iter().map(|line| line.text().trim()).collect();
        while body.last().is_some_and(|line| line.is_empty()) {
            body.pop();
        }
        Self { description, header, body: body.join("\n") }
    }
}

/// The lines a block holds, or, without one, the lines before the first block's description.
fn body_range(file: &ConfigFile, block: Option<&Block>) -> Range<usize> {
    match block {
        Some(block) => own_lines(file, block),
        None => {
            let mut end = file.blocks().first().map_or(file.lines().len(), |first| first.description_lines().start);
            while end > 0 && is_blank(&file.lines()[end - 1]) {
                end -= 1;
            }
            usize::from(crate::sync::target(file).is_some()).min(end)..end
        }
    }
}

/// `file` with `block` (or its lines before the first block) changed from `original` to `edit`.
/// Unchanged parts keep their lines. Returns the new file and the line where the block starts.
pub fn save_block(file: &ConfigFile, block: Option<&Block>, original: &BlockEdit, edit: &BlockEdit) -> (ConfigFile, usize) {
    let mut out = Vec::new();
    let own = body_range(file, block);
    let range = match block {
        Some(block) => {
            match edit.description.trim_end() == original.description.trim_end() {
                true => out.extend(file.lines()[block.description_lines()].iter().cloned()),
                false => out.extend(edit.description.trim_end().lines().map(|line| Line::parse(format!("# {}", line.trim_end()).trim_end()))),
            }
            match edit.header.trim() == original.header.trim() {
                true => out.push(file.lines()[block.header()].clone()),
                false => out.push(Line::parse(edit.header.trim())),
            }
            host_range(file, block)
        }
        None => own.clone(),
    };
    let at = range.start + out.iter().position(is_header).unwrap_or(0);
    if edit.body.trim_end() == original.body.trim_end() {
        out.extend(file.lines()[own.clone()].iter().cloned());
    } else {
        let indent = match block {
            Some(_) => file.lines()[own].iter().find(|line| line.directive().is_some()).map_or("  ", |line| indentation(line.text())),
            None => "",
        };
        out.extend(edit.body.trim_end().lines().map(|line| if line.trim().is_empty() { Line::parse("") } else { Line::parse(&format!("{indent}{}", line.trim())) }));
    }
    let mut lines = file.lines().to_vec();
    lines.splice(range, out);
    (ConfigFile::from_lines(lines), at)
}

/// `file` with a new block from `edit` at its end, where values found earlier win over its own.
/// Returns the new file and the line of the block's header.
pub fn add_block(file: &ConfigFile, edit: &BlockEdit) -> (ConfigFile, usize) {
    let mut lines = file.lines().to_vec();
    while lines.last().is_some_and(is_blank) {
        lines.pop();
    }
    if !lines.is_empty() {
        lines.push(Line::parse(""));
    }
    lines.extend(edit.description.trim_end().lines().map(|line| Line::parse(format!("# {}", line.trim_end()).trim_end())));
    let header = lines.len();
    lines.push(Line::parse(edit.header.trim()));
    lines.extend(edit.body.trim_end().lines().map(|line| if line.trim().is_empty() { Line::parse("") } else { Line::parse(&format!("  {}", line.trim())) }));
    (ConfigFile::from_lines(lines), header)
}

/// Something ssh would object to, at a line (counted from 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub line: usize,
    pub message: String,
    /// ssh refuses the config; otherwise a likely mistake.
    pub fatal: bool,
}

const MATCH_CRITERIA: &[&str] =
    &["all", "canonical", "final", "exec", "localnetwork", "host", "originalhost", "user", "localuser", "tagged", "command", "sessiontype", "version"];

/// What ssh would refuse in `file`, or most likely misread. Any of it breaks every connection,
/// not just one host's.
pub fn check(file: &ConfigFile) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut ignored: Vec<String> = Vec::new();
    let blocks = file.blocks();
    for (index, line) in file.lines().iter().enumerate() {
        let Some((keyword, args)) = line.directive() else { continue };
        let mut problem = |message: String, fatal: bool| problems.push(Problem { line: index, message, fatal });
        let lower = keyword.to_ascii_lowercase();
        if line.unterminated_quote() {
            problem("a quote is not closed".into(), true);
            continue;
        }
        if !is_known_keyword(keyword) {
            if !ignored.iter().any(|pattern| crate::effective::pattern_list_match(&lower, pattern)) {
                problem(format!("ssh does not know \"{keyword}\""), true);
            }
            continue;
        }
        if args.is_empty() && lower != "match" {
            problem(format!("{keyword} needs a value"), true);
            continue;
        }
        // old keywords ssh ignores take anything; those it still reads, as aliases, do not
        let ignored_by_ssh = is_old_keyword(keyword) && !FLAGS.contains(&lower.as_str());
        if let Some(most) = most_args(&lower).filter(|&most| args.len() > most && !ignored_by_ssh) {
            let takes = if most == 1 { "one value".to_string() } else { format!("at most {most} values") };
            problem(format!("{keyword} takes {takes}; quote a value with spaces"), true);
            continue;
        }
        match lower.as_str() {
            // ssh honours it where it applies; for every host only outside blocks or in `Host *`
            "ignoreunknown" if blocks.iter().rfind(|block| block.header() < index).is_none_or(|block| block.matches_all(file)) => {
                ignored.push(args.join(",").to_ascii_lowercase())
            }
            "port" if args[0].parse::<u64>().is_ok() && !is_port(&args[0]) => problem(format!("Port must be from 1 to 65535, not {}", args[0]), true),
            "port" if !args[0].chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+')) => {
                problem(format!("Port takes a number, not \"{}\"", args[0]), true)
            }
            // ssh also takes service names from /etc/services ("ssh")
            "port" if !is_port(&args[0]) => problem(format!("Port \"{}\" works only if it names a service in /etc/services", args[0]), false),
            "proxyjump" if !is_jump_list(&args[0]) => {
                problem(format!("\"{}\" is not a jump host list: [user@]host[:port], separated by commas", args[0]), true)
            }
            "match" => {
                let mut words = args.iter();
                if args.is_empty() {
                    problem("Match needs criteria, such as \"Match host name\" or \"Match all\"".into(), true);
                }
                // criteria before `all`, other than canonical and final
                let mut before_all = 0;
                while let Some(word) = words.next() {
                    let criterion = word.trim_start_matches('!').split('=').next().unwrap_or_default().to_ascii_lowercase();
                    if !MATCH_CRITERIA.contains(&criterion.as_str()) {
                        problem(format!("Match does not know \"{word}\""), true);
                        break;
                    }
                    if criterion == "all" && (words.len() > 0 || before_all > 1) {
                        problem("Match all cannot be combined with other criteria".into(), true);
                        break;
                    }
                    if !matches!(criterion.as_str(), "canonical" | "final") {
                        before_all += 1;
                    }
                    if !matches!(criterion.as_str(), "all" | "canonical" | "final") && !word.contains('=') && words.next().is_none() {
                        problem(format!("Match {criterion} needs a value"), true);
                    }
                }
            }
            _ => {
                if let Some(expected) = invalid_value(&lower, &args[0]) {
                    problem(format!("{keyword} takes {expected}, not \"{}\"", args[0]), true);
                }
            }
        }
    }
    problems
}

/// Keywords taking a list or a command line: any number of values.
const LISTS: &[&str] = &[
    "canonicaldomains", "canonicalizepermittedcnames", "channeltimeout", "globalknownhostsfile", "include", "knownhostscommand",
    "localcommand", "logverbose", "permitremoteopen", "proxycommand", "proxyjump", "remotecommand", "revokedhostkeys", "sendenv",
    "setenv", "userknownhostsfile", "versionaddendum", "host", "match",
];

/// How many values ssh takes for `key`, if limited.
fn most_args(key: &str) -> Option<usize> {
    match key {
        _ if LISTS.contains(&key) => None,
        "localforward" | "remoteforward" | "ipqos" | "rekeylimit" | "addkeystoagent" => Some(2),
        _ => Some(1),
    }
}

/// The problems in `after` that `before` did not have, compared by message (lines move).
pub fn new_problems(before: &ConfigFile, after: &ConfigFile) -> Vec<Problem> {
    let mut old: Vec<String> = check(before).into_iter().map(|problem| problem.message).collect();
    check(after)
        .into_iter()
        .filter(|problem| match old.iter().position(|message| *message == problem.message) {
            Some(found) => {
                old.swap_remove(found);
                false
            }
            None => true,
        })
        .collect()
}

fn is_port(text: &str) -> bool {
    text.parse::<u16>().is_ok_and(|port| port > 0)
}

/// `none`, or comma separated `[ssh://][user@]host[:port]`.
pub fn is_jump_list(text: &str) -> bool {
    text.eq_ignore_ascii_case("none")
        || text.split(',').all(|spec| {
            let (uri, spec) = match spec.strip_prefix("ssh://") {
                Some(spec) => (true, spec),
                None => (false, spec),
            };
            let rest = match spec.rsplit_once('@') {
                Some((user, rest)) if !user.is_empty() => rest,
                Some(_) => return false,
                None => spec,
            };
            let (host, port) = match rest.strip_prefix('[') {
                // ssh:// takes no brackets
                Some(_) if uri => return false,
                Some(inner) => match inner.split_once(']') {
                    Some((host, "")) => (host, None),
                    Some((host, after)) => match after.strip_prefix(':') {
                        Some(port) => (host, Some(port)),
                        None => return false,
                    },
                    None => return false,
                },
                None => match rest.rsplit_once(':') {
                    Some((host, port)) => (host, Some(port)),
                    None => (rest, None),
                },
            };
            !host.is_empty() && !host.contains(char::is_whitespace) && port.is_none_or(is_port)
        })
}

/// yes/no keywords.
const FLAGS: &[&str] = &[
    "batchmode", "canonicalizefallbacklocal", "checkhostip", "clearallforwardings", "enableescapecommandline",
    "enablesshkeysign", "exitonforwardfailure", "forkafterauthentication", "forwardx11", "forwardx11trusted", "gatewayports",
    "gssapiauthentication", "gssapidelegatecredentials", "hashknownhosts", "hostbasedauthentication", "identitiesonly",
    "kbdinteractiveauthentication", "challengeresponseauthentication", "nohostauthenticationforlocalhost", "passwordauthentication",
    "permitlocalcommand", "proxyusefdpass", "stdinnull", "streamlocalbindunlink", "visualhostkey",
];

/// Keywords with their own words besides yes/no.
const CHOICES: &[(&str, &[&str])] = &[
    ("compression", &["yes", "no"]),
    ("tcpkeepalive", &["yes", "no", "true", "false", "all"]),
    ("stricthostkeychecking", &["yes", "no", "true", "false", "ask", "accept-new", "off"]),
    ("controlmaster", &["yes", "no", "true", "false", "ask", "auto", "autoask"]),
    ("requesttty", &["yes", "no", "true", "false", "force", "auto"]),
    ("pubkeyauthentication", &["yes", "no", "true", "false", "unbound", "host-bound"]),
    ("updatehostkeys", &["yes", "no", "true", "false", "ask"]),
    ("verifyhostkeydns", &["yes", "no", "true", "false", "ask"]),
    ("addressfamily", &["any", "inet", "inet6"]),
    ("tunnel", &["yes", "no", "true", "false", "point-to-point", "ethernet"]),
    ("canonicalizehostname", &["yes", "no", "true", "false", "always"]),
    ("sessiontype", &["none", "subsystem", "default"]),
    ("fingerprinthash", &["md5", "sha256"]),
    ("loglevel", &["quiet", "fatal", "error", "info", "verbose", "debug", "debug1", "debug2", "debug3"]),
];

const INTEGERS: &[&str] = &["serveralivecountmax", "connectionattempts", "numberofpasswordprompts", "canonicalizemaxdots"];

/// Times: seconds, or numbers with units s, m, h, d, w (`1h30m`).
const TIMES: &[&str] = &["serveraliveinterval", "connecttimeout", "forwardx11timeout"];

/// What `key` takes, if `value` is not something ssh accepts for it. ssh checks values even in
/// blocks that do not apply, so one bad value breaks every connection. Covers the keywords whose
/// values are simple to check; ssh may still refuse others. Words are not case-sensitive, except
/// `ControlPersist`'s (as ssh 10.6 has it).
fn invalid_value(key: &str, value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    let flag = matches!(lower.as_str(), "yes" | "no" | "true" | "false");
    if FLAGS.contains(&key) {
        return (!flag).then(|| "yes or no".to_string());
    }
    if let Some((_, words)) = CHOICES.iter().find(|(choice, _)| *choice == key) {
        return (!words.contains(&lower.as_str())).then(|| format!("one of {}", words.join(", ")));
    }
    if INTEGERS.contains(&key) {
        return value.parse::<u32>().is_err().then(|| "a number".to_string());
    }
    if TIMES.contains(&key) || (key == "controlpersist" && !matches!(value, "yes" | "no" | "true" | "false")) {
        let none = key == "connecttimeout" && lower == "none";
        return (!is_time(&lower) && !none).then(|| "a time such as 30, 30s, 5m or 1h30m".to_string());
    }
    None
}

fn is_time(text: &str) -> bool {
    let mut digits = false;
    for c in text.chars() {
        match c {
            '0'..='9' => digits = true,
            's' | 'm' | 'h' | 'd' | 'w' if digits => digits = false,
            _ => return false,
        }
    }
    !text.is_empty() && (digits || text.ends_with(['s', 'm', 'h', 'd', 'w']))
}

/// A config file as read for editing: its bytes, to tell whether it changed since.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub path: PathBuf,
    bytes: Vec<u8>,
    pub config: ConfigFile,
}

impl Loaded {
    pub fn read(path: &Path) -> Result<Self, String> {
        let bytes = paths::read(path)?;
        let text = String::from_utf8(bytes.clone()).map_err(|_| format!("{}: not valid UTF-8", path.display()))?;
        Ok(Self { path: path.to_path_buf(), config: ConfigFile::parse(&text), bytes })
    }

    /// Replaces the file with `config` unless it changed since it was read. Writes through a
    /// symlink to the file it points to, keeps its permissions, and keeps the previous content
    /// in sshore's data directory.
    pub fn write(&self, config: &ConfigFile) -> Result<(), String> {
        let backups = paths::data_dir().ok_or("no data directory for the backup")?.join("config-backups");
        self.write_backing_up_to(&backups, config)
    }

    /// Fails if the file changed since it was read; returns the file a symlink points to.
    pub fn unchanged(&self) -> Result<PathBuf, String> {
        let path = self.path.canonicalize().map_err(|err| format!("{}: {err}", self.path.display()))?;
        if paths::read(&path)? != self.bytes {
            return Err(format!("{} changed since it was opened here; nothing was written. Reload and edit again.", self.path.display()));
        }
        Ok(path)
    }

    pub(crate) fn write_backing_up_to(&self, backups: &Path, config: &ConfigFile) -> Result<(), String> {
        let path = self.unchanged()?;
        paths::backup(backups, &path, &self.bytes, "conf", BACKUPS)?;
        // a file written with CRLF (Windows editors) keeps them
        let text = config.to_text();
        let text = if self.bytes.windows(2).any(|pair| pair == b"\r\n") { text.replace('\n', "\r\n") } else { text };
        paths::replace(&path, text.as_bytes(), &self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# global defaults
Include conf.d/*.conf

# Production app
Host app app2
    HostName 10.0.0.9
    User=deploy
    # keep the old port
    ForwardAgent no

Host db
  HostName db.lan

# defaults for all
Host *
  ServerAliveInterval 30
";

    fn block(file: &ConfigFile, alias: &str) -> Block {
        file.blocks().into_iter().find(|block| block.host_patterns(file).is_some_and(|patterns| patterns.iter().any(|p| p == alias))).unwrap()
    }

    #[test]
    fn renames_mentions() {
        let file = ConfigFile::parse(
            "Host bastion\n  HostName b.example.com\nHost web1 web2\n  ProxyJump bastion # via\nHost db\n  ProxyJump admin@bastion:2222,web1\n\
             Host bast* !bastion-old\n  User ops\nMatch originalhost BASTION exec \"true\"\n  Port 22\nMatch host=bastion\n  Port 23\nHost legacy\n  ProxyCommand ssh -W %h:%p ops@bastion\n",
        );
        let own = 0..2;
        let found = mentions(&file, own.clone(), "bastion", "jump", false);
        let summary: Vec<(usize, &str, bool)> = found.iter().map(|m| (m.line, m.keyword.as_str(), m.rewritten)).collect();
        assert_eq!(summary, [(3, "ProxyJump", true), (5, "ProxyJump", true), (6, "Host", false), (8, "Match", true), (13, "ProxyCommand", false)]);
        let renamed = rename_mentions(&file, own.clone(), "bastion", "jump", false).to_text();
        assert!(renamed.starts_with("Host bastion\n"), "the own block is the form's");
        assert!(renamed.contains("  ProxyJump jump # via\n") && renamed.contains("ProxyJump admin@jump:2222,web1\n"));
        assert!(renamed.contains("Host bast* !bastion-old\n") && renamed.contains("Match originalhost jump exec true\n"));
        assert!(renamed.contains("Match host=bastion\n"), "Match host compares the HostName here");
        let by_host = rename_mentions(&file, own.clone(), "bastion", "jump", true).to_text();
        assert!(by_host.contains("Match host=jump\n"));
        // deleting: the exact mentions only
        let lines: Vec<usize> = mentions(&file, own, "bastion", "bastion", false).iter().map(|m| m.line).collect();
        assert_eq!(lines, [3, 5, 8, 13]);
    }

    #[test]
    fn reads_a_host() {
        let file = ConfigFile::parse(SAMPLE);
        let edit = HostEdit::read(&file, &block(&file, "app"), "app");
        assert_eq!(edit.description, "Production app");
        assert_eq!((edit.host_name.as_str(), edit.user.as_str(), edit.port.as_str()), ("10.0.0.9", "deploy", ""));
        assert_eq!(edit.other, "# keep the old port\nForwardAgent no");
    }

    #[test]
    fn unchanged_saves_identically() {
        let file = ConfigFile::parse(SAMPLE);
        let block = block(&file, "app");
        let edit = HostEdit::read(&file, &block, "app");
        let (saved, header) = save_host(&file, Some(&block), &edit, &edit);
        assert_eq!(saved.to_text(), SAMPLE);
        assert_eq!(header, 4);
    }

    #[test]
    fn patches_only_what_changed() {
        let file = ConfigFile::parse(SAMPLE);
        let block = block(&file, "app");
        let original = HostEdit::read(&file, &block, "app");
        let edit = HostEdit { alias: "web".into(), user: "root".into(), port: "2222".into(), auth: AuthChoice::KeyOnly, ..original.clone() };
        let (saved, _) = save_host(&file, Some(&block), &original, &edit);
        let expected = SAMPLE.replace(
            "Host app app2\n    HostName 10.0.0.9\n    User=deploy\n",
            "Host web app2\n    HostName 10.0.0.9\n    User root\n    Port 2222\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n",
        );
        assert_eq!(saved.to_text(), expected);
    }

    #[test]
    fn edits_other_lines_and_description() {
        let file = ConfigFile::parse(SAMPLE);
        let block = block(&file, "db");
        let original = HostEdit::read(&file, &block, "db");
        let edit = HostEdit { description: "Database".into(), host_name: String::new(), other: "LocalForward 5432 localhost:5432".into(), ..original.clone() };
        let (saved, header) = save_host(&file, Some(&block), &original, &edit);
        assert!(saved.to_text().contains("\n\n# Database\nHost db\n  LocalForward 5432 localhost:5432\n\n# defaults for all\n"), "{}", saved.to_text());
        assert_eq!(saved.lines()[header].text(), "Host db");
        // other lines stay where they were, before the fields that follow them
        let file = ConfigFile::parse("Host a\n  # note\n  ForwardAgent yes\n  User me\n");
        let a = super::tests::block(&file, "a");
        let original = HostEdit::read(&file, &a, "a");
        let edit = HostEdit { other: "# note\nForwardAgent no".into(), ..original.clone() };
        let (saved, _) = save_host(&file, Some(&a), &original, &edit);
        assert_eq!(saved.to_text(), "Host a\n  # note\n  ForwardAgent no\n  User me\n");
    }

    #[test]
    fn adds_new_hosts_before_trailing_rules() {
        let file = ConfigFile::parse(SAMPLE);
        let edit = HostEdit { alias: "new".into(), description: "Fresh".into(), host_name: "new.example.com".into(), user: "a b".into(), ..HostEdit::default() };
        let (saved, header) = save_host(&file, None, &HostEdit::default(), &edit);
        assert!(
            saved.to_text().contains("  HostName db.lan\n\n# Fresh\nHost new\n  HostName new.example.com\n  User \"a b\"\n\n# defaults for all\nHost *\n"),
            "{}",
            saved.to_text()
        );
        assert_eq!(saved.lines()[header].text(), "Host new");
        // before an earlier rule that applies to the new host
        let file = ConfigFile::parse("Host a\n\nHost *.lan\n  User admin\n\nHost b\n");
        let (saved, _) = save_host(&file, None, &HostEdit::default(), &HostEdit { alias: "c.lan".into(), user: "me".into(), ..HostEdit::default() });
        assert_eq!(saved.to_text(), "Host a\n\nHost c.lan\n  User me\n\nHost *.lan\n  User admin\n\nHost b\n");
        // a Match for other hosts does not count
        let file = ConfigFile::parse("Match host app exec true\n  User x\n\nHost a\n\nMatch host c.lan,d\n  User y\n");
        let (saved, _) = save_host(&file, None, &HostEdit::default(), &HostEdit { alias: "c.lan".into(), ..HostEdit::default() });
        assert_eq!(saved.to_text(), "Match host app exec true\n  User x\n\nHost a\n\nHost c.lan\n\nMatch host c.lan,d\n  User y\n");
        // without hosts or rules: at the end
        let (empty, header) = save_host(&ConfigFile::parse(""), None, &HostEdit::default(), &HostEdit { alias: "x".into(), ..HostEdit::default() });
        assert_eq!((empty.to_text().as_str(), header), ("Host x\n", 0));
    }

    #[test]
    fn removes_hosts() {
        let file = ConfigFile::parse(SAMPLE);
        let removed = remove_host(&file, &block(&file, "db"), "db");
        assert_eq!(removed.to_text(), SAMPLE.replace("Host db\n  HostName db.lan\n\n", ""));
        // a shared block loses only the pattern
        let removed = remove_host(&file, &block(&file, "app2"), "app2");
        assert_eq!(removed.to_text(), SAMPLE.replace("Host app app2\n", "Host app\n"));
        // a block naming the host twice goes
        let file = ConfigFile::parse("Host a a\n  User x\n");
        assert_eq!(remove_host(&file, &block(&file, "a"), "a").to_text(), "");
    }

    #[test]
    fn splits_shared_blocks() {
        let file = ConfigFile::parse(SAMPLE);
        let shared = block(&file, "app");
        let original = HostEdit::read(&file, &shared, "app");
        let edit = HostEdit { user: "root".into(), ..original.clone() };
        let (saved, header) = split_host(&file, &shared, &original, &edit).unwrap();
        assert_eq!(
            saved.to_text(),
            SAMPLE.replace(
                "# Production app\nHost app app2\n",
                "# Production app\nHost app\n    HostName 10.0.0.9\n    User root\n    # keep the old port\n    ForwardAgent no\n\n# Production app\nHost app2\n"
            )
        );
        assert_eq!(saved.lines()[header].text(), "Host app");
        // the patterns staying behind must not match the host
        let file = ConfigFile::parse("Host app *.lan\n  User x\n");
        let shared = block(&file, "app");
        let original = HostEdit::read(&file, &shared, "app");
        let edit = HostEdit { alias: "app.lan".into(), ..original.clone() };
        assert!(split_host(&file, &shared, &original, &edit).is_err());
        assert!(split_host(&file, &shared, &original, &original).is_ok());
        // a line excluding the host does not apply to it in the first place
        let file = ConfigFile::parse("Host a b !a\n  User restricted\n");
        let shared = block(&file, "a");
        let original = HostEdit::read(&file, &shared, "a");
        assert!(split_host(&file, &shared, &original, &original).is_err());
        // a comment on the Host line stays on both
        let file = ConfigFile::parse("Host a b # shared\n  User x\n");
        let shared = block(&file, "a");
        let original = HostEdit::read(&file, &shared, "a");
        assert_eq!(split_host(&file, &shared, &original, &original).unwrap().0.to_text(), "Host a # shared\n  User x\n\nHost b # shared\n  User x\n");
    }

    #[test]
    fn edits_rules_as_text() {
        let file = ConfigFile::parse(SAMPLE);
        let rule = file.blocks().into_iter().find(|block| block.matches_all(&file)).unwrap();
        let original = BlockEdit::read(&file, Some(&rule));
        assert_eq!(original, BlockEdit { description: "defaults for all".into(), header: "Host *".into(), body: "ServerAliveInterval 30".into() });
        let unchanged = save_block(&file, Some(&rule), &original, &original).0;
        assert_eq!(unchanged.to_text(), SAMPLE);
        let edit = BlockEdit { header: "Host * !db".into(), body: "ServerAliveInterval 30\nUser me".into(), ..original.clone() };
        let (saved, at) = save_block(&file, Some(&rule), &original, &edit);
        assert_eq!(saved.to_text(), SAMPLE.replace("Host *\n  ServerAliveInterval 30\n", "Host * !db\n  ServerAliveInterval 30\n  User me\n"));
        assert_eq!(saved.lines()[at].text(), "Host * !db");
        // the lines before the first block
        let top = BlockEdit::read(&file, None);
        assert_eq!(top.body, "# global defaults\nInclude conf.d/*.conf");
        let (saved, _) = save_block(&file, None, &top, &BlockEdit { body: "Include conf.d/*.conf\nUser me".into(), ..top.clone() });
        assert!(saved.to_text().starts_with("Include conf.d/*.conf\nUser me\n\n# Production app\n"), "{}", saved.to_text());
        assert_eq!(remove_block(&file, &rule).to_text(), SAMPLE.replace("\n# defaults for all\nHost *\n  ServerAliveInterval 30\n", ""));
    }

    #[test]
    fn adds_rules_at_the_end() {
        let file = ConfigFile::parse("Host a\n  User x\n\n");
        let edit = BlockEdit { description: "office".into(), header: "Match host *.lan".into(), body: "User admin\n\nPort 2200".into() };
        let (added, at) = add_block(&file, &edit);
        assert_eq!(added.to_text(), "Host a\n  User x\n\n# office\nMatch host *.lan\n  User admin\n\n  Port 2200\n");
        assert_eq!(added.lines()[at].text(), "Match host *.lan");
        assert_eq!(add_block(&ConfigFile::parse(""), &BlockEdit { header: "Host *".into(), ..BlockEdit::default() }).0.to_text(), "Host *\n");
    }

    #[test]
    fn moves_hosts_with_their_lines() {
        let file = ConfigFile::parse(SAMPLE);
        let block = block(&file, "app2");
        let original = HostEdit::read(&file, &block, "app2");
        let edit = HostEdit { port: "2222".into(), ..original.clone() };
        let (source, target, header) = move_host(&file, &block, &original, &edit, &ConfigFile::parse("Host other\n")).unwrap();
        assert_eq!(source.to_text(), SAMPLE.replace("Host app app2\n", "Host app\n"));
        assert_eq!(
            target.to_text(),
            "Host other\n\n# Production app\nHost app2\n    HostName 10.0.0.9\n    User=deploy\n    Port 2222\n    # keep the old port\n    ForwardAgent no\n"
        );
        assert_eq!(target.lines()[header].text(), "Host app2");
    }

    #[test]
    fn finds_problems() {
        let file = ConfigFile::parse(
            "Hostname x\nPort 70000\nUseKeychain yes\nFrobnicate 1\nIgnoreUnknown Frob*\nFrobnicate 2\nMatch hots x\nMatch exec\nUser\n\
             Port 22 # comment\nPort 22 23\nUser 'a b\nMatch final all\nMatch all host x\nSendEnv A B\n",
        );
        let found: Vec<(usize, bool)> = check(&file).iter().map(|problem| (problem.line, problem.fatal)).collect();
        assert_eq!(found, [(1, true), (3, true), (6, true), (7, true), (8, true), (10, true), (11, true), (13, true)]);
        // a problem the file had already is not new, wherever it moved
        let before = ConfigFile::parse("Port 0\nHost a\n");
        let after = ConfigFile::parse("Host b\nHost a\nPort 0\nUser x y\n");
        assert_eq!(new_problems(&before, &after).iter().map(|problem| problem.line).collect::<Vec<_>>(), [3]);
    }

    #[test]
    fn accepts_recent_openssh_options() {
        let config = ConfigFile::parse("Host test\n  EnableEscapeCommandline yes\n  TCPKeepAlive all\n");
        assert!(check(&config).is_empty());
    }

    /// `check` refuses what ssh refuses, and nothing ssh accepts, tested against ssh itself where
    /// it is installed. The line sits in a block for another host: ssh checks it all the same.
    #[test]
    fn agrees_with_ssh_on_values() {
        let Some(version) = crate::openssh_version() else { return };
        let mut lines: Vec<String> = [
            "Port 22", "Port 0", "Port 70000", "ProxyJump bastion", "ProxyJump ops@bastion:2222,b", "ProxyJump ssh://u@[fe80::1]:22",
            "ProxyJump none", "ProxyJump bastion:abc", "ProxyJump user@", "ProxyJump a,,b", "ProxyJump :22", "ServerAliveInterval 30",
            "ServerAliveInterval 1h30m", "ServerAliveInterval 5x", "ConnectTimeout 10s", "ConnectTimeout abc", "ServerAliveCountMax 3",
            "ServerAliveCountMax x", "ControlPersist yes", "ControlPersist 10m", "ControlPersist soon", "LogLevel DEBUG3", "LogLevel loud",
            "AddressFamily inet6", "AddressFamily ipv6", "AddressFamily INET", "StrictHostKeyChecking Yes", "ControlPersist YES",
            "ServerAliveInterval 5S", "ConnectTimeout none", "ProxyJump ssh://u@host:22", "ProxyJump ssh://[fe80::1]:22", "ProxyJump [fe80::1]",
            "ProxyJump a@b@c", "ProxyJump host:0", "Port 65535", "Compression true", "Compression NO", "ControlPersist No", "ControlPersist true",
            "ProxyJump [b]junk", "ProxyJump [b]:22", "ProxyJump [b]", "Port 22 # note", "Port 22#x", "User 'a", "User \"a b\"", "User a\\ b",
            "HostName x y", "IdentityFile a b", "SendEnv A B", "LocalForward 1 h:2", "LocalForward 1 h:2 3", "RekeyLimit 1G 1h",
            "Match all", "Match all final", "Match final all", "Match canonical all", "Match all host x", "Match host x all",
            "Match host x user y all", "Match all # note", "Frobnicate 1", "IgnoreUnknown Frob*\n  Frobnicate 1", "Host a # note", "Port ssh",
        ]
        .iter()
        .map(|line| line.to_string())
        .collect();
        for key in FLAGS {
            lines.extend([format!("{key} yes"), format!("{key} False"), format!("{key} maybe"), format!("{key} yes no")]);
        }
        for (key, words) in CHOICES {
            lines.extend(words.iter().map(|word| format!("{key} {word}")));
            lines.extend([format!("{key} bogus"), format!("{key} {} {}", words[0], words[0])]);
        }
        let dir = std::env::temp_dir().join(format!("sshore-values-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config");
        let mut disagree = Vec::new();
        for line in &lines {
            if (version < (9, 2) && line.starts_with("enableescapecommandline ")) || (version < (10, 6) && line == "tcpkeepalive all") {
                continue;
            }
            let text = format!("Host other\n  {line}\nHost x\n  User y\n");
            std::fs::write(&config, &text).unwrap();
            let refused = !std::process::Command::new("ssh").arg("-F").arg(&config).args(["-G", "x"]).output().unwrap().status.success();
            let fatal = check(&ConfigFile::parse(&text)).iter().any(|problem| problem.fatal);
            if refused != fatal {
                disagree.push(format!("{line}: ssh refuses {refused}, check {fatal}"));
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
        assert!(disagree.is_empty(), "{disagree:#?}");
    }

    #[test]
    fn writes_only_over_what_was_read() {
        let dir = std::env::temp_dir().join(format!("sshore-edit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config");
        std::fs::write(&path, "Host a\n").unwrap();
        let backups = dir.join("backups");
        let loaded = Loaded::read(&path).unwrap();
        std::fs::write(&path, "Host a\r\nHost b\r\n").unwrap();
        assert!(loaded.write_backing_up_to(&backups, &ConfigFile::parse("Host c\n")).is_err());
        let loaded = Loaded::read(&path).unwrap();
        loaded.write_backing_up_to(&backups, &ConfigFile::parse("Host c\n")).unwrap();
        // keeps CRLF line endings
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "Host c\r\n");
        let kept: Vec<_> = std::fs::read_dir(&backups).unwrap().flatten().collect();
        assert_eq!(std::fs::read(kept[0].path()).unwrap(), b"Host a\r\nHost b\r\n");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
