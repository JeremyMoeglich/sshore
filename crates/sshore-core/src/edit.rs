//! Changing ssh config files: a host's block through [`HostEdit`], and writing files safely.
//!
//! Edits patch the parsed file: lines whose values did not change stay byte for byte, changed
//! values replace their lines in place, and only new ones are added. A host's other lines
//! (comments, every keyword the editor has no field for) are edited as text.

use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::config::{Block, ConfigFile, Line, LineKind, is_concrete_pattern, is_known_keyword};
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
    /// (`HostEdit::default()` for a new host), `block` where it was in `file`.
    fn block_lines(&self, original: &Self, existing: Option<(&ConfigFile, &Block)>) -> Vec<Line> {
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
                if self.alias == original.alias {
                    out.push(header.clone());
                } else {
                    let (keyword, patterns) = header.directive().expect("a block header is a directive");
                    let patterns: Vec<&str> = patterns.iter().map(|pattern| if *pattern == original.alias { self.alias.as_str() } else { pattern.as_str() }).collect();
                    let indent = indentation(header.text());
                    out.push(Line::parse(&format!("{indent}{keyword} {}", patterns.iter().map(|pattern| quote(pattern)).collect::<Vec<_>>().join(" "))));
                }
            }
            None => out.push(Line::parse(&format!("Host {}", quote(&self.alias)))),
        }
        // body
        let own: &[Line] = existing.map_or(&[], |(file, block)| &file.lines()[own_lines(file, block)]);
        let indent = own.iter().find(|line| line.directive().is_some()).map_or("  ".to_string(), |line| indentation(line.text()).to_string());
        let other_changed = self.other.trim_end() != original.other.trim_end();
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
                None if other_changed => {}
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
        if other_changed {
            let text = self.other.trim_end();
            out.extend(text.lines().map(|line| if line.trim().is_empty() { Line::parse("") } else { Line::parse(&format!("{indent}{}", line.trim())) }));
        }
        out
    }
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

/// `value` as one ssh_config argument: quoted when it has spaces or quotes.
fn quote(value: &str) -> String {
    if !value.is_empty() && !value.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\')) {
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
            let new = edit.block_lines(original, Some((file, block)));
            let header = range.start + new.iter().position(is_header).unwrap_or(0);
            let mut lines = file.lines().to_vec();
            lines.splice(range, new);
            (ConfigFile::from_lines(lines), header)
        }
        None => insert(file, edit.block_lines(&HostEdit::default(), None)),
    }
}

/// `file` without `alias`: its block goes, or, when the block also names other hosts, its
/// pattern.
pub fn remove_host(file: &ConfigFile, block: &Block, alias: &str) -> ConfigFile {
    let mut lines = file.lines().to_vec();
    let patterns = block.host_patterns(file).unwrap_or_default();
    if patterns.len() > 1 {
        let header = &lines[block.header()];
        let (keyword, _) = header.directive().expect("a block header is a directive");
        let rest: Vec<String> = patterns.iter().filter(|pattern| *pattern != alias).map(|pattern| quote(pattern)).collect();
        lines[block.header()] = Line::parse(&format!("{}{keyword} {}", indentation(header.text()), rest.join(" ")));
        return ConfigFile::from_lines(lines);
    }
    let range = host_range(file, block);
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

fn is_blank(line: &Line) -> bool {
    matches!(line.kind(), LineKind::Blank)
}

/// Adds a host's lines before the blocks at the end of `file` that name no host (`Host *`,
/// `Match` rules), so those defaults do not win over the new host's values; else at the end.
fn insert(file: &ConfigFile, new: Vec<Line>) -> (ConfigFile, usize) {
    let blocks = file.blocks();
    let rules_from = blocks
        .iter()
        .rposition(|block| block.host_patterns(file).is_some_and(|patterns| patterns.iter().any(|pattern| is_concrete_pattern(pattern))))
        .map_or(0, |last_host| last_host + 1);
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
    for (index, line) in file.lines().iter().enumerate() {
        let Some((keyword, args)) = line.directive() else { continue };
        let mut problem = |message: String, fatal: bool| problems.push(Problem { line: index, message, fatal });
        let lower = keyword.to_ascii_lowercase();
        if !is_known_keyword(keyword) {
            if !ignored.iter().any(|pattern| crate::effective::pattern_list_match(&lower, pattern)) {
                problem(format!("ssh does not know \"{keyword}\" and then refuses the whole config"), false);
            }
            continue;
        }
        if args.is_empty() && lower != "match" {
            problem(format!("{keyword} needs a value"), true);
            continue;
        }
        match lower.as_str() {
            "ignoreunknown" => ignored.push(args.join(",").to_ascii_lowercase()),
            "port" if !args[0].parse::<u16>().is_ok_and(|port| port > 0) => problem(format!("Port must be a number from 1 to 65535, not \"{}\"", args[0]), true),
            "match" => {
                let mut words = args.iter();
                if args.is_empty() {
                    problem("Match needs criteria, such as \"Match host name\" or \"Match all\"".into(), true);
                }
                while let Some(word) = words.next() {
                    let criterion = word.trim_start_matches('!').split('=').next().unwrap_or_default().to_ascii_lowercase();
                    if !MATCH_CRITERIA.contains(&criterion.as_str()) {
                        problem(format!("Match does not know \"{word}\""), true);
                        break;
                    }
                    if !matches!(criterion.as_str(), "all" | "canonical" | "final") && !word.contains('=') && words.next().is_none() {
                        problem(format!("Match {criterion} needs a value"), true);
                    }
                }
            }
            _ => {}
        }
    }
    problems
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

    fn write_backing_up_to(&self, backups: &Path, config: &ConfigFile) -> Result<(), String> {
        let path = self.path.canonicalize().map_err(|err| format!("{}: {err}", self.path.display()))?;
        if paths::read(&path)? != self.bytes {
            return Err(format!("{} changed since it was opened here; nothing was written. Reload and edit again.", self.path.display()));
        }
        paths::backup(backups, &path, &self.bytes, "conf", BACKUPS)?;
        paths::replace(&path, config.to_text().as_bytes(), &self.bytes)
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
    }

    #[test]
    fn finds_problems() {
        let file = ConfigFile::parse("Hostname x\nPort 70000\nUseKeychain yes\nFrobnicate 1\nIgnoreUnknown Frob*\nFrobnicate 2\nMatch hots x\nMatch exec\nUser\n");
        let found: Vec<(usize, bool)> = check(&file).iter().map(|problem| (problem.line, problem.fatal)).collect();
        assert_eq!(found, [(1, true), (3, false), (6, true), (7, true), (8, true)]);
    }

    #[test]
    fn writes_only_over_what_was_read() {
        let dir = std::env::temp_dir().join(format!("sshore-edit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config");
        std::fs::write(&path, "Host a\r\n").unwrap();
        let backups = dir.join("backups");
        let loaded = Loaded::read(&path).unwrap();
        std::fs::write(&path, "Host a\r\nHost b\r\n").unwrap();
        assert!(loaded.write_backing_up_to(&backups, &ConfigFile::parse("Host c\n")).is_err());
        let loaded = Loaded::read(&path).unwrap();
        loaded.write_backing_up_to(&backups, &ConfigFile::parse("Host c\n")).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "Host c\n");
        let kept: Vec<_> = std::fs::read_dir(&backups).unwrap().flatten().collect();
        assert_eq!(std::fs::read(kept[0].path()).unwrap(), b"Host a\r\nHost b\r\n");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
