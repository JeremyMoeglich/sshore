//! What ssh will use for a connection, read from its config files the way ssh reads them,
//! without running ssh.
//!
//! ssh reads `~/.ssh/config` and then the system config, following `Include`s where they stand,
//! and applies the `Host` and `Match` blocks that match the destination. The first value found
//! for a keyword wins; a few keywords (`IdentityFile`, forwards, ...) collect every value.
//!
//! `Match` criteria that depend only on the destination and the configuration (`host`, `user`,
//! `tagged`, ...) are decided here as ssh decides them. Those that depend on the moment of
//! connecting are never evaluated: `exec` would run a command, `localnetwork` depends on the
//! network, `canonical` on DNS, `version` on the ssh binary. Their blocks count as not matching,
//! and what they would set is kept as an [`Alternative`] with its condition, to be shown.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::config::ConfigFile;
use crate::paths;

/// ssh's own limit for nested `Include`s.
const MAX_INCLUDE_DEPTH: usize = 16;

/// Keywords whose values add up instead of the first one winning.
const ACCUMULATING: &[&str] =
    &["identityfile", "certificatefile", "localforward", "remoteforward", "dynamicforward", "sendenv"];

/// Old keyword names ssh still accepts, and their current names.
const ALIASES: &[(&str, &str)] = &[
    ("challengeresponseauthentication", "kbdinteractiveauthentication"),
    ("pubkeyacceptedkeytypes", "pubkeyacceptedalgorithms"),
    ("hostbasedkeytypes", "hostbasedacceptedalgorithms"),
    ("hostbasedacceptedkeytypes", "hostbasedacceptedalgorithms"),
];

/// Identity files ssh tries when none is configured.
const DEFAULT_IDENTITY_FILES: &[&str] = &[
    "~/.ssh/id_rsa",
    "~/.ssh/id_ecdsa",
    "~/.ssh/id_ecdsa_sk",
    "~/.ssh/id_ed25519",
    "~/.ssh/id_ed25519_sk",
    "~/.ssh/id_mldsa44_ed25519",
];

/// Where a value comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A config file line, counted from 1.
    Line { file: PathBuf, line: usize },
    /// The destination: the user or port given with a jump host.
    Destination,
    /// Not configured: ssh's built-in default. Never a [`Value`]'s source; for showing values
    /// such as [`Effective::port`] that fall back to one.
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// The keyword in lowercase under its current name.
    pub key: String,
    /// The keyword as written.
    pub keyword: String,
    pub args: Vec<String>,
    pub source: Source,
}

impl Value {
    pub fn text(&self) -> String {
        self.args.join(" ")
    }

    fn first(&self) -> &str {
        self.args.first().map_or("", String::as_str)
    }
}

/// A value that applies only if `condition` holds when connecting, e.g. `"on-vpn" succeeds`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alternative {
    pub value: Value,
    pub condition: String,
}

/// A part of a config file that applied to the destination: a block, or the lines before the
/// file's first block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub file: PathBuf,
    /// The block's header line, counted from 1; 0 for the lines before the first block.
    pub line: usize,
    /// The line after the section's last, counted from 1.
    pub end: usize,
    /// The header as written, e.g. `Host web1 web2`; `None` before the first block.
    pub header: Option<String>,
    /// It applies only if this holds when connecting.
    pub condition: Option<String>,
}

impl Section {
    /// Whether `source` is a line of this section.
    pub fn contains(&self, source: &Source) -> bool {
        matches!(source, Source::Line { file, line } if *file == self.file && (self.line..self.end).contains(line))
    }
}

/// The host to connect to, and the user and port given with it (a jump host spec's
/// `user@host:port`), which win over the config.
#[derive(Debug, Clone, Copy, Default)]
pub struct Destination<'a> {
    pub host: &'a str,
    pub user: Option<&'a str>,
    pub port: Option<&'a str>,
}

impl<'a> Destination<'a> {
    pub fn host(host: &'a str) -> Self {
        Self { host, user: None, port: None }
    }
}

/// The config files ssh reads.
#[derive(Debug, Clone, Default)]
pub struct Files {
    pub user: Option<PathBuf>,
    pub system: Option<PathBuf>,
    /// Texts read in place of the files at these paths: edits not saved yet.
    pub overlay: Vec<(PathBuf, String)>,
}

impl Files {
    /// `~/.ssh/config` and the platform's system config.
    pub fn standard() -> Self {
        Self { user: user_config(), system: system_config(), overlay: Vec::new() }
    }

    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        match self.overlay.iter().find(|(overlaid, _)| overlaid == path) {
            Some((_, text)) => Ok(text.as_bytes().to_vec()),
            None => std::fs::read(path),
        }
    }

    fn exists(&self, path: &Path) -> bool {
        self.overlay.iter().any(|(overlaid, _)| overlaid == path) || path.exists()
    }
}

pub fn user_config() -> Option<PathBuf> {
    paths::home_dir().map(|home| home.join(".ssh").join("config"))
}

fn system_config() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("PROGRAMDATA").map(|data| PathBuf::from(data).join("ssh").join("ssh_config"))
    } else {
        Some(PathBuf::from("/etc/ssh/ssh_config"))
    }
}

/// The configuration ssh will use for one destination.
#[derive(Debug, Clone)]
pub struct Effective {
    original: String,
    values: Vec<Value>,
    alternatives: Vec<Alternative>,
    /// Values that applied but came after one that had decided the setting already.
    shadowed: Vec<Value>,
    sections: Vec<Section>,
    errors: Vec<String>,
}

/// Evaluates the configuration for `destination` from `files`.
pub fn evaluate(destination: Destination, files: &Files) -> Effective {
    let mut walk = Walk {
        pass: Pass::First,
        host: destination.host.to_string(),
        effective: Effective {
            original: destination.host.to_string(),
            values: Vec::new(),
            alternatives: Vec::new(),
            shadowed: Vec::new(),
            sections: Vec::new(),
            errors: Vec::new(),
        },
        want_final: false,
    };
    for (key, keyword, value) in [("user", "User", destination.user), ("port", "Port", destination.port)] {
        if let Some(value) = value {
            walk.effective.values.push(Value { key: key.into(), keyword: keyword.into(), args: vec![value.into()], source: Source::Destination });
        }
    }
    walk.read_all(files, &[]);
    // ssh reads everything again when asked to (`Match final`) or after canonicalising the
    // host name, which depends on DNS; values found then only fill what is still unset, and
    // `Host` now matches the host name
    let canonicalize = walk.effective.get("canonicalizehostname").is_some_and(|value| matches!(value.first(), "yes" | "always"));
    if walk.want_final || canonicalize {
        let condition = if walk.want_final { Vec::new() } else { vec!["the host name is canonicalized".to_string()] };
        walk.pass = Pass::Final;
        walk.host = walk.effective.host_name().to_lowercase();
        walk.read_all(files, &condition);
    }
    walk.effective
}

impl Effective {
    /// Values in the order ssh found them.
    pub fn values(&self) -> &[Value] {
        &self.values
    }

    /// Values that apply only under a condition, in reading order.
    pub fn alternatives(&self) -> &[Alternative] {
        &self.alternatives
    }

    /// Files that could not be read, as user-facing messages.
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// Values that applied but lost to an earlier one for the same setting, in reading order.
    pub fn shadowed(&self) -> &[Value] {
        &self.shadowed
    }

    /// The value that decided `value`'s setting instead of it; none for settings that add up.
    pub fn winner(&self, value: &Value) -> Option<&Value> {
        if ACCUMULATING.contains(&value.key.as_str()) {
            return None;
        }
        self.values.iter().find(|winner| slot(&winner.key) == slot(&value.key))
    }

    /// The parts of the config that applied, conditionally or not, in reading order.
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// The value of `key` (lowercase).
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.values.iter().find(|value| value.key == key)
    }

    /// Every value of an accumulating `key`.
    pub fn all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Value> {
        self.values.iter().filter(move |value| value.key == key)
    }

    pub fn alternatives_for<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Alternative> {
        self.alternatives.iter().filter(move |alternative| alternative.value.key == key)
    }

    /// The name ssh connects to: `HostName` with `%h` replaced, else the destination.
    pub fn host_name(&self) -> String {
        self.get("hostname").map_or_else(|| self.original.clone(), |value| self.expand(value))
    }

    /// The remote user: `User`, else the local user.
    pub fn user(&self) -> String {
        self.get("user").map_or_else(|| local_user().to_string(), |value| self.expand(value))
    }

    pub fn port(&self) -> String {
        self.get("port").map_or_else(|| "22".to_string(), |value| value.first().to_string())
    }

    /// The jump host specs of `ProxyJump`, in order; none for `ProxyJump none` or a
    /// `ProxyCommand`.
    pub fn jumps(&self) -> Vec<String> {
        self.get("proxyjump").map(|value| jump_specs(value.first())).unwrap_or_default()
    }

    /// The identity files ssh tries, with `~`, tokens and variables expanded: the configured
    /// ones, else ssh's defaults. Whether they exist is not checked.
    pub fn identity_files(&self) -> Vec<PathBuf> {
        let configured: Vec<String> = self.all("identityfile").filter(|value| value.first() != "none").map(|value| self.expand(value)).collect();
        let files = if configured.is_empty() && self.get("identityfile").is_none() {
            DEFAULT_IDENTITY_FILES.iter().map(|file| expand_path(file, &self.tokens())).collect()
        } else {
            configured
        };
        files.into_iter().map(PathBuf::from).collect()
    }

    /// `value` as ssh uses it: tokens (`%h`, `%r`, ...), `${VAR}` and `~` replaced where ssh
    /// replaces them for its keyword.
    pub fn expand(&self, value: &Value) -> String {
        let tokens = self.tokens();
        match value.key.as_str() {
            "hostname" => expand_tokens(value.first(), &|token| match token {
                'h' => Some(self.original.clone()),
                _ => None,
            }),
            "user" => expand_env(&expand_tokens(value.first(), &|token| match token {
                'r' => None,
                token => tokens(token),
            })),
            "identityfile" | "certificatefile" | "identityagent" | "controlpath" | "userknownhostsfile" | "revokedhostkeys" => {
                expand_path(value.first(), &tokens)
            }
            _ => value.text(),
        }
    }

    fn tokens(&self) -> impl Fn(char) -> Option<String> + '_ {
        move |token| match token {
            'h' => Some(self.host_name()),
            'n' => Some(self.original.clone()),
            'p' => Some(self.port()),
            'r' => Some(self.user()),
            'u' => Some(local_user().to_string()),
            'd' => paths::home_dir().map(|home| home.display().to_string()),
            #[cfg(unix)]
            // SAFETY: getuid cannot fail.
            'i' => Some(unsafe { libc::getuid() }.to_string()),
            _ => None,
        }
    }
}

/// The specs of a `ProxyJump` value: comma separated, `none` for none.
pub fn jump_specs(value: &str) -> Vec<String> {
    if value.eq_ignore_ascii_case("none") {
        return Vec::new();
    }
    value.split(',').filter(|spec| !spec.is_empty()).map(str::to_string).collect()
}

/// How ssh will authenticate, from the effective configuration. The server decides in the end;
/// this is what the client is willing to try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// Keys first, then a password if the server offers that (ssh's default).
    KeyThenPassword,
    KeyOnly,
    PasswordOnly,
    /// Neither keys nor passwords, e.g. only GSSAPI.
    Other,
}

impl Auth {
    pub fn of(effective: &Effective) -> Self {
        let value = |key: &str| effective.get(key).map(|value| value.first().to_ascii_lowercase());
        let preferred: Option<Vec<String>> = value("preferredauthentications").map(|list| list.split(',').map(str::to_string).collect());
        let allowed = |method: &str, key: &str| {
            !matches!(value(key).as_deref(), Some("no" | "false")) && preferred.as_ref().is_none_or(|list| list.iter().any(|m| m == method))
        };
        let key = allowed("publickey", "pubkeyauthentication");
        let password = allowed("password", "passwordauthentication") || allowed("keyboard-interactive", "kbdinteractiveauthentication");
        match (key, password) {
            (true, true) => Self::KeyThenPassword,
            (true, false) => Self::KeyOnly,
            (false, true) => Self::PasswordOnly,
            (false, false) => Self::Other,
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::KeyThenPassword => "Key, then password",
            Self::KeyOnly => "Key only",
            Self::PasswordOnly => "Password",
            Self::Other => "Neither key nor password",
        }
    }

    pub fn uses_password(self) -> bool {
        matches!(self, Self::KeyThenPassword | Self::PasswordOnly)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    First,
    /// After `Match final` asked for it, or after canonicalising the host name.
    Final,
}

/// Whether the current block applies.
enum Applies {
    Yes,
    No,
    /// Only under these conditions, which are not evaluated.
    If(Vec<String>),
}

struct Walk {
    pass: Pass,
    /// What `Host` patterns are matched against.
    host: String,
    effective: Effective,
    /// A `Match final` asked for a second reading.
    want_final: bool,
}

impl Walk {
    fn read_all(&mut self, files: &Files, conditions: &[String]) {
        for path in [&files.user, &files.system].into_iter().flatten() {
            let base = path.parent().unwrap_or(Path::new("")).to_path_buf();
            if files.exists(path) {
                self.read_file(files, path, &base, 0, conditions);
            }
        }
    }

    /// Reads `path` with `conditions` holding for all of it. Relative includes resolve against
    /// `base`, the directory of the top config file.
    fn read_file(&mut self, files: &Files, path: &Path, base: &Path, depth: usize, conditions: &[String]) {
        let config = match files.read(path).map(String::from_utf8) {
            Ok(Ok(text)) => ConfigFile::parse(&text),
            Ok(Err(_)) => return self.error(format!("{}: not valid UTF-8", path.display())),
            Err(err) => return self.error(format!("{}: {err}", path.display())),
        };
        let mut applies = Applies::Yes;
        let headers: Vec<usize> = config.blocks().iter().map(|block| block.header() + 1).collect();
        let end_after = |line: usize| headers.iter().copied().find(|&header| header > line).unwrap_or(config.lines().len() + 1);
        self.section(Section { file: path.to_path_buf(), line: 0, end: end_after(0), header: None, condition: join(conditions) });
        for (index, line) in config.lines().iter().enumerate() {
            let Some((keyword, args)) = line.directive() else { continue };
            let key = keyword.to_ascii_lowercase();
            if key == "host" || key == "match" {
                applies = if key == "host" { self.host_matches(args) } else { self.match_applies(args) };
                let condition = match &applies {
                    Applies::No => continue,
                    Applies::Yes => join(conditions),
                    Applies::If(more) => join(&[conditions, more.as_slice()].concat()),
                };
                let header = Some(line.text().trim().to_string());
                self.section(Section { file: path.to_path_buf(), line: index + 1, end: end_after(index + 1), header, condition });
                continue;
            }
            if key == "include" && matches!(applies, Applies::No) {
                if depth >= MAX_INCLUDE_DEPTH {
                    self.error(format!("{}: includes nested too deeply", path.display()));
                    continue;
                }
                for included in include_paths(args, base) {
                    self.scan(files, &included, base, depth + 1);
                }
                continue;
            }
            let conditions: Vec<String> = match &applies {
                Applies::No => continue,
                Applies::Yes => conditions.to_vec(),
                Applies::If(more) => conditions.iter().chain(more).cloned().collect(),
            };
            if key == "include" {
                if depth >= MAX_INCLUDE_DEPTH {
                    self.error(format!("{}: includes nested too deeply", path.display()));
                    continue;
                }
                // the included file's blocks end with it; this block applies again after it
                for included in include_paths(args, base) {
                    self.read_file(files, &included, base, depth + 1, &conditions);
                }
                continue;
            }
            let source = Source::Line { file: path.to_path_buf(), line: index + 1 };
            self.set(key, keyword, args, source, &conditions);
        }
    }

    fn set(&mut self, key: String, keyword: &str, args: &[String], source: Source, conditions: &[String]) {
        let key = ALIASES.iter().find(|(old, _)| *old == key).map_or(key, |(_, new)| new.to_string());
        // the host name is fixed after the first reading
        if self.pass == Pass::Final && key == "hostname" {
            return;
        }
        let accumulates = ACCUMULATING.contains(&key.as_str());
        let value = Value { key, keyword: keyword.to_string(), args: args.to_vec(), source };
        if !accumulates && self.effective.values.iter().any(|decided| slot(&decided.key) == slot(&value.key)) {
            // the second reading meets the values of the first again
            let known = self.effective.values.iter().chain(&self.effective.shadowed).any(|known| known.source == value.source);
            if !known {
                self.effective.shadowed.push(value);
            }
            return;
        }
        if conditions.is_empty() && value.key == "sendenv" && self.effective.values.iter().all(|known| known.source != value.source) {
            self.remove_sent(&value);
        }
        if conditions.is_empty() {
            self.effective.values.push(value);
        } else {
            let alternative = Alternative { value, condition: conditions.join(" and ") };
            if !self.effective.alternatives.contains(&alternative) {
                self.effective.alternatives.push(alternative);
            }
        }
    }

    /// `SendEnv -pattern` takes the names it matches out of the earlier `SendEnv`s; one left
    /// without names no longer counts.
    fn remove_sent(&mut self, value: &Value) {
        let removed: Vec<&str> = value.args.iter().filter_map(|arg| arg.strip_prefix('-')).collect();
        if removed.is_empty() {
            return;
        }
        for earlier in self.effective.values.iter_mut().filter(|earlier| earlier.key == "sendenv") {
            earlier.args.retain(|name| name.starts_with('-') || !removed.iter().any(|pattern| glob_match(name, pattern)));
        }
        let (emptied, kept): (Vec<Value>, Vec<Value>) = std::mem::take(&mut self.effective.values).into_iter().partition(|earlier| earlier.args.is_empty());
        self.effective.values = kept;
        self.effective.shadowed.extend(emptied);
    }

    /// Records a section once: the second reading meets it again. A file read again
    /// unconditionally (included twice) no longer depends on the first reading's condition.
    fn section(&mut self, section: Section) {
        match self.effective.sections.iter_mut().find(|known| known.file == section.file && known.line == section.line) {
            Some(known) if section.condition.is_none() => known.condition = None,
            Some(_) => {}
            None => self.effective.sections.push(section),
        }
    }

    /// ssh parses files included in blocks that do not apply as well: a `Match final` there still
    /// asks for the second reading, and nesting too deep still fails.
    fn scan(&mut self, files: &Files, path: &Path, base: &Path, depth: usize) {
        let Ok(Ok(text)) = files.read(path).map(String::from_utf8) else { return };
        for line in ConfigFile::parse(&text).lines() {
            let Some((keyword, args)) = line.directive() else { continue };
            if keyword.eq_ignore_ascii_case("match") {
                self.want_final |= args.iter().any(|arg| arg.eq_ignore_ascii_case("final"));
            } else if keyword.eq_ignore_ascii_case("include") {
                if depth >= MAX_INCLUDE_DEPTH {
                    self.error(format!("{}: includes nested too deeply", path.display()));
                    continue;
                }
                for included in include_paths(args, base) {
                    self.scan(files, &included, base, depth + 1);
                }
            }
        }
    }

    fn error(&mut self, message: String) {
        if !self.effective.errors.contains(&message) {
            self.effective.errors.push(message);
        }
    }

    fn host_matches(&self, patterns: &[String]) -> Applies {
        if host_matches(&self.host, patterns) { Applies::Yes } else { Applies::No }
    }

    /// `Match`: every criterion holds.
    fn match_applies(&mut self, args: &[String]) -> Applies {
        let mut holds = true;
        let mut conditions = Vec::new();
        let mut args = args.iter();
        while let Some(word) = args.next() {
            let (negated, word) = match word.strip_prefix('!') {
                Some(word) => (true, word),
                None => (false, word.as_str()),
            };
            let (criterion, inline) = match word.split_once('=') {
                Some((criterion, arg)) => (criterion.to_ascii_lowercase(), Some(arg)),
                None => (word.to_ascii_lowercase(), None),
            };
            let decided = match criterion.as_str() {
                "all" => Some(true),
                "canonical" => Some(self.pass == Pass::Final),
                "final" => {
                    self.want_final |= !negated;
                    Some(self.pass == Pass::Final)
                }
                _ => {
                    // ssh refuses a criterion without its argument, or one it does not know
                    let Some(arg) = inline.or_else(|| args.next().map(String::as_str)) else { return Applies::No };
                    match criterion.as_str() {
                        "exec" => {
                            conditions.push(format!("\"{arg}\" {}", if negated { "fails" } else { "succeeds" }));
                            None
                        }
                        "localnetwork" => {
                            conditions.push(format!("{} network {arg}", if negated { "not on" } else { "on" }));
                            None
                        }
                        "version" => {
                            conditions.push(format!("ssh's version {} {arg}", if negated { "is not" } else { "is" }));
                            None
                        }
                        "host" => Some(list_match(&self.match_host(), arg, true)),
                        "originalhost" => Some(list_match(&self.effective.original, arg, true)),
                        "user" => Some(list_match(&self.effective.user(), arg, false)),
                        "localuser" => Some(list_match(local_user(), arg, false)),
                        "tagged" => Some(list_match(self.effective.get("tag").map_or("", Value::first), arg, false)),
                        // sshore always opens a shell, without a command
                        "command" => Some(list_match("", arg, false)),
                        "sessiontype" => Some(list_match("shell", arg, false)),
                        _ => return Applies::No,
                    }
                }
            };
            if let Some(matched) = decided {
                holds &= matched != negated;
            }
        }
        match (holds, conditions.is_empty()) {
            (false, _) => Applies::No,
            (true, true) => Applies::Yes,
            (true, false) => Applies::If(conditions),
        }
    }

    /// What `Match host` compares: the host name found so far, else the host as typed.
    fn match_host(&self) -> String {
        match self.effective.get("hostname") {
            Some(_) => self.effective.host_name(),
            None => self.host.clone(),
        }
    }
}

/// `ProxyJump` and `ProxyCommand` exclude each other: the first one found wins.
fn join(conditions: &[String]) -> Option<String> {
    (!conditions.is_empty()).then(|| conditions.join(" and "))
}

fn slot(key: &str) -> &str {
    match key {
        "proxyjump" => "proxycommand",
        key => key,
    }
}

/// `Host` patterns: any matches `host` as typed (case-sensitive) and no negated one does.
pub fn host_matches(host: &str, patterns: &[String]) -> bool {
    let mut matched = false;
    for pattern in patterns {
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(pattern) => (true, pattern),
            None => (false, pattern.as_str()),
        };
        if glob_match(host, pattern) {
            if negated {
                return false;
            }
            matched = true;
        }
    }
    matched
}

/// A comma separated pattern list: some pattern matches and no negated one does. ssh compares
/// host names against lowercased patterns.
fn list_match(subject: &str, list: &str, lowercase: bool) -> bool {
    let mut matched = false;
    for pattern in list.split(',') {
        let pattern = if lowercase { pattern.to_lowercase() } else { pattern.to_string() };
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(pattern) => (true, pattern),
            None => (false, pattern.as_str()),
        };
        if glob_match(subject, pattern) {
            if negated {
                return false;
            }
            matched = true;
        }
    }
    matched
}

/// [`list_match`] for keywords, as `IgnoreUnknown` compares them: lowercase.
pub(crate) fn pattern_list_match(subject: &str, list: &str) -> bool {
    list_match(subject, list, true)
}

/// `*` matches any run of characters, `?` one character.
fn glob_match(subject: &str, pattern: &str) -> bool {
    let subject: Vec<char> = subject.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut s, mut p) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while s < subject.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == subject[s]) {
            s += 1;
            p += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, s));
            p += 1;
        } else if let Some((star_p, star_s)) = star {
            p = star_p + 1;
            s = star_s + 1;
            star = Some((star_p, star_s + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

/// The files an `Include` line names: `~`, `${VAR}`, paths relative to `base`, and globs in
/// sorted order. Patterns matching nothing are skipped, as ssh does.
pub(crate) fn include_paths(args: &[String], base: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for arg in args {
        let full = include_pattern(arg, base);
        let Ok(matches) = glob::glob(&full.to_string_lossy()) else { continue };
        let mut matched: Vec<PathBuf> = matches.flatten().filter(|path| path.is_file()).collect();
        matched.sort();
        files.extend(matched);
    }
    files
}

/// An `Include` argument as an absolute path or glob.
fn include_pattern(arg: &str, base: &Path) -> PathBuf {
    let path = PathBuf::from(expand_home(&expand_env(arg)));
    if path.is_absolute() { path } else { base.join(path) }
}

/// The directories in which a new or changed file can change what an `Include` line reads: the
/// directory of a plain path, or the part of a glob before its first wildcard.
pub(crate) fn include_dirs(args: &[String], base: &Path) -> Vec<PathBuf> {
    let literal = |full: PathBuf| {
        let mut dir = PathBuf::new();
        for component in full.components() {
            if component.as_os_str().to_string_lossy().contains(['*', '?', '[']) {
                return dir;
            }
            dir.push(component);
        }
        dir.parent().map(Path::to_path_buf).unwrap_or(dir)
    };
    args.iter().map(|arg| literal(include_pattern(arg, base))).collect()
}

/// `%x` tokens replaced by `token`; `%%` is `%`, unknown tokens stay.
fn expand_tokens(text: &str, token: &dyn Fn(char) -> Option<String>) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some(name) => match token(name) {
                Some(value) => out.push_str(&value),
                None => {
                    out.push('%');
                    out.push(name);
                }
            },
            None => out.push('%'),
        }
    }
    out
}

/// `${VAR}` replaced by the environment variable; unset ones stay, as ssh shows them.
fn expand_env(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find('}') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(value) => out.push_str(&value),
                    Err(_) => out.push_str(&rest[start..start + 3 + end]),
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn expand_home(text: &str) -> String {
    match (text.strip_prefix("~/").or_else(|| (text == "~").then_some("")), paths::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest).display().to_string(),
        _ => text.to_string(),
    }
}

fn expand_path(text: &str, tokens: &dyn Fn(char) -> Option<String>) -> String {
    expand_home(&expand_env(&expand_tokens(text, tokens)))
}

/// The name of the user running sshore, as ssh takes it.
pub fn local_user() -> &'static str {
    static USER: OnceLock<String> = OnceLock::new();
    USER.get_or_init(|| {
        #[cfg(unix)]
        if let Some(name) = passwd_name() {
            return name;
        }
        std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" }).unwrap_or_default()
    })
}

#[cfg(unix)]
fn passwd_name() -> Option<String> {
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    let mut result = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes into `entry` and `buffer`, which outlive the call; the name is
    // read only when it reported success.
    unsafe {
        let status = libc::getpwuid_r(libc::geteuid(), entry.as_mut_ptr(), buffer.as_mut_ptr(), buffer.len(), &mut result);
        if status != 0 || result.is_null() {
            return None;
        }
        Some(std::ffi::CStr::from_ptr((*result).pw_name).to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("sshore-effective-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// Writes `text` with `{dir}` replaced by this directory.
        fn write(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text.replace("{dir}", &self.0.display().to_string())).unwrap();
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn files(config: &Path) -> Files {
        Files { user: Some(config.to_path_buf()), ..Files::default() }
    }

    fn value(effective: &Effective, key: &str) -> Option<String> {
        effective.get(key).map(Value::text)
    }

    /// Configs exercising ssh's rules, each with destinations to check.
    const CASES: &[(&str, &[&str])] = &[
        (
            "Host web\n  HostName 10.0.0.5\n  User deploy\nHost web *.lan\n  User ignored\n  Port 2222\nHost *\n  User fallback\n",
            &["web", "box.lan", "other"],
        ),
        ("Host * !secret\n  User public\nHost secret\n  HostName %h.example.com\n", &["secret", "open"]),
        // Match host compares the host name found so far
        (
            "Host short\n  HostName long.example.com\nMatch host long.example.com\n  User viahost\nMatch originalhost short\n  Port 2200\n",
            &["short", "long.example.com"],
        ),
        // Match user sees the user set earlier
        ("Host a\n  User alice\nMatch user alice\n  Port 2022\nMatch user bob\n  Port 3033\n", &["a", "b"]),
        // tags
        ("Host t\n  Tag work\nMatch tagged work\n  User worker\nHost *\n  User other\n", &["t", "u"]),
        // ProxyJump and ProxyCommand exclude each other
        ("Host j\n  ProxyCommand nc %h %p\n  ProxyJump bastion\nHost k\n  ProxyJump b1,b2\nHost *\n  ProxyJump none\n", &["j", "k", "x"]),
        // identity files add up
        ("Host i\n  IdentityFile ~/.ssh/one\nHost *\n  IdentityFile ~/.ssh/two\n", &["i"]),
        // Match final reads again; Host then matches the host name
        ("Host alias\n  HostName real.example.com\nMatch final host real.example.com\n  User finaluser\nHost real.example.com\n  Port 2345\n", &["alias"]),
        // Match canonical without canonicalisation never matches
        ("Match canonical\n  User canon\nHost *\n  User plain\n", &["x"]),
        // patterns: case-sensitive, ? and *
        ("Host MyBox\n  User upper\nHost my?ox\n  User lower\nHost *x*\n  Port 2121\n", &["MyBox", "mybox", "box"]),
        // Match negation and pattern lists
        ("Match !host a,b\n  User notab\nMatch host a,!b\n  Port 1111\n", &["a", "b", "c"]),
        // the first SetEnv wins whole; SendEnv -pattern removes names sent earlier
        ("Host a\n  SetEnv TOP=1 X=2\n  SendEnv LANG TEST FOO\nHost *\n  SetEnv BOTTOM=2\n  SendEnv -TEST -F* BAR\n", &["a", "b"]),
    ];

    #[test]
    fn follows_ssh_rules() {
        let dir = Dir::new("rules");
        let config = dir.write("config", CASES[0].0);
        let effective = evaluate(Destination::host("web"), &files(&config));
        assert_eq!(value(&effective, "hostname").as_deref(), Some("10.0.0.5"));
        assert_eq!(effective.user(), "deploy");
        assert_eq!(effective.port(), "2222");
        assert_eq!(effective.get("port").unwrap().source, Source::Line { file: config.clone(), line: 6 });
        assert_eq!(evaluate(Destination::host("box.lan"), &files(&config)).user(), "ignored");
        assert_eq!(evaluate(Destination::host("other"), &files(&config)).port(), "22");
        // a jump spec's user wins over the config
        let jump = evaluate(Destination { host: "web", user: Some("root"), port: Some("23") }, &files(&config));
        assert_eq!((jump.user().as_str(), jump.port().as_str()), ("root", "23"));
    }

    #[test]
    fn includes_apply_where_they_stand() {
        let dir = Dir::new("include");
        dir.write("in-block.conf", "User included\nHost other\n  Port 1\n");
        dir.write("skipped.conf", "Host *\n  Port 9\n");
        let config = dir.write(
            "config",
            "Host a\n  Include {dir}/in-block.conf\n  HostName after-include\nHost b\n  Include {dir}/skipped.conf\nHost *\n  Port 5\n",
        );
        let a = evaluate(Destination::host("a"), &files(&config));
        assert_eq!(a.user(), "included");
        // the enclosing block applies again after the include
        assert_eq!(a.host_name(), "after-include");
        assert_eq!(a.port(), "5");
        let other = evaluate(Destination::host("other"), &files(&config));
        assert_eq!(other.port(), "5");
    }

    #[test]
    fn records_what_applied_and_what_lost() {
        let dir = Dir::new("sections");
        let config = dir.write(
            "config",
            "User top\n\nHost web1 web2\n  User deploy\n  Port 2201\nHost web1\n  Port 2202\nMatch exec true\n  Port 1\nHost db\n  Port 3\nHost *\n  Port 22\n  IdentityFile one\n",
        );
        let effective = evaluate(Destination::host("web1"), &files(&config));
        let sections: Vec<(usize, usize, Option<&str>, Option<&str>)> = effective
            .sections()
            .iter()
            .map(|section| (section.line, section.end, section.header.as_deref(), section.condition.as_deref()))
            .collect();
        assert_eq!(
            sections,
            [
                (0, 3, None, None),
                (3, 6, Some("Host web1 web2"), None),
                (6, 8, Some("Host web1"), None),
                (8, 10, Some("Match exec true"), Some("\"true\" succeeds")),
                (12, 15, Some("Host *"), None),
            ]
        );
        // the user set at the top wins; later users and ports lost to earlier ones
        let lost: Vec<(String, usize)> = effective
            .shadowed()
            .iter()
            .map(|value| match &value.source {
                Source::Line { line, .. } => (value.text(), *line),
                _ => unreachable!(),
            })
            .collect();
        // a conditional value loses as well
        assert_eq!(lost, [("deploy".to_string(), 4), ("2202".to_string(), 7), ("1".to_string(), 9), ("22".to_string(), 13)]);
        assert!(effective.sections()[1].contains(&effective.winner(&effective.shadowed()[1]).unwrap().source));
    }

    #[test]
    fn parses_includes_of_blocks_that_do_not_apply() {
        let dir = Dir::new("inactive");
        dir.write("final.conf", "Match final all\n");
        dir.write("loop.conf", "Include {dir}/loop.conf\n");
        let config = dir.write("config", "Host gate\n  Include {dir}/final.conf\nHost a\n  HostName b\nHost b\n  User second-pass\n");
        // the Match final in the file only `gate` includes still asks for the second reading
        assert_eq!(evaluate(Destination::host("a"), &files(&config)).user(), "second-pass");
        let config = dir.write("config2", "Host gate\n  Include {dir}/loop.conf\n");
        assert!(evaluate(Destination::host("a"), &files(&config)).errors().iter().any(|err| err.contains("nested too deeply")));
        // a file included again unconditionally applies unconditionally
        dir.write("user.conf", "User guaranteed\n");
        let config = dir.write("config3", "Match exec false\n  Include {dir}/user.conf\nHost *\n  Include {dir}/user.conf\n");
        let effective = evaluate(Destination::host("a"), &files(&config));
        assert_eq!(effective.user(), "guaranteed");
        assert!(effective.sections().iter().filter(|section| section.file.ends_with("user.conf")).all(|section| section.condition.is_none()));
    }

    #[test]
    fn conditions_are_shown_not_evaluated() {
        let dir = Dir::new("conditions");
        let marker = dir.0.join("ran");
        let config = dir.write(
            "config",
            &format!(
                "Host h\n  User early\nMatch host h exec \"touch {}\"\n  User conditional\n  HostName vpn.example.com\nMatch !localnetwork 10.0.0.0/8\n  ProxyJump bastion\nHost h\n  HostName h.example.com\nMatch host nothing exec true\n  Port 1\n",
                marker.display()
            ),
        );
        let effective = evaluate(Destination::host("h"), &files(&config));
        assert!(!marker.exists(), "Match exec must not run");
        assert_eq!(effective.user(), "early");
        assert_eq!(effective.host_name(), "h.example.com");
        assert!(effective.jumps().is_empty());
        let alternatives: Vec<(&str, String, &str)> =
            effective.alternatives().iter().map(|alt| (alt.value.key.as_str(), alt.value.text(), alt.condition.as_str())).collect();
        let exec = format!("\"touch {}\" succeeds", marker.display());
        // User is already set; a block whose decided criteria fail adds nothing
        assert_eq!(
            alternatives,
            [("hostname", "vpn.example.com".to_string(), exec.as_str()), ("proxyjump", "bastion".to_string(), "not on network 10.0.0.0/8")]
        );
    }

    #[test]
    fn expands_tokens() {
        let dir = Dir::new("tokens");
        let config = dir.write("config", "Host x\n  HostName %h.example.com\n  IdentityFile ~/.ssh/%r@%h\n  User me\n");
        let effective = evaluate(Destination::host("x"), &files(&config));
        assert_eq!(effective.host_name(), "x.example.com");
        let home = paths::home_dir().unwrap();
        assert_eq!(effective.identity_files(), [home.join(".ssh/me@x.example.com")]);
        // without IdentityFile, ssh's defaults
        let other = evaluate(Destination::host("y"), &files(&config));
        assert_eq!(other.identity_files().first(), Some(&home.join(".ssh/id_rsa")));
    }

    #[test]
    fn reads_auth_methods() {
        let dir = Dir::new("auth");
        let auth = |text: &str| {
            let config = dir.write("config", &format!("Host *\n{text}\n"));
            Auth::of(&evaluate(Destination::host("x"), &files(&config)))
        };
        assert_eq!(auth(""), Auth::KeyThenPassword);
        assert_eq!(auth("PubkeyAuthentication no"), Auth::PasswordOnly);
        assert_eq!(auth("PasswordAuthentication no\nChallengeResponseAuthentication no"), Auth::KeyOnly);
        assert_eq!(auth("PreferredAuthentications keyboard-interactive,password"), Auth::PasswordOnly);
        assert_eq!(auth("PreferredAuthentications gssapi-with-mic"), Auth::Other);
        assert_eq!(auth("PubkeyAuthentication host-bound"), Auth::KeyThenPassword);
    }

    #[test]
    fn matches_empty_tag() {
        let dir = Dir::new("tags");
        let config = dir.write("config", "Host t\n  Tag work\nMatch tagged work\n  User worker\nMatch tagged \"\"\n  User untagged\n");
        assert_eq!(evaluate(Destination::host("t"), &files(&config)).user(), "worker");
        assert_eq!(evaluate(Destination::host("u"), &files(&config)).user(), "untagged");
    }

    /// Compares with `ssh -G` where ssh is installed: the oracle for the rules above.
    #[test]
    fn agrees_with_ssh() {
        let Some(version) = crate::openssh_version() else { return };
        let dir = Dir::new("oracle");
        for (index, (text, hosts)) in CASES.iter().enumerate() {
            if version < (9, 4) && text.contains("Match tagged ") {
                continue;
            }
            let config = dir.write(&format!("config{index}"), text);
            for host in *hosts {
                let output = std::process::Command::new("ssh").arg("-F").arg(&config).arg("-G").arg("--").arg(host).output().unwrap();
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                let stdout = String::from_utf8_lossy(&output.stdout);
                let ssh = |key: &str| -> Vec<String> {
                    stdout.lines().filter_map(|line| line.split_once(' ')).filter(|(k, _)| *k == key).map(|(_, v)| v.to_string()).collect()
                };
                let ours = evaluate(Destination::host(host), &files(&config));
                let context = format!("config {index}, host {host}");
                assert_eq!(ssh("hostname"), [ours.host_name().to_lowercase()], "{context}");
                assert_eq!(ssh("user"), [ours.user()], "{context}");
                assert_eq!(ssh("port"), [ours.port()], "{context}");
                assert_eq!(ssh("proxyjump"), ours.get("proxyjump").filter(|v| v.first() != "none").map(Value::text).into_iter().collect::<Vec<_>>(), "{context}");
                assert_eq!(ssh("proxycommand"), ours.get("proxycommand").map(Value::text).into_iter().collect::<Vec<_>>(), "{context}");
                let sent: Vec<String> = ours.all("sendenv").flat_map(|value| value.args.clone()).filter(|name| !name.starts_with('-')).collect();
                assert_eq!(ssh("sendenv"), sent, "{context}");
                // Earlier releases accumulated SetEnv across matching sections.
                if version >= (9, 1) {
                    assert_eq!(ssh("setenv"), ours.get("setenv").map(|value| value.args.clone()).unwrap_or_default(), "{context}");
                }
                let configured: Vec<String> = ours.all("identityfile").map(Value::text).collect();
                if !configured.is_empty() {
                    assert_eq!(ssh("identityfile"), configured, "{context}");
                }
            }
        }
    }
}
