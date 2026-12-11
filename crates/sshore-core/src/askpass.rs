//! sshore as ssh's askpass program.
//!
//! When a KeePass database is linked, `sshore connect` runs ssh with `SSH_ASKPASS` set to sshore
//! itself and `SSH_ASKPASS_REQUIRE=force`, so every question ssh has comes to [`run`] instead of
//! the terminal:
//!
//! - A password prompt for one of this connection's hosts (the destination or a jump host,
//!   recognised by the `user@host` that ssh itself puts into the prompt) is answered with the
//!   password saved for that host, once per connection. If it is rejected, or nothing is saved,
//!   the user types it, and sshore offers to save it.
//! - Every other question (host keys, key passphrases, one-time codes) is asked on the terminal,
//!   as ssh would.
//!
//! Started from the unlocked app, the connection gets its hosts' saved passwords [handed
//! over](crate::handover) and never opens the database to read them. Otherwise the database is
//! opened with the key kept in the kernel keyring or asked for on the terminal, and only when a
//! saved password exists for the prompt.
//!
//! Passwords reach ssh only through the pipe it reads askpass's answer from; never through
//! arguments, environment variables or unencrypted files.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;

use keepass::Database;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::settings::Settings;
use crate::store::{self, Contents, Index, StoreConfig, StoreKey, StoredEntry, never_save};
use crate::effective::{self, Destination, Files};
use crate::{handover, keyring, paths};

/// Set for ssh by `sshore connect`: the connection's state file. Its presence makes sshore act
/// as askpass.
pub const SESSION_VAR: &str = "SSHORE_ASKPASS_SESSION";
/// The destination `sshore connect` was given; its hosts are worked out from it when ssh asks
/// for a password.
const DESTINATION_VAR: &str = "SSHORE_ASKPASS_DESTINATION";
/// The key to the passwords handed over by the app, kept next to the state file.
const HANDOVER_KEY_VAR: &str = "SSHORE_ASKPASS_HANDOVER_KEY";
/// The askpass program the user had set, for questions asked where there is no terminal (a
/// background ControlMaster asking for confirmation).
const FALLBACK_VAR: &str = "SSHORE_ASKPASS_FALLBACK";
const SESSION_PREFIX: &str = "sshore-askpass-";
/// ssh's own limit for nested jump hosts is far higher; nobody chains this many.
const MAX_JUMP_DEPTH: usize = 8;

/// A host ssh authenticates to on the way: the destination or a jump host.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hop {
    alias: String,
    /// The user ssh logs in as; more than one when a `Match` condition (not evaluated) may
    /// change it.
    users: Vec<String>,
    /// Names ssh may put into its prompts for this host: `HostName`, `HostKeyAlias`, the alias,
    /// including those conditions may set.
    names: Vec<String>,
}

impl Hop {
    fn matches(&self, user: &str, host: &str) -> bool {
        self.users.iter().any(|known| known == user) && self.names.iter().any(|name| name.eq_ignore_ascii_case(host))
    }
}

/// What the app hands to the connection it starts: the passwords saved for its hosts.
#[derive(Serialize, Deserialize)]
struct HandedOver {
    saved: Vec<Saved>,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    alias: String,
    user: String,
    title: String,
    password: Zeroizing<String>,
}

/// Looks up the saved passwords for a connection to `alias` and its jump hosts in the unlocked
/// `database` and hands them over; pass the token to `sshore connect --handover`.
pub fn hand_over(alias: &str, database: &Database, config: &StoreConfig) -> Result<handover::Token, String> {
    let saved = hops(alias)
        .into_iter()
        .flat_map(|hop| hop.users.into_iter().map(move |user| (hop.alias.clone(), user)))
        .filter_map(|(alias, user)| {
            let (title, password) = store::password(database, config, &alias, &user)?;
            Some(Saved { alias, user, title, password })
        })
        .collect();
    let text = Zeroizing::new(toml::to_string(&HandedOver { saved }).map_err(|err| err.to_string())?);
    handover::create(text.as_bytes())
}

/// The per-connection state: which `user@host` prompts already got a saved password, so a
/// rejected one is not sent again, and the passwords handed over by the app. Removed when the
/// connection ends.
pub struct Session {
    file: PathBuf,
}

impl Session {
    fn handed_over(&self) -> PathBuf {
        handed_over_file(&self.file)
    }
}

fn handed_over_file(session: &std::path::Path) -> PathBuf {
    session.with_extension("passwords")
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.handed_over());
        let _ = std::fs::remove_file(&self.file);
    }
}

/// Sets up `command` (ssh to `alias`) to ask sshore for passwords, claiming the passwords the
/// app handed over with `token`. Keep the returned session until ssh exits.
///
/// Reads no config: which hosts the connection goes through is worked out when ssh asks for a
/// password, so ssh starts at once.
pub fn prepare(command: &mut Command, alias: &str, token: Option<&str>) -> Option<Session> {
    let exe = std::env::current_exe().ok()?;
    let file = paths::runtime_dir().join(format!("{SESSION_PREFIX}{}", std::process::id()));
    paths::write_private(&file, b"").ok()?;
    let session = Session { file };
    if let Some(token) = token.and_then(handover::Token::parse) {
        if handover::claim(&token, &session.handed_over()).is_some() {
            command.env(HANDOVER_KEY_VAR, token.key().as_str());
        } else {
            eprintln!("sshore: the passwords from the app were gone (was it closed?); reading KeePass instead.");
        }
    }
    if let Some(own) = std::env::var_os("SSH_ASKPASS") {
        command.env(FALLBACK_VAR, own);
    }
    command
        .env("SSH_ASKPASS", exe)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env(SESSION_VAR, &session.file)
        .env(DESTINATION_VAR, alias);
    Some(session)
}

/// Removes the state of connections that ended without cleaning up (killed, or a crash) a day
/// ago. Handed-over passwords in it cannot be read: their key was only in those processes.
pub fn remove_stale() {
    paths::remove_stale(SESSION_PREFIX, std::time::Duration::from_secs(24 * 3600));
}

/// The passwords the app handed over for this connection, if it did.
fn handed_over(session: &std::path::Path) -> Option<Vec<Saved>> {
    let key = std::env::var(HANDOVER_KEY_VAR).ok()?;
    let text = handover::read(&handed_over_file(session), &key)?;
    std::str::from_utf8(&text).ok().and_then(|text| toml::from_str::<HandedOver>(text).ok()).map(|handed_over| handed_over.saved)
}

/// The hosts a connection to `alias` authenticates to: it and, recursively, its jump hosts.
fn hops(alias: &str) -> Vec<Hop> {
    let mut hops = Vec::new();
    resolve(Destination::host(alias), &Files::standard(), 0, &mut hops);
    hops
}

/// Adds `destination` and its jump hosts, including those that conditions may add.
fn resolve(destination: Destination, files: &Files, depth: usize, hops: &mut Vec<Hop>) {
    let effective = effective::evaluate(destination, files);
    let candidates = |key: &str| -> Vec<String> {
        effective.get(key).into_iter().chain(effective.alternatives_for(key).map(|alternative| &alternative.value)).map(|value| effective.expand(value)).collect()
    };
    let mut names = candidates("hostname");
    names.extend(candidates("hostkeyalias"));
    names.push(destination.host.to_string());
    let mut users = vec![effective.user()];
    users.extend(effective.alternatives_for("user").map(|alternative| effective.expand(&alternative.value)));
    users.dedup();
    let hop = Hop { alias: destination.host.to_string(), users, names };
    if hops.contains(&hop) {
        return;
    }
    hops.push(hop);
    if depth >= MAX_JUMP_DEPTH {
        return;
    }
    let jumps = effective.jumps().into_iter().chain(effective.alternatives_for("proxyjump").flat_map(|alternative| effective::jump_specs(&alternative.value.text())));
    for spec in jumps.collect::<Vec<_>>() {
        let (user, host, port) = parse_jump(&spec);
        resolve(Destination { host, user, port }, files, depth + 1, hops);
    }
}

/// `[user@]host[:port]` or `ssh://[user@]host[:port]`, IPv6 in brackets.
fn parse_jump(spec: &str) -> (Option<&str>, &str, Option<&str>) {
    let spec = spec.strip_prefix("ssh://").unwrap_or(spec);
    let (user, rest) = match spec.rsplit_once('@') {
        Some((user, rest)) => (Some(user), rest),
        None => (None, spec),
    };
    if let Some(inner) = rest.strip_prefix('[')
        && let Some((host, after)) = inner.split_once(']')
    {
        return (user, host, after.strip_prefix(':'));
    }
    match rest.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => (user, host, Some(port)),
        _ => (user, rest, None),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Prompt<'a> {
    /// ssh asks for `user`'s password on `host`: `user@host's password: `, or a
    /// keyboard-interactive `(user@host) Password: ` whose server part is just "Password:".
    Password { user: &'a str, host: &'a str },
    /// ssh's own yes/no question, typed visibly (host key confirmation).
    Question,
    /// Anything else: passphrases, one-time codes, password changes. Typed invisibly.
    Secret,
}

fn classify(prompt: &str) -> Prompt<'_> {
    let trimmed = prompt.trim_end();
    if let Some(login) = trimmed.strip_suffix("'s password:")
        && let Some((user, host)) = login.rsplit_once('@')
        && !user.is_empty()
        && !host.is_empty()
        && !login.contains(char::is_whitespace)
    {
        return Prompt::Password { user, host };
    }
    if let Some(rest) = trimmed.strip_prefix('(')
        && let Some((login, server)) = rest.split_once(") ")
        && server.trim().eq_ignore_ascii_case("password:")
        && let Some((user, host)) = login.rsplit_once('@')
    {
        return Prompt::Password { user, host };
    }
    // a keyboard-interactive prompt (server text after "(user@host) ") stays hidden whatever it says
    let from_ssh = !trimmed.starts_with('(');
    if from_ssh && (trimmed.contains("(yes/no") || trimmed.contains("Please type 'yes', 'no'")) {
        Prompt::Question
    } else {
        Prompt::Secret
    }
}

/// Answers ssh's `prompt` and returns the exit code; the answer goes to stdout, where ssh reads it.
pub fn run(prompt: &str) -> i32 {
    if !tty::available()
        && let Some(own) = std::env::var_os(FALLBACK_VAR)
    {
        return Command::new(own).arg(prompt).status().ok().and_then(|status| status.code()).unwrap_or(1);
    }
    let answer = match std::env::var("SSH_ASKPASS_PROMPT").as_deref() {
        // ssh asks for permission, e.g. ControlMaster ask: "yes" allows, failing denies
        Ok("confirm") => tty::ask_visible(&format!("{} [y/N] ", prompt.trim_end()))
            .map(|answer| is_yes(&answer).then(|| Zeroizing::new("yes".to_string()))),
        // a notice (e.g. touch your security key); ssh ends this process when it is done
        Ok("none") => {
            tty::say(prompt.trim_end());
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        _ => answer(prompt),
    };
    match answer {
        Ok(Some(answer)) => {
            let mut stdout = std::io::stdout();
            if writeln!(stdout, "{}", answer.as_str()).and_then(|()| stdout.flush()).is_err() {
                return 1;
            }
            0
        }
        Ok(None) => 1,
        Err(err) => {
            tty::say(&format!("sshore: {err}"));
            1
        }
    }
}

fn answer(prompt: &str) -> std::io::Result<Option<Zeroizing<String>>> {
    match classify(prompt) {
        Prompt::Password { user, host } => password(prompt, user, host).map(Some),
        Prompt::Question => tty::ask_visible(prompt).map(|answer| Some(Zeroizing::new(answer))),
        Prompt::Secret => tty::ask_hidden(prompt).map(Some),
    }
}

fn password(prompt: &str, user: &str, host: &str) -> std::io::Result<Zeroizing<String>> {
    let hops = std::env::var(DESTINATION_VAR).map(|alias| hops(&alias)).unwrap_or_default();
    let settings = Settings::load();
    let matching: Vec<&Hop> = hops.iter().filter(|hop| hop.matches(user, host)).collect();
    // Two hops can share the prompt's user@host (ssh leaves out the port, e.g. a jump host and
    // the destination on one machine): then it is unknown whose password is asked for.
    let hop = match matching.as_slice() {
        [hop] => Some(*hop),
        [first, rest @ ..] if rest.iter().all(|hop| hop.alias == first.alias) => Some(*first),
        _ => None,
    };
    let (Some(hop), Some(config)) = (hop, settings.store.as_ref()) else {
        return tty::ask_hidden(prompt);
    };
    let session = std::env::var_os(SESSION_VAR).map(PathBuf::from);
    let attempt = format!("{user}@{host}");
    let rejected = session.as_deref().is_none_or(|file| attempted(file, &attempt));
    let mut key = None;
    // the user skipped unlocking the database: leave it alone for this prompt
    let mut skipped = false;
    if rejected {
        tty::say("sshore: the saved password was not accepted.");
    } else if let Some(saved) = session.as_deref().and_then(handed_over) {
        // the app looked the passwords up already; without one for this host nothing is saved
        if let Some(saved) = saved.into_iter().find(|saved| saved.alias == hop.alias && saved.user == user) {
            if let Some(file) = &session {
                mark(file, &attempt);
            }
            tty::say(&format!("sshore: using the password from KeePass entry \"{}\".", saved.title));
            return Ok(saved.password);
        }
    } else {
        // ask for the database password only if the index says there is something to unlock it
        // for; a key kept in the keyring opens it anyway
        let ask = Index::load(config).is_none_or(|entries| store::find_entry(&entries, &hop.alias, user).is_some());
        match unlock(config, &settings, &format!("{user}@{}", hop.alias), ask) {
            Some((unlocked, database)) => {
                if let Some((title, password)) = store::password(&database, config, &hop.alias, user) {
                    if let Some(file) = &session {
                        mark(file, &attempt);
                    }
                    tty::say(&format!("sshore: using the password from KeePass entry \"{title}\"."));
                    return Ok(password);
                }
                key = Some(unlocked);
            }
            None => skipped = ask,
        }
    }
    let typed = tty::ask_hidden(prompt)?;
    if !typed.is_empty() && !skipped {
        offer_save(config, &settings, &hop.alias, user, &typed, key, rejected);
    }
    Ok(typed)
}

/// After the user typed a password: offers to save it, or to replace the rejected saved one.
fn offer_save(config: &StoreConfig, settings: &Settings, alias: &str, user: &str, password: &str, key: Option<StoreKey>, replace: bool) {
    if !replace && never_save::contains(alias, user) {
        return;
    }
    let question = if replace {
        format!("Replace the password saved in KeePass ({})? [y/N] ", config.display())
    } else {
        format!("Save this password in KeePass ({})? [y/N/never] ", config.display())
    };
    let Ok(answer) = tty::ask_visible(&question) else { return };
    let answer = answer.trim().to_lowercase();
    if answer == "never" && !replace {
        match never_save::add(alias, user) {
            Ok(()) => tty::say(&format!("sshore: will not offer to save the password of {user}@{alias} again.")),
            Err(err) => tty::say(&format!("sshore: {err}")),
        }
        return;
    }
    if !is_yes(&answer) {
        return;
    }
    let Some(key) = key.or_else(|| unlock(config, settings, "to save the password", true).map(|(key, _)| key)) else { return };
    tty::say("sshore: saving…");
    match store::save_password(config, &key, alias, user, password) {
        Ok(title) => {
            Index::add(config, StoredEntry { title: title.clone(), username: user.to_string() });
            tty::say(&format!("sshore: saved as KeePass entry \"{title}\"."));
        }
        Err(err) => tty::say(&format!("sshore: could not save the password: {err}")),
    }
}

/// The database key from the keyring, or, if `ask`, asked for on the terminal. Remembers a typed
/// key in the keyring for as long as the settings say, so the app and later connections unlock
/// too.
fn unlock(config: &StoreConfig, settings: &Settings, purpose: &str, ask: bool) -> Option<(StoreKey, Database)> {
    if let Some(key) = keyring::load(&config.database) {
        match store::open(&config.database, &key) {
            Ok(database) => return Some(opened(config, key, database)),
            // the kept key no longer opens the database, e.g. after a password change
            Err(_) => keyring::remove(&config.database),
        }
    }
    if !ask {
        return None;
    }
    for _ in 0..3 {
        let prompt = format!("KeePass password for {} ({purpose}; Enter to skip): ", config.display());
        let typed = tty::ask_hidden(&prompt).ok()?;
        if typed.is_empty() && config.keyfile.is_none() {
            return None;
        }
        let key = match StoreKey::new(&typed, config.keyfile.as_deref()) {
            Ok(key) => key,
            Err(err) => {
                tty::say(&format!("sshore: {err}"));
                return None;
            }
        };
        match store::open(&config.database, &key) {
            Ok(database) => {
                if settings.remember_hours > 0 {
                    let _ = keyring::store(&config.database, &key, u64::from(settings.remember_hours) * 3600);
                }
                return Some(opened(config, key, database));
            }
            Err(err) => {
                tty::say(&format!("sshore: {err}"));
                if typed.is_empty() {
                    return None;
                }
            }
        }
    }
    None
}

fn opened(config: &StoreConfig, key: StoreKey, database: Database) -> (StoreKey, Database) {
    Index::write(config, &Contents::read(&database));
    (key, database)
}

/// A missing state file means the connection is over (e.g. a lingering ControlMaster): answer
/// nothing from the database then.
fn attempted(file: &std::path::Path, attempt: &str) -> bool {
    std::fs::read_to_string(file).map_or(true, |text| text.lines().any(|line| line == attempt))
}

fn mark(file: &std::path::Path, attempt: &str) {
    if let Ok(mut state) = std::fs::OpenOptions::new().append(true).open(file) {
        let _ = writeln!(state, "{attempt}");
    }
}

fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}

/// The terminal ssh runs in. ssh starts askpass without one on stdin/stdout (stdout is the pipe
/// for the answer), so this opens it directly, as ssh does for its own prompts.
mod tty {
    use std::fs::{File, OpenOptions};
    use std::io::{BufRead as _, BufReader, Write as _};

    use zeroize::Zeroizing;

    #[cfg(unix)]
    const INPUT: &str = "/dev/tty";
    #[cfg(unix)]
    const OUTPUT: &str = "/dev/tty";
    #[cfg(windows)]
    const INPUT: &str = "CONIN$";
    #[cfg(windows)]
    const OUTPUT: &str = "CONOUT$";

    fn output() -> std::io::Result<File> {
        OpenOptions::new().write(true).open(OUTPUT)
    }

    pub fn available() -> bool {
        output().is_ok()
    }

    pub fn say(message: &str) {
        if let Ok(mut out) = output() {
            let _ = writeln!(out, "{message}");
        }
    }

    pub fn ask_visible(prompt: &str) -> std::io::Result<String> {
        let mut out = output()?;
        write!(out, "{prompt}")?;
        out.flush()?;
        let mut line = String::new();
        BufReader::new(OpenOptions::new().read(true).open(INPUT)?).read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }

    pub fn ask_hidden(prompt: &str) -> std::io::Result<Zeroizing<String>> {
        rpassword::prompt_password(prompt).map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_prompts() {
        assert_eq!(classify("admin@10.0.0.5's password: "), Prompt::Password { user: "admin", host: "10.0.0.5" });
        assert_eq!(classify("me@corp.example@bastion's password: "), Prompt::Password { user: "me@corp.example", host: "bastion" });
        assert_eq!(classify("(admin@nas) Password: "), Prompt::Password { user: "admin", host: "nas" });
        // server-chosen keyboard-interactive prompts other than a plain password stay manual
        assert_eq!(classify("(admin@nas) Verification code: "), Prompt::Secret);
        assert_eq!(classify("(admin@nas) admin@evil's password: "), Prompt::Secret);
        assert_eq!(classify("Enter admin@nas's old password: "), Prompt::Secret);
        assert_eq!(classify("Enter passphrase for key '/home/u/.ssh/id_ed25519': "), Prompt::Secret);
        assert_eq!(classify("Please type 'yes', 'no' or the fingerprint: "), Prompt::Question);
        // a server cannot make sshore echo what it asks for
        assert_eq!(classify("(admin@nas) Token (yes/no): "), Prompt::Secret);
        assert_eq!(
            classify("The authenticity of host 'nas (10.0.0.5)' can't be established.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? "),
            Prompt::Question
        );
    }

    #[test]
    fn parses_jump_specs() {
        assert_eq!(parse_jump("bastion"), (None, "bastion", None));
        assert_eq!(parse_jump("admin@bastion:2222"), (Some("admin"), "bastion", Some("2222")));
        assert_eq!(parse_jump("ssh://admin@[fe80::1]:22"), (Some("admin"), "fe80::1", Some("22")));
        assert_eq!(parse_jump("[fe80::1]"), (None, "fe80::1", None));
    }

    #[test]
    fn matches_hops_by_user_and_any_name() {
        let hop = Hop { alias: "nas".into(), users: vec!["admin".into()], names: vec!["10.0.0.5".into(), "nas".into()] };
        assert!(hop.matches("admin", "10.0.0.5"));
        assert!(hop.matches("admin", "NAS"));
        assert!(!hop.matches("root", "nas"));
    }

    #[test]
    fn resolves_jump_hosts_and_conditional_ones() {
        let dir = std::env::temp_dir().join(format!("sshore-hops-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config");
        std::fs::write(
            &config,
            "Host app\n  HostName 10.0.0.9\n  User deploy\n  ProxyJump ops@bastion:2222\nMatch host bastion !exec on-vpn\n  User fallback\nHost bastion\n  HostName bastion.example.com\n  User admin\n",
        )
        .unwrap();
        let mut hops = Vec::new();
        resolve(Destination::host("app"), &Files { user: Some(config), ..Files::default() }, 0, &mut hops);
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            hops,
            [
                Hop { alias: "app".into(), users: vec!["deploy".into()], names: vec!["10.0.0.9".into(), "app".into()] },
                // the spec's user wins; the condition's user is never set because the spec's comes first
                Hop { alias: "bastion".into(), users: vec!["ops".into()], names: vec!["bastion.example.com".into(), "bastion".into()] },
            ]
        );
    }
}
