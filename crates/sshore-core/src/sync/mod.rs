//! Two ordinary SSH files and their last agreed text. Only the local copy
//! carries a link. Nothing on the shared side can nominate another target.
mod merge;

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::config::ConfigFile;
use crate::edit::{self, Loaded};
use crate::effective::{self, Destination, Files};
use crate::paths;
pub use merge::{Conflict, Merge};

const PREFIX: &str = "#@sync:";
const STALE: &str = "The files changed. Check sync again before applying your changes.";

pub fn target(file: &ConfigFile) -> Option<&str> {
    file.lines().first()?.text().trim_start().strip_prefix(PREFIX).map(str::trim)
}

fn body(file: &ConfigFile) -> String {
    file.lines().iter().skip(usize::from(target(file).is_some())).flat_map(|l| [l.text(), "\n"]).collect()
}

#[derive(Debug)]
pub enum Action {
    Check,
    Link(String),
    Disconnect,
    Pause(bool),
    Create,
    Apply(Box<Review>, String),
}

#[derive(Debug)]
pub enum Status {
    Unlinked,
    Linked,
    Confirm,
    Paused,
    Missing,
    Synced,
    Review(Box<Review>),
}

#[derive(Debug, Clone)]
pub struct Review {
    pub local: String,
    pub shared: String,
    pub base: Option<String>,
    pub merge: Merge,
    pub reason: &'static str,
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    target: String,
    #[serde(default)]
    paused: bool,
    base: Option<String>,
}

fn atomic(path: &Path, bytes: &[u8], new: bool) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut temp = tempfile::Builder::new().prefix(".sshore-").tempfile_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    if new {
        temp.persist_noclobber(path).map_err(|e| e.error)?;
    } else {
        temp.persist(path).map_err(|e| e.error)?;
    }
    paths::sync_directory(dir)
}

impl State {
    fn save(&self, path: &Path) -> Result<(), String> {
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
        atomic(path, text.as_bytes(), false).map_err(|e| format!("Could not save sync state: {e}"))
    }
}

// A per-file lock serializes two windows sharing this user's state. There is
// no lock file in the SSH or shared directory. Other machines and editors can
// change either copy, so we still compare the bytes immediately before replace.
fn state_path(data: &Path, local: &Path) -> io::Result<(PathBuf, File)> {
    let dir = data.join("sync");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let hash = Sha256::digest(local.canonicalize()?.as_os_str().as_encoded_bytes());
    let id: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(id).with_extension("toml");
    let lock = File::options().read(true).write(true).create(true).truncate(false).open(path.with_extension("lock"))?;
    paths::lock_for(&lock, std::time::Duration::from_millis(500))?;
    Ok((path, lock))
}

fn resolve(name: &str) -> Result<PathBuf, String> {
    if name.is_empty() || name.contains(['\n', '\r', '\0']) {
        return Err("Enter a file path.".into());
    }
    let path = Path::new(name);
    if let Ok(rest) = path.strip_prefix("~") {
        return Ok(paths::home_dir().ok_or("Home directory unavailable")?.join(rest));
    }
    if !path.is_absolute() {
        return Err("Use an absolute path or a path starting with ~/.".into());
    }
    Ok(path.to_owned())
}

fn check_target(path: &Path, configs: &[PathBuf]) -> Result<bool, String> {
    let _meta = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Err("Choose a regular file, not a directory or link.".into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    let canonical = path.canonicalize().map_err(|e| e.to_string())?;
    for local in configs {
        let same = local.canonicalize().is_ok_and(|p| p == canonical);
        #[cfg(unix)]
        let same = {
            use std::os::unix::fs::MetadataExt as _;
            same || local.metadata().is_ok_and(|m| (m.dev(), m.ino()) == (_meta.dev(), _meta.ino()))
        };
        if same {
            return Err("The shared file is already read by SSH. Choose a separate copy.".into());
        }
    }
    Ok(true)
}

pub fn validate(text: &str) -> Result<ConfigFile, String> {
    let file = ConfigFile::parse(text);
    for line in file.lines() {
        if line.text().trim_start().starts_with(PREFIX) {
            return Err("Only the first line of the local file may contain a sync link.".into());
        }
        if line.text().contains(['\0', '\r']) || ["<<<<<<<", "=======", ">>>>>>>"].iter().any(|m| line.text().trim_start().starts_with(m)) {
            return Err("Remove conflict markers or invalid characters before syncing.".into());
        }
    }
    if let Some(p) = edit::check(&file).iter().find(|p| p.fatal) {
        return Err(format!("Cannot sync line {}: {}", p.line + 1, p.message));
    }
    Ok(file)
}

// Compare directives in context. A changed Host can give an unchanged command
// a new meaning. With a password store, even a plain routing change can send
// an existing alias to a different endpoint.
fn review_incoming(before: &str, after: &str, passwords: bool) -> bool {
    if before == after {
        return false;
    }
    let expand = passwords
        || [before, after].iter().any(|text| {
            ConfigFile::parse(text).lines().iter().filter_map(|line| line.directive()).any(|(keyword, _)| {
                matches!(keyword.to_ascii_lowercase().as_str(), "proxycommand" | "localcommand" | "remotecommand" | "knownhostscommand" | "match" | "include")
            })
        });
    let project = |text: &str| {
        let file = ConfigFile::parse(text);
        let mut lines = Vec::new();
        let mut context = "";
        for line in file.lines() {
            let Some((keyword, _)) = line.directive() else { continue };
            let key = keyword.to_ascii_lowercase();
            if key == "host" || key == "match" {
                context = line.text();
            }
            match key.as_str() {
                "compression" | "connecttimeout" | "serveraliveinterval" | "serveralivecountmax" | "tcpkeepalive" | "connectionattempts" => continue,
                "host" | "hostname" | "user" | "port" if !expand => continue,
                _ => lines.push((context.to_owned(), line.text().to_owned())),
            }
        }
        lines
    };
    project(before) != project(after)
}

/// A job is scoped to the file and link shown when it was requested. Call from
/// a worker: a shared mount may block indefinitely, even for metadata.
pub struct Job {
    pub path: PathBuf,
    pub expected: Option<String>,
    pub configs: Vec<PathBuf>,
    pub passwords: bool,
}

impl Job {
    pub fn run(&self, action: Action) -> Result<Status, String> {
        self.run_in(action, &paths::data_dir().ok_or("No data directory for sync")?)
    }

    fn run_in(&self, action: Action, data: &Path) -> Result<Status, String> {
        let (state_path, _lock) = state_path(data, &self.path).map_err(|e| format!("Cannot open sync state: {e}"))?;
        let local = Loaded::read(&self.path)?;
        let name = target(&local.config);
        if name != self.expected.as_deref() {
            return Err(STALE.into());
        }
        let backups = data.join("config-backups");
        let here = body(&local.config);
        if matches!(action, Action::Disconnect) {
            local.write_backing_up_to(&backups, &ConfigFile::parse(&here))?;
            match fs::remove_file(state_path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(format!("Disconnected, but could not remove sync state: {e}")),
                _ => return Ok(Status::Unlinked),
            }
        }
        if let Action::Link(value) = action {
            let value = value.trim();
            resolve(value)?;
            validate(&here)?;
            if name != Some(value) {
                let linked = format!("{PREFIX} {value}\n{here}");
                local.write_backing_up_to(&backups, &ConfigFile::parse(&linked))?;
            }
            // A new pairing has no common ancestor, even if a previous target did.
            State { target: value.into(), ..State::default() }.save(&state_path)?;
            return Ok(Status::Linked);
        }
        let Some(name) = name else { return Ok(Status::Unlinked) };
        let mut state: State = match fs::read_to_string(&state_path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("Cannot read sync state: {e}"))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Status::Confirm),
            Err(e) => return Err(format!("Cannot read sync state: {e}")),
        };
        if name != state.target {
            return Ok(Status::Confirm);
        }
        if let Action::Pause(paused) = action {
            state.paused = paused;
            state.save(&state_path)?;
        }
        if state.paused {
            return Ok(Status::Paused);
        }
        let path = resolve(name)?;
        let exists = check_target(&path, &self.configs)?;
        if !exists {
            if !matches!(action, Action::Create) {
                return Ok(Status::Missing);
            }
            validate(&here)?;
            local.unchanged()?;
            atomic(&path, here.as_bytes(), true).map_err(|e| format!("Cannot create {}: {e}", path.display()))?;
        } else if matches!(action, Action::Create) {
            return Err(STALE.into());
        }
        let shared = Loaded::read(&path)?;
        if target(&shared.config).is_some() {
            return Err("The shared file contains its own sync link. Choose a plain SSH config.".into());
        }
        let there = shared.config.to_text();
        let automatic = matches!(action, Action::Check);
        let final_text = if let Action::Apply(review, text) = action {
            if review.local != here || review.shared != there || review.base != state.base {
                return Err(STALE.into());
            }
            ConfigFile::parse(&text).to_text()
        } else {
            if here == there && state.base.as_ref() == Some(&here) {
                return Ok(Status::Synced);
            }
            validate(&here)?;
            validate(&there)?;
            let merge = merge::merge(state.base.as_deref(), &here, &there);
            let result = merge.resolve(&[]);
            let reason = if state.base.is_none() && here != there {
                Some("The copies differ and have no common version yet. Choose the starting text for both files.")
            } else if !merge.conflicts.is_empty() {
                Some("Both files changed. Choose what to keep for each conflict.")
            } else if result.trim().is_empty() && here != there {
                Some("Applying this change would clear a file. Check both copies before continuing.")
            } else if review_incoming(&here, &result, self.passwords) {
                Some("Review incoming changes before SSH uses them. Check destinations, commands and trust settings.")
            } else {
                None
            };
            if let Some(reason) = reason {
                return Ok(Status::Review(Box::new(Review { local: here, shared: there, base: state.base, merge, reason })));
            }
            result
        };
        let merged = validate(&final_text)?;
        if final_text != here {
            let files = Files { user: self.configs.first().cloned(), system: None, overlay: vec![(self.path.clone(), final_text.clone())] };
            if effective::evaluate(Destination::host("sshore.invalid"), &files).errors().iter().any(|e| e.ends_with(": includes nested too deeply")) {
                return Err("Sync would create an Include loop.".into());
            }
        }
        // An external editor can truncate and refill an ordinary file in
        // place. Let a burst of writes settle before accepting a new snapshot.
        if automatic && here != there {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        local.unchanged()?;
        shared.unchanged()?;
        if final_text != there {
            if !check_target(&path, &self.configs)? {
                return Err(STALE.into());
            }
            if path.metadata().map_err(|e| e.to_string())?.permissions().readonly() {
                return Err("The shared file is read-only.".into());
            }
            shared.write_backing_up_to(&backups, &merged)?;
        }
        if final_text != here {
            let linked = format!("{PREFIX} {name}\n{final_text}");
            local.write_backing_up_to(&backups, &ConfigFile::parse(&linked))?;
        }
        // A crash between replacements, a lost mount or an intervening edit
        // leaves the old ancestor in place. The next comparison reconciles it.
        let current = Loaded::read(&self.path)?;
        if target(&current.config) != Some(name) || body(&current.config) != final_text || Loaded::read(&path)?.config != merged {
            return Err(STALE.into());
        }
        state.base = Some(final_text);
        state.save(&state_path)?;
        Ok(Status::Synced)
    }
}

#[cfg(test)]
mod tests;
