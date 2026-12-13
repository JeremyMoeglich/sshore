//! The linked KeePass database: where it is, its key, reading host passwords from it and saving
//! them into it.
//!
//! The database is often shared by a team, so writing is careful: it re-reads the file right
//! before changing it, edits only the affected entries (keeping previous passwords in their
//! history), checks that the result opens again, optionally backs up the
//! previous file in sshore's data directory, and replaces the file atomically. KDBX 4.0 and 4.1 files
//! keep their original format. Other versions are read-only.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use keepass::db::{GroupId, fields};
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use keepass::{Database, DatabaseKey, UpdateKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::paths;

/// Which database and group hold the host passwords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreConfig {
    pub database: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyfile: Option<PathBuf>,
    /// Group names from the root down; empty for the root group.
    #[serde(default)]
    pub group: Vec<String>,
}

impl StoreConfig {
    /// `team.kdbx › SSH`, for messages.
    pub fn display(&self) -> String {
        let file = self.database.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        format!("{file} › {}", display_group(&self.group))
    }
}

/// The database key as KeePass's hashed key elements, never the password itself.
#[derive(Clone)]
pub struct StoreKey(Zeroizing<Vec<Vec<u8>>>);

impl StoreKey {
    /// An empty password means no password, as in KeePassXC.
    pub fn new(password: &str, keyfile: Option<&Path>) -> Result<Self, String> {
        let mut key = DatabaseKey::new();
        if !password.is_empty() {
            key = key.with_password(password);
        }
        if let Some(path) = keyfile {
            let mut file = File::open(path).map_err(|err| format!("{}: {err}", path.display()))?;
            key = key.with_keyfile(&mut file).map_err(|err| format!("{}: {err}", path.display()))?;
        }
        if key.is_empty() {
            return Err("enter the password or choose a key file".into());
        }
        key.key_elements().map(|elements| Self(Zeroizing::new(elements))).map_err(|err| err.to_string())
    }

    /// Length-prefixed elements, for the keyring.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::new());
        for element in self.0.iter() {
            bytes.extend_from_slice(&(element.len() as u32).to_le_bytes());
            bytes.extend_from_slice(element);
        }
        bytes
    }

    pub fn from_bytes(mut bytes: &[u8]) -> Option<Self> {
        let mut elements = Zeroizing::new(Vec::new());
        while !bytes.is_empty() {
            let (len, rest) = bytes.split_first_chunk::<4>()?;
            let len = u32::from_le_bytes(*len) as usize;
            elements.push(rest.get(..len)?.to_vec());
            bytes = &rest[len..];
        }
        (!elements.is_empty()).then_some(Self(elements))
    }

    fn database_key(&self) -> DatabaseKey {
        DatabaseKey::from_key_elements(self.0.to_vec())
    }
}

/// Keep the key and file identity separate from the decrypted entries. Askpass
/// drops all entries before waiting for a typed password or consent to save.
#[derive(Clone)]
pub(crate) struct WriteAccess {
    key: StoreKey,
    path: PathBuf,
    root: GroupId,
    // This belongs only to the unlock. Never put it in the keyring or handover.
    update: Option<Arc<UpdateKey>>,
    read_only: Option<String>,
}

#[derive(Clone)]
pub struct Decrypted {
    database: Arc<Database>,
    pub contents: Arc<Contents>,
    pub(crate) access: WriteAccess,
    revision: [u8; 32],
}

/// Watch the parent so an atomic replacement does not detach the watch from the file.
pub struct StoreWatch {
    _watcher: notify::RecommendedWatcher,
}

impl Decrypted {
    /// Authenticate and derive once, off the UI thread.
    pub fn open(database: &Path, key: &StoreKey) -> Result<Self, String> {
        let path = canonical(database)?;
        let bytes = paths::read(&path)?;
        let (database, update) = Self::parse(&path, &bytes, key)?;
        Ok(Self::from_database(database, key, path, update, &bytes))
    }

    pub fn watch(&self, wake: impl Fn() + Send + 'static) -> Option<StoreWatch> {
        use notify::Watcher as _;
        let path = self.access.path.clone();
        let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
            if event.is_ok_and(|event| !event.kind.is_access() && (event.need_rescan() || event.paths.contains(&path))) {
                wake();
            }
        }).ok()?;
        watcher.watch(self.access.path.parent()?, notify::RecursiveMode::NonRecursive).ok()?;
        Some(StoreWatch { _watcher: watcher })
    }

    /// Check the encrypted revision off the UI thread, including changes to just
    /// the password that leave all index entries identical. Never trust mtime alone.
    pub fn refresh(&self, path: &Path) -> Result<Option<Self>, String> {
        if canonical(path)? != self.access.path {
            return Err("The linked KeePass file changed. Reopen it before continuing.".into());
        }
        let bytes = paths::read(&self.access.path)?;
        if self.revision == <[u8; 32]>::from(Sha256::digest(&bytes)) {
            return Ok(None);
        }
        let (database, update) = if self.access.update.is_some() && self.read_only().is_none() {
            let (db, update) = self.access.current(&bytes)?;
            (db, Some(update))
        } else {
            let (db, update) = Self::parse(path, &bytes, self.key())?;
            if db.root().id() != self.access.root {
                return Err("The linked KeePass database was replaced.".into());
            }
            (db, update)
        };
        Ok(Some(Self::from_database(database, self.key(), self.access.path.clone(), update, &bytes)))
    }

    fn parse(path: &Path, bytes: &[u8], key: &StoreKey) -> Result<(Database, Option<Arc<UpdateKey>>), String> {
        let (database, update) = Database::parse_for_update(bytes, key.database_key()).map_err(|err| match err {
            DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) | DatabaseOpenError::Cryptography(_) => "Wrong password or key file.".to_string(),
            err => format!("{}: {err}", path.display()),
        })?;
        Ok((database, update.map(Arc::new)))
    }

    fn from_database(database: Database, key: &StoreKey, path: PathBuf, update: Option<Arc<UpdateKey>>, bytes: &[u8]) -> Self {
        let contents = Arc::new(Contents::read(&database));
        let read_only = database.check_save().err().map(|err| format!("Read-only. {err}"));
        let access = WriteAccess { key: key.clone(), path, root: database.root().id(), update, read_only };
        Self { database: Arc::new(database), contents, access, revision: Sha256::digest(bytes).into() }
    }

    pub fn read_only(&self) -> Option<&str> {
        self.access.read_only.as_deref()
    }

    pub fn key(&self) -> &StoreKey {
        &self.access.key
    }

    pub fn database(&self) -> &Arc<Database> {
        &self.database
    }

    /// Return the verified database so the editor never needs a second refresh.
    pub fn save_host(&self, config: &StoreConfig, old: Option<&str>, alias: &str, password: Option<(&str, &str)>) -> Result<Self, String> {
        let edit = HostChange { old, alias, password };
        edit.write_checked(&Backups::load()?, config, &self.access, Expected::Editor(&self.database)).map(|(_, opened)| opened)
    }
}

impl WriteAccess {
    /// Always authenticate the current file before editing, even if its timestamp is unchanged.
    /// A different KDF salt (e.g. another client saved) requires a normal unlock. Failed
    /// authentication, changed identity or damaged ciphertext must stop the write.
    fn current(&self, bytes: &[u8]) -> Result<(Database, Arc<UpdateKey>), String> {
        if let Some(reason) = &self.read_only {
            return Err(reason.clone());
        }
        let update = self.update.as_ref().ok_or("This database does not support in-place edits.")?;
        match update.verify(bytes) {
            Ok(database) => Ok((database, update.clone())),
            Err(DatabaseOpenError::KdfChanged) => {
                let (database, update) = Decrypted::parse(&self.path, bytes, &self.key)?;
                if database.root().id() != self.root {
                    return Err("The linked KeePass database was replaced. Reopen it before saving.".into());
                }
                Ok((database, update.ok_or("Reopen the KeePass database before saving.")?))
            }
            Err(err) => Err(format!("Could not verify the linked KeePass database ({err}). Reopen it before saving.")),
        }
    }

    /// Save from the terminal with the same unlock that authenticated this file.
    pub(crate) fn save_password(
        &self, config: &StoreConfig, alias: &str, user: &str, password: &str, expected: Expected<'_>,
    ) -> Result<(String, Decrypted), String> {
        let edit = HostChange { old: None, alias, password: Some((user, password)) };
        let (title, updated) = edit.write_checked(&Backups::load()?, config, self, expected)?;
        Ok((title.ok_or("no KeePass entry was saved")?, updated))
    }
}

fn canonical(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize().map_err(|err| format!("{}: {err}", path.display()))
}

/// An entry's title and user name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEntry {
    pub title: String,
    #[serde(default)]
    pub username: String,
}

/// An opened database's group paths and entry names, no secrets.
#[derive(Debug, Clone, Default)]
pub struct Contents {
    /// Every group outside the recycle bin, depth first, starting with the root (`[]`), each with
    /// the entries directly inside it.
    pub groups: Vec<(Vec<String>, Vec<StoredEntry>)>,
}

impl Contents {
    pub fn read(database: &Database) -> Self {
        let recycle_bin = database.recycle_bin().map(|group| group.id());
        let mut contents = Self::default();
        let mut stack = vec![(database.root().id(), Vec::new())];
        while let Some((id, path)) = stack.pop() {
            let Some(group) = database.group(id) else { continue };
            if Some(id) == recycle_bin {
                continue;
            }
            let entries = group
                .entries()
                .filter_map(|entry| {
                    let title = entry.get_title()?.to_string();
                    Some(StoredEntry { title, username: entry.get_username().unwrap_or_default().to_string() })
                })
                .collect();
            let children: Vec<(GroupId, Vec<String>)> = group
                .groups()
                .map(|child| {
                    let mut child_path = path.clone();
                    child_path.push(child.name.clone());
                    (child.id(), child_path)
                })
                .collect();
            stack.extend(children.into_iter().rev());
            contents.groups.push((path, entries));
        }
        contents
    }

    /// Entries in `group`, or `None` when the group does not exist.
    pub fn entries(&self, group: &[String]) -> Option<&[StoredEntry]> {
        self.groups.iter().find(|(path, _)| path == group).map(|(_, entries)| entries.as_slice())
    }
}

/// The entry holding the password of `user` on `alias`: one titled `user@alias`, else one titled
/// `alias`, either with an empty user name or `user`. A password saved for another user is never
/// used.
pub fn find_entry<'a>(entries: &'a [StoredEntry], alias: &str, user: &str) -> Option<&'a StoredEntry> {
    entry_index(entries, alias, user).map(|index| &entries[index])
}

fn entry_index(entries: &[StoredEntry], alias: &str, user: &str) -> Option<usize> {
    let by_title = |title: &str| entries.iter().position(|entry| entry.title == title && (entry.username.is_empty() || entry.username == user));
    by_title(&format!("{user}@{alias}")).or_else(|| by_title(alias))
}

/// The password for `user` on `alias` from the configured group, with the entry's title.
pub fn password(database: &Database, config: &StoreConfig, alias: &str, user: &str) -> Option<(String, Zeroizing<String>)> {
    let group = find_group(database, &config.group)?;
    let group = database.group(group)?;
    let entries: Vec<_> = group.entries().collect();
    let names: Vec<StoredEntry> = entries
        .iter()
        .map(|entry| StoredEntry {
            title: entry.get_title().unwrap_or_default().to_string(),
            username: entry.get_username().unwrap_or_default().to_string(),
        })
        .collect();
    let index = entry_index(&names, alias, user)?;
    let password = entries[index].get_password()?;
    Some((names[index].title.clone(), Zeroizing::new(password.to_string())))
}

/// The group at `path`, names compared exactly (KeePass allows `SSH` next to `ssh`).
fn find_group(database: &Database, path: &[String]) -> Option<GroupId> {
    let mut current = database.root();
    for name in path {
        let id = current.groups().find(|group| &group.name == name)?.id();
        current = database.group(id)?;
    }
    Some(current.id())
}

struct Backups {
    dir: PathBuf,
    keep: usize,
}

impl Backups {
    fn load() -> Result<Self, String> {
        // Both GUI and terminal writers honor the current file, including a
        // change to zero while unlocked. A parse error must not enable copies.
        let settings = crate::settings::Settings::read().map_err(|e| format!("Cannot read backup settings: {e}"))?;
        let data = paths::data_dir().ok_or("no data directory for the backup")?;
        Self::new(&data, settings.keepass_backups).map_err(|e| e.to_string())
    }

    fn new(data: &Path, keep: usize) -> std::io::Result<Self> {
        let dir = data.join("keepass-backups");
        migrate_backups(data, &dir)?;
        Ok(Self { dir, keep })
    }

    fn save(&self, path: &Path, original: &[u8]) -> Result<(), String> {
        paths::backup(&self.dir, path, original, "kdbx", self.keep)
    }
}

/// Move only the old sshore backup directory. Never replace another
/// directory, follow a symlink, or move unrelated files alongside it.
pub fn migrate_backup_dir() -> std::io::Result<()> {
    if let Some(data) = paths::data_dir() {
        migrate_backups(&data, &data.join("keepass-backups"))?;
    }
    Ok(())
}

fn migrate_backups(data: &Path, dir: &Path) -> std::io::Result<()> {
    use std::{fs, io};
    let old = data.join("backups");
    match old.symlink_metadata() {
        Ok(meta) if !meta.is_dir() => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        _ => {}
    }
    if dir.try_exists()? {
        return Ok(());
    }
    for entry in fs::read_dir(&old)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() || entry.path().extension().is_none_or(|ext| ext != "kdbx") {
            return Ok(());
        }
    }
    match fs::rename(&old, dir) {
        Ok(()) => paths::sync_directory(data),
        Err(_) if dir.is_dir() && !old.exists() => Ok(()), // another window moved it
        Err(e) => Err(e),
    }
}

/// Bind a terminal save to the original database and group even when the
/// terminal has to reopen the file after the UI has closed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Destination {
    root: [u8; 16],
    group: [u8; 16],
}

impl Destination {
    pub(crate) fn for_store(database: &Database, config: &StoreConfig) -> Option<Self> {
        let group = find_group(database, &config.group)?;
        Some(Self { root: database.root().id().uuid().into_bytes(), group: group.uuid().into_bytes() })
    }
}

/// Do not turn consent to create an entry into permission to overwrite a
/// password someone else saved between Connect and the terminal prompt.
#[derive(Clone, Copy)]
pub(crate) enum Expected<'a> {
    Editor(&'a Database),
    Any,
    Password { previous: Option<&'a str>, destination: Option<&'a Destination> },
}

/// Renaming a host and updating its password is one change to the shared file.
struct HostChange<'a> {
    old: Option<&'a str>,
    alias: &'a str,
    password: Option<(&'a str, &'a str)>,
}

struct Prepared {
    title: Option<String>,
    updated: Decrypted,
    bytes: Option<Vec<u8>>,
}

impl HostChange<'_> {
    fn renamed(&self, title: &str) -> Option<String> {
        let old = self.old?;
        if title == old {
            return Some(self.alias.to_owned());
        }
        let user = title.strip_suffix(old)?.strip_suffix('@')?;
        (!user.is_empty()).then(|| format!("{user}@{}", self.alias))
    }

    #[cfg(test)]
    fn write(&self, backups: &Backups, config: &StoreConfig, opened: &WriteAccess) -> Result<(Option<String>, Decrypted), String> {
        self.write_checked(backups, config, opened, Expected::Any)
    }

    fn write_checked(
        &self, backups: &Backups, config: &StoreConfig, opened: &WriteAccess, expected: Expected<'_>,
    ) -> Result<(Option<String>, Decrypted), String> {
        let path = &opened.path;
        let _lock = paths::lock_database(path)?;
        for _ in 0..3 {
            if canonical(&config.database)? != *path {
                return Err("The linked KeePass file changed. Reopen it before saving.".into());
            }
            let original = paths::read(path)?;
            let Prepared { title, updated, bytes } = self.merge(config, opened, expected, &original)?;
            if let Some(bytes) = bytes {
                backups.save(path, &original)?;
                if !paths::try_replace(path, &bytes, &original)? {
                    continue;
                }
            }
            return Ok((title, updated));
        }
        Err("KeePass kept changing during the save. No changes were written. Try again.".into())
    }

    /// Replay just this edit onto the latest authenticated revision. Compare
    /// fields we intend to modify against the original snapshot, never against
    /// a failed attempt. Other fields, attachments and history come from disk.
    fn merge(
        &self, config: &StoreConfig, opened: &WriteAccess, expected: Expected<'_>, original: &[u8],
    ) -> Result<Prepared, String> {
        let path = &opened.path;
        let (mut database, update) = opened.current(original)?;
        let group_id = find_group(&database, &config.group)
            .ok_or_else(|| format!("the KeePass group {} no longer exists", display_group(&config.group)))?;
        if let Expected::Editor(base) = expected {
            if find_group(base, &config.group) != Some(group_id) {
                return Err("The KeePass group was replaced. Check the link before saving.".into());
            }
            if self.old.is_some() {
                let affected = |db: &Database| {
                    let mut entries = std::collections::BTreeMap::new();
                    let Some(group) = db.group(group_id) else { return entries };
                    for entry in group.entries() {
                        let title = entry.get_title().unwrap_or_default();
                        if self.renamed(title).is_some() || title == self.alias || title.ends_with(&format!("@{}", self.alias)) {
                            entries.insert(entry.id().to_string(), (title.to_owned(), entry.get_username().unwrap_or_default().to_owned()));
                        }
                    }
                    entries
                };
                if affected(base) != affected(&database) {
                    return Err("The KeePass entries involved in this rename changed. Review them before renaming.".into());
                }
            }
            if let Some((user, new)) = self.password {
                let alias = self.old.unwrap_or(self.alias);
                let before = password(base, config, alias, user);
                let current = password(&database, config, alias, user);
                if current != before && current.as_ref().is_none_or(|(_, p)| p.as_str() != new) {
                    return Err("The KeePass password changed elsewhere. Review it before replacing it.".into());
                }
            }
        }
        if let (Expected::Password { previous, destination }, Some((user, _))) = (expected, self.password) {
            if destination.is_some() && Destination::for_store(&database, config).as_ref() != destination {
                return Err("The KeePass database or group was replaced since connecting. Check the link before saving.".into());
            }
            let current = password(&database, config, self.alias, user);
            let requested = self.password.map(|(_, p)| p);
            let actual = current.as_ref().map(|(_, p)| p.as_str());
            if actual != previous && actual != requested {
                return Err("The KeePass password changed since connecting. Check the entry before replacing it.".into());
            }
        }
        let group = database.group(group_id).ok_or("group vanished")?;
        let mut renamed = Vec::new();
        let mut names = Vec::new();
        let mut ids = Vec::new();
        for entry in group.entries() {
            let title = entry.get_title().unwrap_or_default();
            let title = match self.renamed(title) {
                Some(new) => {
                    renamed.push((entry.id(), new.clone()));
                    new
                }
                None => title.to_owned(),
            };
            ids.push(entry.id());
            names.push(StoredEntry { title, username: entry.get_username().unwrap_or_default().into() });
        }
        // A concurrent writer may already have applied this exact change.
        // Do not add a duplicate history item, backup, or refresh event.
        if renamed.is_empty() {
            let mut title = None;
            if let Some((user, requested)) = self.password
                && let Some(index) = entry_index(&names, self.alias, user)
                && database.entry(ids[index]).is_some_and(|entry| entry.get_password() == Some(requested))
                && names[index].username == user
            {
                title = Some(names[index].title.clone());
            }
            if self.password.is_none() || title.is_some() {
                let updated = Decrypted::from_database(database, &opened.key, path.clone(), Some(update), original);
                return Ok(Prepared { title, updated, bytes: None });
            }
        }

        let mut target = None;
        let mut saved_title = None;
        if let Some((user, password)) = self.password {
            if let Some(index) = entry_index(&names, self.alias, user) {
                let found = &names[index];
                let id = ids[index];
                let mut entry = database.entry_mut(id).ok_or("entry vanished")?;
                entry.edit_tracking(|entry| {
                    if entry.get_title() != Some(&found.title) {
                        entry.set_unprotected(fields::TITLE, found.title.as_str());
                    }
                    entry.set_protected(fields::PASSWORD, password);
                    if found.username.is_empty() {
                        entry.set_unprotected(fields::USERNAME, user);
                    }
                });
                target = Some(id);
                saved_title = Some(found.title.clone());
            } else {
                let title = if names.iter().any(|entry| entry.title == self.alias) { format!("{user}@{}", self.alias) } else { self.alias.to_owned() };
                let mut group = database.group_mut(group_id).ok_or("group vanished")?;
                group.add_entry().edit(|entry| {
                    entry.set_unprotected(fields::TITLE, title.as_str());
                    entry.set_unprotected(fields::USERNAME, user);
                    entry.set_protected(fields::PASSWORD, password);
                });
                saved_title = Some(title);
            }
        }
        for (id, title) in &renamed {
            if Some(*id) != target {
                let mut entry = database.entry_mut(*id).ok_or("entry vanished")?;
                entry.edit_tracking(|entry| entry.set_unprotected(fields::TITLE, title.as_str()));
            }
        }

        let mut written = Vec::new();
        // See docs/kdbx-writes.md. We retain only the KDF salt and its authenticated
        // result across content edits. The writer still generates fresh per-save keys.
        update.save(&database, &mut written).map_err(|err| format!("could not encode the database: {err}"))?;
        let check = update.verify(&written).map_err(|err| format!("the re-encoded database does not open ({err}), so nothing was written"))?;
        let kept = self.password.is_none_or(|(user, expected)| {
            password(&check, config, self.alias, user).is_some_and(|(_, saved)| saved.as_str() == expected)
        });
        if !kept || renamed.iter().any(|(id, title)| check.entry(*id).is_none_or(|entry| entry.get_title() != Some(title))) {
            return Err("the re-encoded database lost the change; nothing was written".into());
        }
        let updated = Decrypted::from_database(check, &opened.key, path.clone(), Some(update), &written);
        Ok(Prepared { title: saved_title, updated, bytes: Some(written) })
    }
}

/// The configured group's entry names, kept outside the database so that sshore knows which
/// hosts have a saved password while the database is locked: the app shows it, and a connection
/// only asks to unlock the database when there is something to unlock it for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Index {
    database: PathBuf,
    group: Vec<String>,
    /// The database file's modification time when recorded; a changed file (a teammate added an
    /// entry) makes the index unknown rather than wrong.
    #[serde(default)]
    modified: Option<u64>,
    #[serde(default)]
    entries: Vec<StoredEntry>,
}

impl Index {
    /// Records the configured group's entries from freshly read `contents`.
    pub fn write(config: &StoreConfig, contents: &Contents) {
        match contents.entries(&config.group) {
            Some(entries) => Self::save(config, entries.to_vec()),
            None => Self::remove(),
        }
    }

    fn save(config: &StoreConfig, entries: Vec<StoredEntry>) {
        let Some(file) = Self::file() else { return };
        let index = Self { database: config.database.clone(), group: config.group.clone(), modified: modified(&config.database), entries };
        if let Ok(text) = toml::to_string(&index) {
            let _ = paths::write_private(&file, text.as_bytes());
        }
    }

    /// The recorded entries, if they were recorded for `config` and the database file has not
    /// changed since.
    pub fn load(config: &StoreConfig) -> Option<Vec<StoredEntry>> {
        let text = std::fs::read_to_string(Self::file()?).ok()?;
        let index: Self = toml::from_str(&text).ok()?;
        let current = index.database == config.database && index.group == config.group && index.modified == modified(&config.database);
        current.then_some(index.entries)
    }

    pub fn remove() {
        if let Some(file) = Self::file() {
            let _ = std::fs::remove_file(file);
        }
    }

    fn file() -> Option<PathBuf> {
        paths::data_dir().map(|dir| dir.join("store-index.toml"))
    }
}

/// The file's modification time in milliseconds.
fn modified(path: &Path) -> Option<u64> {
    let time = std::fs::metadata(path).and_then(|meta| meta.modified()).ok()?;
    time.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_millis() as u64)
}

/// `user@alias` pairs whose passwords the user chose never to save; sshore does not offer again.
pub mod never_save {
    use crate::paths;

    fn file() -> Option<std::path::PathBuf> {
        paths::data_dir().map(|dir| dir.join("never-save"))
    }

    fn key(alias: &str, user: &str) -> String {
        format!("{user}@{alias}")
    }

    pub fn contains(alias: &str, user: &str) -> bool {
        let key = key(alias, user);
        file().and_then(|file| std::fs::read_to_string(file).ok()).is_some_and(|text| text.lines().any(|line| line == key))
    }

    pub fn add(alias: &str, user: &str) -> std::io::Result<()> {
        let file = file().ok_or_else(|| std::io::Error::other("no data directory"))?;
        let mut text = std::fs::read_to_string(&file).unwrap_or_default();
        text.push_str(&key(alias, user));
        text.push('\n');
        paths::write_private(&file, text.as_bytes())
    }
}

/// `SSH / Team`, or `(root)` for the root group.
pub fn display_group(group: &[String]) -> String {
    if group.is_empty() { "(root)".into() } else { group.join(" / ") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(title: &str, username: &str) -> StoredEntry {
        StoredEntry { title: title.into(), username: username.into() }
    }

    #[test]
    fn key_bytes_round_trip() {
        let key = StoreKey::new("secret", None).unwrap();
        let back = StoreKey::from_bytes(&key.to_bytes()).unwrap();
        assert_eq!(*back.0, *key.0);
        assert!(StoreKey::from_bytes(&[1, 0, 0]).is_none());
        assert!(StoreKey::new("", None).is_err());
    }

    #[test]
    fn finds_entries_only_for_the_right_user() {
        let entries = [entry("qnap", "admin"), entry("root@qnap", ""), entry("nas", "")];
        assert_eq!(find_entry(&entries, "qnap", "root").unwrap().title, "root@qnap");
        assert_eq!(find_entry(&entries, "qnap", "admin").unwrap().title, "qnap");
        // saved for admin, never handed to another user
        assert!(find_entry(&entries, "qnap", "guest").is_none());
        // no user name recorded: any user
        assert_eq!(find_entry(&entries, "nas", "guest").unwrap().title, "nas");
        // a user@alias title still has to agree with its user name
        assert!(find_entry(&[entry("deploy@gw", "other")], "gw", "deploy").is_none());
    }

    #[test]
    fn refresh_and_three_way_merge_keep_concurrent_edits_and_reject_password_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("team.kdbx");
        let backups = Backups::new(dir.path(), 1).unwrap();
        let key = StoreKey::new("test", None).unwrap();
        let mut db = Database::new();
        db.config.kdf_config = keepass::config::KdfConfig::Aes { rounds: 10 };
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "nas");
            entry.set_unprotected(fields::USERNAME, "me");
            entry.set_protected(fields::PASSWORD, "base");
        });
        let config = StoreConfig { database: path.clone(), keyfile: None, group: Vec::new() };
        let external_save = |db: &Database| {
            let mut file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
            db.save(&mut file, key.database_key()).unwrap();
            file.persist(&path).unwrap();
        };
        external_save(&db);
        let opened = Decrypted::open(&path, &key).unwrap();
        assert!(opened.refresh(&path).unwrap().is_none());
        let edit = HostChange { old: None, alias: "nas", password: Some(("me", "mine")) };
        let expected = Expected::Editor(opened.database());
        let original = paths::read(&path).unwrap();
        let staged = edit.merge(&config, &opened.access, expected, &original).unwrap();
        // Another client replaces the file, rotates the salt and edits a different
        // field on the same entry while our replacement is already staged.
        let id = db.iter_all_entries().next().unwrap().id();
        db.entry_mut(id).unwrap().edit(|entry| entry.set_unprotected("Notes", "external"));
        external_save(&db);
        assert!(!paths::try_replace(&path, &staged.bytes.unwrap(), &original).unwrap());
        let (_, merged) = edit.write_checked(&backups, &config, &opened.access, expected).unwrap();
        assert!(merged.refresh(&path).unwrap().is_none());
        let latest = opened.refresh(&path).unwrap().unwrap();
        let entry = latest.database().entry(id).unwrap();
        assert_eq!(entry.get("Notes"), Some("external"));
        assert_eq!(entry.get_password(), Some("mine"));
        assert_eq!(entry.historical(0).unwrap().get_password(), Some("base"));
        let saved = paths::read(&path).unwrap();
        edit.write_checked(&backups, &config, &opened.access, expected).unwrap();
        assert_eq!(paths::read(&path).unwrap(), saved, "identical passwords should converge without another write");

        // A password-only change preserves every index entry. Even a matching
        // timestamp must not hide that change from the background refresh.
        let mut other = Database::parse(&saved, key.database_key()).unwrap();
        other.entry_mut(id).unwrap().edit(|entry| entry.set_protected(fields::PASSWORD, "theirs"));
        let time = std::fs::metadata(&path).unwrap().modified().unwrap();
        external_save(&other);
        File::options().write(true).open(&path).unwrap().set_modified(time).unwrap();
        let refreshed = latest.refresh(&path).unwrap().unwrap();
        assert_eq!(refreshed.database().entry(id).unwrap().get_password(), Some("theirs"));
        let theirs = paths::read(&path).unwrap();
        let conflict = edit.write_checked(&backups, &config, &latest.access, Expected::Editor(latest.database()));
        assert!(conflict.err().unwrap().contains("changed elsewhere"));
        assert_eq!(paths::read(&path).unwrap(), theirs);
    }

    #[test]
    fn encrypted_backups_migrate_and_rotate_only_on_a_new_backup() {
        let data = tempfile::tempdir().unwrap();
        let old = data.path().join("backups");
        let path = data.path().join("test.kdbx");
        paths::backup(&old, &path, b"old", "kdbx", 5).unwrap();
        let disabled = Backups::new(data.path(), 0).unwrap();
        let saved = || {
            std::fs::read_dir(data.path().join("keepass-backups")).unwrap().map(|e| std::fs::read(e.unwrap().path()).unwrap()).collect::<Vec<_>>()
        };
        assert!(!old.exists());
        disabled.save(&path, b"disabled").unwrap();
        assert_eq!(saved(), [b"old"]);
        let policy = Backups::new(data.path(), crate::settings::Settings::default().keepass_backups).unwrap();
        policy.save(&path, b"before").unwrap();
        policy.save(&path, b"latest").unwrap();
        assert_eq!(saved(), [b"latest"]);
        std::fs::create_dir(&old).unwrap();
        std::fs::write(old.join("other.kdbx"), b"keep").unwrap();
        Backups::new(data.path(), 1).unwrap();
        assert_eq!(saved(), [b"latest"]);
        assert_eq!(std::fs::read(old.join("other.kdbx")).unwrap(), b"keep");
    }

    #[test]
    fn simultaneous_writers_preserve_distinct_entries_and_reject_stale_consent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.kdbx");
        let backups = Backups::new(dir.path(), 5).unwrap();
        let key = StoreKey::new("test", None).unwrap();
        let mut db = Database::new();
        db.config.kdf_config = keepass::config::KdfConfig::Aes { rounds: 10 };
        db.save(&mut File::create(&path).unwrap(), key.database_key()).unwrap();
        let config = StoreConfig { database: path.clone(), keyfile: None, group: Vec::new() };
        let initial = Decrypted::open(&path, &key).unwrap();
        let start = std::sync::Barrier::new(4);
        let write = |alias: &str| {
            start.wait();
            let edit = HostChange { old: None, alias, password: Some(("me", "first")) };
            edit.write_checked(&backups, &config, &initial.access, Expected::Password { previous: None, destination: None }).unwrap();
        };
        std::thread::scope(|scope| {
            for alias in ["one", "two", "three", "four"] {
                scope.spawn(move || write(alias));
            }
        });
        let latest = paths::read(&path).unwrap();
        let db = Database::parse(&latest, key.database_key()).unwrap();
        assert_eq!(db.num_entries(), 4);
        let mut counts = Vec::new();
        for backup in std::fs::read_dir(&backups.dir).unwrap() {
            let bytes = paths::read(&backup.unwrap().path()).unwrap();
            counts.push(Database::parse(&bytes, key.database_key()).unwrap().num_entries());
        }
        counts.sort();
        assert_eq!(counts, [0, 1, 2, 3]);
        let edit = HostChange { old: None, alias: "one", password: Some(("me", "replacement")) };
        let other = Destination::for_store(&Database::new(), &config).unwrap();
        let mismatched = Expected::Password { previous: Some("first"), destination: Some(&other) };
        assert!(edit.write_checked(&backups, &config, &initial.access, mismatched).is_err());
        for stale in [None, Some("different")] {
            assert!(edit.write_checked(&backups, &config, &initial.access, Expected::Password { previous: stale, destination: None }).is_err());
            assert_eq!(paths::read(&path).unwrap(), latest);
        }
        edit.write_checked(&backups, &config, &initial.access, Expected::Password { previous: Some("first"), destination: None }).unwrap();
        let updated = Decrypted::open(&path, &key).unwrap();
        assert_eq!(password(updated.database(), &config, "one", "me").unwrap().1.as_str(), "replacement");
    }

    #[test]
    fn legacy_database_is_read_only_at_open() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/keepass/tests/resources/test_db_with_password.kdbx");
        let key = StoreKey::new("demopass", None).unwrap();
        let db = Decrypted::open(&path, &key).unwrap();
        assert!(db.read_only().unwrap().contains("KDBX3.1"));
        assert!(!db.contents.groups.is_empty());
    }

    #[test]
    fn saves_kdbx40_without_upgrading() {
        save_and_rename(0);
    }

    #[test]
    fn saves_kdbx41_without_downgrading() {
        save_and_rename(1);
    }

    fn save_and_rename(minor: u16) {
        let dir = std::env::temp_dir().join(format!("sshore-store-{}-{minor}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("team.kdbx");
        let key = StoreKey::new("test", None).unwrap();
        let mut database = Database::new();
        database.config.version = keepass::DatabaseVersion::KDB4(minor);
        // a sibling differing only in case must not be mistaken for the configured group
        database.root_mut().add_group().edit(|group| group.name = "ssh".into());
        database.root_mut().add_group().edit(|group| group.name = "SSH".into());
        let mut bytes = Vec::new();
        database.save(&mut bytes, key.database_key()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        let config = StoreConfig { database: path.clone(), keyfile: None, group: vec!["SSH".into()] };

        let backups = Backups::new(&dir, 5).unwrap();
        let session = Decrypted::open(&path, &key).unwrap();
        let save = |user, password, cached: &Decrypted| {
            HostChange { old: None, alias: "nas", password: Some((user, password)) }.write(&backups, &config, &cached.access).unwrap()
        };
        let (first, cached) = save("admin", "first", &session);
        assert_eq!(first.as_deref(), Some("nas"));
        let (second, cached) = save("admin", "second", &cached);
        assert_eq!(second.as_deref(), Some("nas"));
        // another user on the same alias gets its own entry
        let (third, stale) = save("root", "third", &cached);
        assert_eq!(third.as_deref(), Some("root@nas"));
        assert_eq!(std::fs::read_dir(&backups.dir).unwrap().count(), 3);

        let opened = Database::open(&mut File::open(&path).unwrap(), key.database_key()).unwrap();
        assert_eq!(password(&opened, &config, "nas", "admin").unwrap().1.as_str(), "second");
        assert_eq!(password(&opened, &config, "nas", "root").unwrap().1.as_str(), "third");
        let entries = Contents::read(&opened).entries(&config.group).unwrap().to_vec();
        assert_eq!(entries.len(), 2);
        assert!(Contents::read(&opened).entries(&["ssh".to_string()]).unwrap().is_empty());
        let nas = opened.iter_all_entries().find(|entry| entry.get_title() == Some("nas")).unwrap();
        assert_eq!(nas.historical(0).unwrap().get_password(), Some("first"));

        // A separate writer changes the file. The editor must keep that change while
        // updating the password and renaming both matching entries in a single write.
        HostChange { old: None, alias: "nas-old", password: Some(("admin", "other")) }.write(&backups, &config, &stale.access).unwrap();
        // Another client rotates the salt. The editor must derive again, retaining their changes.
        let other = Database::open(&mut File::open(&path).unwrap(), key.database_key()).unwrap();
        let mut rotated = Vec::new();
        other.save(&mut rotated, key.database_key()).unwrap();
        assert!(matches!(stale.access.update.as_ref().unwrap().verify(&rotated), Err(DatabaseOpenError::KdfChanged)));
        std::fs::write(&path, rotated).unwrap();
        let edit = HostChange { old: Some("nas"), alias: "storage", password: Some(("admin", "new")) };
        let (_, updated) = edit.write(&backups, &config, &stale.access).unwrap();
        let committed = paths::read(&path).unwrap();
        assert!(updated.access.update.as_ref().unwrap().verify(&committed).is_ok());
        assert_eq!(std::fs::read_dir(&backups.dir).unwrap().count(), 5);
        let no_match = HostChange { old: Some("absent"), alias: "other", password: None };
        no_match.write(&backups, &config, &updated.access).unwrap();
        assert_eq!(committed, paths::read(&path).unwrap());
        assert_eq!(password(updated.database(), &config, "storage", "admin").unwrap().1.as_str(), "new");
        let entry = updated.database().iter_all_entries().find(|entry| entry.get_title() == Some("storage")).unwrap();
        assert_eq!(entry.historical(0).unwrap().get_password(), Some("second"));
        let opened = Database::open(&mut File::open(&path).unwrap(), key.database_key()).unwrap();
        assert_eq!(opened.config.version, database.config.version);
        if minor == 0 {
            let xml = Database::get_xml(&mut File::open(&path).unwrap(), key.database_key()).unwrap();
            assert!(!String::from_utf8(xml).unwrap().contains("<QualityCheck"));
        }
        assert_eq!(password(&opened, &config, "storage", "root").unwrap().1.as_str(), "third");
        assert!(password(&opened, &config, "nas", "admin").is_none());
        assert_eq!(password(&opened, &config, "nas-old", "admin").unwrap().1.as_str(), "other");

        // An unlock for the old file must never authorize a replacement, even when
        // the other database uses exactly the same password and KDF configuration.
        let replacement = Database::with_config(opened.config.clone());
        let mut bytes = Vec::new();
        replacement.save(&mut bytes, key.database_key()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(edit.write(&backups, &config, &updated.access).err().unwrap().contains("replaced"));
        assert_eq!(paths::read(&path).unwrap(), bytes);

        bytes.clear();
        opened.save(&mut bytes, StoreKey::new("new key", None).unwrap().database_key()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        assert!(edit.write(&backups, &config, &updated.access).is_err());
        assert_eq!(paths::read(&path).unwrap(), bytes);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
