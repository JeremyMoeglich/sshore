//! The linked KeePass database: where it is, its key, reading host passwords from it and saving
//! them into it.
//!
//! The database is often shared by a team, so writing is careful: it re-reads the file right
//! before changing it, touches only the one entry (keeping its previous password in the entry's
//! history, as KeePass does), checks that the result opens again, keeps a backup copy of the
//! previous file in sshore's data directory, and replaces the file atomically. Only KDBX 4 files
//! are written.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use keepass::db::{EntryId, GroupId, fields};
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use keepass::{CURRENT_TARGET_DATABASE_VERSION, Database, DatabaseKey};
use serde::{Deserialize, Serialize};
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

/// Decrypts the database. Slow by design (the key derivation takes about a second), so call it
/// off the UI thread.
pub fn open(database: &Path, key: &StoreKey) -> Result<Database, String> {
    let bytes = std::fs::read(database).map_err(|err| format!("{}: {err}", database.display()))?;
    decrypt(database, &bytes, key)
}

fn decrypt(database: &Path, bytes: &[u8], key: &StoreKey) -> Result<Database, String> {
    Database::open(&mut &bytes[..], key.database_key()).map_err(|err| match err {
        // KDBX 4 detects a wrong key by the header HMAC, KDBX 3 only by failing to decrypt
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) | DatabaseOpenError::Cryptography(_) => {
            "Wrong password or key file.".to_string()
        }
        err => format!("{}: {err}", database.display()),
    })
}

/// An unlocked database as the app holds it: decrypted, with the overview of its groups.
#[derive(Clone)]
pub struct Decrypted {
    pub database: std::sync::Arc<Database>,
    pub contents: Contents,
}

impl Decrypted {
    /// [`open`]s the database and reads its overview. Slow, so call it off the UI thread.
    pub fn open(database: &Path, key: &StoreKey) -> Result<Self, String> {
        let database = open(database, key)?;
        let contents = Contents::read(&database);
        Ok(Self { database: std::sync::Arc::new(database), contents })
    }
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
    let with_user = format!("{user}@{alias}");
    let for_user = |entry: &&StoredEntry| entry.username.is_empty() || entry.username == user;
    entries
        .iter()
        .filter(for_user)
        .find(|entry| entry.title == with_user)
        .or_else(|| entries.iter().filter(for_user).find(|entry| entry.title == alias))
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
    let found = find_entry(&names, alias, user)?;
    let index = names.iter().position(|entry| std::ptr::eq(entry, found))?;
    let password = entries[index].get_password()?;
    Some((found.title.clone(), Zeroizing::new(password.to_string())))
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

/// Saves `password` for `user` on `alias` into the configured group and returns the entry's
/// title. Updates the entry [`find_entry`] picks (its old password goes to its history), or adds
/// one titled `alias`, or `user@alias` when an `alias` entry for another user exists.
pub fn save_password(config: &StoreConfig, key: &StoreKey, alias: &str, user: &str, password: &str) -> Result<String, String> {
    let backups = paths::data_dir().ok_or("no data directory for the backup")?.join("backups");
    save_password_backing_up_to(&backups, config, key, alias, user, password)
}

fn save_password_backing_up_to(backups: &Path, config: &StoreConfig, key: &StoreKey, alias: &str, user: &str, password: &str) -> Result<String, String> {
    let change = |database: &mut Database, group_id: GroupId, entries: &[(EntryId, StoredEntry)]| {
        let names: Vec<StoredEntry> = entries.iter().map(|(_, name)| name.clone()).collect();
        Ok(match find_entry(&names, alias, user) {
            Some(found) => {
                let id = entries.iter().find(|(_, name)| name == found).map(|(id, _)| *id).expect("found among them");
                let mut entry = database.entry_mut(id).ok_or("entry vanished")?;
                entry.edit_tracking(|entry| {
                    entry.set_protected(fields::PASSWORD, password);
                    if found.username.is_empty() {
                        entry.set_unprotected(fields::USERNAME, user);
                    }
                });
                found.title.clone()
            }
            None => {
                let title = if names.iter().any(|entry| entry.title == alias) { format!("{user}@{alias}") } else { alias.to_string() };
                let mut group = database.group_mut(group_id).ok_or("group vanished")?;
                group.add_entry().edit(|entry| {
                    entry.set_unprotected(fields::TITLE, title.as_str());
                    entry.set_unprotected(fields::USERNAME, user);
                    entry.set_protected(fields::PASSWORD, password);
                });
                title
            }
        })
    };
    let kept = |check: &Database| self::password(check, config, alias, user).is_some_and(|(_, saved)| saved.as_str() == password);
    modify(backups, config, key, change, kept)
}

/// Renames the entries of host `old` (titled `old` or `user@old`) in the configured group to
/// `new`, after the host was renamed, and returns their new titles.
pub fn rename_host(config: &StoreConfig, key: &StoreKey, old: &str, new: &str) -> Result<Vec<String>, String> {
    let backups = paths::data_dir().ok_or("no data directory for the backup")?.join("backups");
    rename_host_backing_up_to(&backups, config, key, old, new)
}

fn rename_host_backing_up_to(backups: &Path, config: &StoreConfig, key: &StoreKey, old: &str, new: &str) -> Result<Vec<String>, String> {
    let renamed = |title: &str| -> Option<String> {
        if title == old {
            return Some(new.to_string());
        }
        title.strip_suffix(old).and_then(|user| user.strip_suffix('@')).filter(|user| !user.is_empty()).map(|user| format!("{user}@{new}"))
    };
    let change = |database: &mut Database, _: GroupId, entries: &[(EntryId, StoredEntry)]| {
        let mut titles = Vec::new();
        for (id, name) in entries {
            let Some(title) = renamed(&name.title) else { continue };
            let mut entry = database.entry_mut(*id).ok_or("entry vanished")?;
            entry.edit_tracking(|entry| entry.set_unprotected(fields::TITLE, title.as_str()));
            titles.push(title);
        }
        Ok(titles)
    };
    let gone = |check: &Database| {
        let titles: Vec<String> = find_group(check, &config.group)
            .and_then(|group| check.group(group))
            .map(|group| group.entries().map(|entry| entry.get_title().unwrap_or_default().to_string()).collect())
            .unwrap_or_default();
        !titles.iter().any(|title| renamed(title).is_some())
    };
    modify(backups, config, key, change, gone)
}

/// Changes the configured group of the database with `change`, then writes it back safely:
/// through symlinks, re-read first, only in the format it already has, checked to open again and
/// to pass `verify`, the previous file backed up, replaced atomically unless it changed meanwhile.
fn modify<T>(
    backups: &Path,
    config: &StoreConfig,
    key: &StoreKey,
    change: impl FnOnce(&mut Database, GroupId, &[(EntryId, StoredEntry)]) -> Result<T, String>,
    verify: impl FnOnce(&Database) -> bool,
) -> Result<T, String> {
    // through a symlink, the shared file it points to is the one to change
    let path = &config.database.canonicalize().map_err(|err| format!("{}: {err}", config.database.display()))?;
    let original = paths::read(path)?;
    let mut database = decrypt(path, &original, key)?;
    if database.config.version != CURRENT_TARGET_DATABASE_VERSION {
        return Err(format!(
            "{} is in the {} format; sshore only writes {CURRENT_TARGET_DATABASE_VERSION} (KeePassXC 2.7+, KeePass 2.48+), and does not convert a shared database on its own.",
            path.display(),
            database.config.version
        ));
    }
    let group_id = find_group(&database, &config.group)
        .ok_or_else(|| format!("the KeePass group {} no longer exists", display_group(&config.group)))?;
    let entries: Vec<(EntryId, StoredEntry)> = database
        .group(group_id)
        .map(|group| {
            group
                .entries()
                .map(|entry| {
                    let name = StoredEntry {
                        title: entry.get_title().unwrap_or_default().to_string(),
                        username: entry.get_username().unwrap_or_default().to_string(),
                    };
                    (entry.id(), name)
                })
                .collect()
        })
        .unwrap_or_default();
    let result = change(&mut database, group_id, &entries)?;

    let mut written = Vec::new();
    database.save(&mut written, key.database_key()).map_err(|err| format!("could not encode the database: {err}"))?;
    // never replace a team's database with something that does not open again
    let check = decrypt(path, &written, key).map_err(|err| format!("the re-encoded database does not open ({err}); nothing was written"))?;
    if !verify(&check) {
        return Err("the re-encoded database lost the change; nothing was written".into());
    }
    paths::backup(backups, path, &original, "kdbx", 5)?;
    paths::replace(path, &written, &original)?;
    Ok(result)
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

    /// Records an entry sshore just saved. Without an index there is nothing to add to: a partial
    /// one would hide the other saved passwords.
    pub fn add(config: &StoreConfig, entry: StoredEntry) {
        let Some(mut entries) = Self::load(config) else { return };
        if !entries.contains(&entry) {
            entries.push(entry);
        }
        Self::save(config, entries);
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
    fn saves_into_the_group_and_keeps_history() {
        let dir = std::env::temp_dir().join(format!("sshore-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("team.kdbx");
        let key = StoreKey::new("test", None).unwrap();
        let mut database = Database::new();
        // a sibling differing only in case must not be mistaken for the configured group
        database.root_mut().add_group().edit(|group| group.name = "ssh".into());
        database.root_mut().add_group().edit(|group| group.name = "SSH".into());
        let mut bytes = Vec::new();
        database.save(&mut bytes, key.database_key()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        let config = StoreConfig { database: path.clone(), keyfile: None, group: vec!["SSH".into()] };

        let backups = dir.join("backups");
        let save = |user, password| save_password_backing_up_to(&backups, &config, &key, "nas", user, password).unwrap();
        assert_eq!(save("admin", "first"), "nas");
        assert_eq!(save("admin", "second"), "nas");
        // another user on the same alias gets its own entry
        assert_eq!(save("root", "third"), "root@nas");
        assert_eq!(std::fs::read_dir(&backups).unwrap().count(), 3);

        let opened = open(&path, &key).unwrap();
        assert_eq!(password(&opened, &config, "nas", "admin").unwrap().1.as_str(), "second");
        assert_eq!(password(&opened, &config, "nas", "root").unwrap().1.as_str(), "third");
        let entries = Contents::read(&opened).entries(&config.group).unwrap().to_vec();
        assert_eq!(entries.len(), 2);
        assert!(Contents::read(&opened).entries(&["ssh".to_string()]).unwrap().is_empty());
        let nas = opened.iter_all_entries().find(|entry| entry.get_title() == Some("nas")).unwrap();
        assert_eq!(nas.historical(0).unwrap().get_password(), Some("first"));

        // renaming the host takes both entries along, and only them
        save_password_backing_up_to(&backups, &config, &key, "nas-old", "admin", "other").unwrap();
        let titles = rename_host_backing_up_to(&backups, &config, &key, "nas", "storage").unwrap();
        assert_eq!(titles, ["storage", "root@storage"]);
        let opened = open(&path, &key).unwrap();
        assert_eq!(password(&opened, &config, "storage", "root").unwrap().1.as_str(), "third");
        assert!(password(&opened, &config, "nas", "admin").is_none());
        assert_eq!(password(&opened, &config, "nas-old", "admin").unwrap().1.as_str(), "other");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
