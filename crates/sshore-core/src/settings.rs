//! sshore's own settings (not ssh's).

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Item, Table, TableLike};

use crate::keyring::Retention;
use crate::paths;
use crate::store::StoreConfig;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Terminal command template; `{cmd}` is replaced by the command to run, as separate
    /// arguments. Empty means detect the terminal automatically.
    pub terminal: String,
    /// Editor command template; `{file}` is replaced by the file to edit. Empty means the
    /// system's default application for the file.
    pub editor: String,
    /// How long a successful interactive KeePass unlock may be reused.
    #[serde(alias = "remember_hours", deserialize_with = "retention")]
    pub keepass_unlock: Retention,
    /// Number of encrypted pre-write copies per database. Zero disables backups.
    pub keepass_backups: usize,
    /// The linked KeePass database, if any.
    pub store: Option<StoreConfig>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { terminal: String::new(), editor: String::new(), keepass_unlock: Retention::default(), keepass_backups: 1, store: None }
    }
}

fn file() -> io::Result<PathBuf> {
    paths::settings_dir().map(|dir| dir.join("settings.toml")).ok_or_else(|| io::Error::other("no settings directory"))
}

impl Settings {
    pub(crate) fn read() -> io::Result<Self> {
        match std::fs::read_to_string(file()?) {
            Ok(text) => toml::from_str(&text).map_err(io::Error::other),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn load() -> Self {
        let mut settings = Self::read().unwrap_or_default();
        // A shared settings file can come from a machine with a different
        // keyring. Never substitute persistence for an unavailable timer.
        if settings.store.is_some() && matches!(settings.keepass_unlock, Retention::Timed { .. }) && !crate::keyring::supports_timeout() {
            settings.keepass_unlock = Retention::MemoryOnly;
        }
        settings
    }

    /// First GUI launch only. Never reformat, repair or annotate an existing file here.
    pub fn initialize() -> io::Result<()> {
        Self::initialize_at(&file()?)
    }

    fn initialize_at(path: &Path) -> io::Result<()> {
        if path.try_exists()? {
            return Ok(());
        }
        match Self::default().create(path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }

    fn create(&self, path: &Path) -> io::Result<()> {
        std::fs::create_dir_all(path.parent().unwrap())?;
        paths::atomic(path, self.render(None)?.as_bytes(), true)
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_at(&file()?)
    }

    fn save_at(&self, path: &Path) -> io::Result<()> {
        let path = match path.canonicalize() {
            Ok(path) => path,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return self.create(path),
            Err(e) => return Err(e),
        };
        let original = std::fs::read_to_string(&path)?;
        let text = self.render(Some(&original))?;
        if text != original {
            paths::replace(&path, text.as_bytes(), original.as_bytes()).map_err(io::Error::other)?;
        }
        Ok(())
    }

    fn render(&self, original: Option<&str>) -> io::Result<String> {
        let (mut doc, old) = match original {
            Some(text) => (text.parse::<DocumentMut>().map_err(io::Error::other)?, toml::from_str::<Self>(text).map_err(io::Error::other)?),
            None => (DocumentMut::new(), Self::default()),
        };
        let fresh = original.is_none();
        let root = doc.as_table_mut();
        if fresh || self.terminal != old.terminal {
            set(root, "terminal", &self.terminal, "# Terminal command. Use {cmd} for the SSH command, or leave empty for automatic detection.\n")?;
        }
        if fresh || self.editor != old.editor {
            set(root, "editor", &self.editor, "\n# Editor command. Use {file} and optionally {line}, or leave empty for the system default.\n")?;
        }
        if fresh || self.keepass_unlock != old.keepass_unlock {
            if let Some((key, item)) = root.remove_entry("remember_hours") {
                root.insert("keepass_unlock", item);
                *root.key_mut("keepass_unlock").unwrap().leaf_decor_mut() = key.leaf_decor().clone();
            }
            // Older versions emitted [keepass_unlock.timed] as a separate table.
            if let Retention::Timed { minutes } = self.keepass_unlock
                && let Some(timed) = root.get_mut("keepass_unlock").and_then(|v| v.get_mut("timed")).and_then(Item::as_table_like_mut)
            {
                set(timed, "minutes", &minutes, "")?;
            } else {
                set(root, "keepass_unlock", &self.keepass_unlock,
                    "\n# KeePass unlock mode. Use \"memory_only\" until lock or exit, or \"persistent\" to save the key in the OS credential store.\n# Linux with kernel key expiry also supports { timed = { minutes = 480 } }.\n")?;
            }
        }
        // This preference is edited only in TOML. An older window saving
        // another setting must never undo a manual opt-out.
        if fresh {
            set(root, "keepass_backups", &self.keepass_backups,
                "\n# Encrypted copies kept per database in keepass-backups. Set to 0 to stop creating copies.\n# Old copies may still open with an old master password.\n")?;
        }
        if self.store != old.store {
            if let Some(store) = &self.store {
                if !root.contains_key("store") {
                    let mut table = Table::new();
                    table.decor_mut().set_prefix("\n# Linked KeePass database. Keep passwords out of this file.\n");
                    root.insert("store", Item::Table(table));
                }
                let item = root.get_mut("store").unwrap();
                let inline = item.is_inline_table();
                let table = item.as_table_like_mut().ok_or_else(|| io::Error::other("expected a store table"))?;
                let before = old.store.as_ref();
                if before.map(|s| &s.database) != Some(&store.database) {
                    set(table, "database", &store.database, if inline { "" } else { "# Path to the .kdbx file.\n" })?;
                }
                if let Some(keyfile) = &store.keyfile {
                    if before.and_then(|s| s.keyfile.as_ref()) != Some(keyfile) {
                        set(table, "keyfile", keyfile, if inline { "" } else { "# Optional path to the key file.\n" })?;
                    }
                } else {
                    table.remove("keyfile");
                }
                if before.map(|s| &s.group) != Some(&store.group) {
                    set(table, "group", &store.group, if inline { "" } else { "# Group names from the root down. Use [] for the root.\n" })?;
                }
            } else {
                root.remove("store");
            }
        }
        let text = doc.to_string();
        if original.is_some_and(|s| s.contains("\r\n")) {
            Ok(text.replace("\r\n", "\n").replace('\n', "\r\n"))
        } else {
            Ok(text)
        }
    }
}

// Comments belong to the user once a key exists, even if they removed the
// default comment. Replace just its value, keeping surrounding formatting.
fn set(table: &mut dyn TableLike, name: &str, value: &impl Serialize, comment: &str) -> io::Result<()> {
    let mut value = value.serialize(toml_edit::ser::ValueSerializer::new()).map_err(io::Error::other)?;
    if let Some((mut key, item)) = table.get_key_value_mut(name) {
        if let Some(old) = item.as_value() {
            *value.decor_mut() = old.decor().clone();
        } else if let Some(header) = item.get("timed").and_then(Item::as_table) {
            if let Some(prefix) = header.decor().prefix() {
                key.leaf_decor_mut().set_prefix(prefix.clone());
            }
            if let Some(suffix) = header.decor().suffix() {
                value.decor_mut().set_suffix(suffix.clone());
            }
        }
        *item = Item::Value(value);
    } else {
        table.insert(name, Item::Value(value));
        if !comment.is_empty() {
            table.key_mut(name).unwrap().leaf_decor_mut().set_prefix(comment);
        }
    }
    Ok(())
}

// Earlier versions wrote an integer number of hours. In particular zero
// meant process-only. Never migrate an existing installation to persistence.
fn retention<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Retention, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Hours(u32),
        Mode(Retention),
    }
    Ok(match Value::deserialize(input)? {
        Value::Hours(hours) => hours.checked_mul(60).and_then(Retention::timed).unwrap_or(Retention::MemoryOnly),
        Value::Mode(Retention::Timed { minutes }) => Retention::timed(minutes).unwrap_or(Retention::MemoryOnly),
        Value::Mode(mode) => mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn first_launch_writes_comments_once_and_never_repairs_existing_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sshore/settings.toml");
        Settings::initialize_at(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(toml::from_str::<Settings>(&text).unwrap(), Settings::default());
        assert!(text.contains("# Terminal command") && text.contains("keepass_backups = 1"));
        assert!(!text.contains("[store]"));
        for existing in ["", "editor = 'custom'\n", "editor = [bad"] {
            fs::write(&path, existing).unwrap();
            Settings::initialize_at(&path).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), existing);
        }
        assert!(Settings::default().save_at(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "editor = [bad");
    }

    #[test]
    fn comments_only_appear_on_new_keys_and_respect_manual_edits() {
        let existing = "# My editor\neditor = 'kate' # keep this\nextra = true\nkeepass_backups = 0\n";
        let mut settings: Settings = toml::from_str(existing).unwrap();
        settings.editor = "code".into();
        settings.terminal = "kitty {cmd}".into();
        settings.store = Some(StoreConfig { database: "db.kdbx".into(), keyfile: None, group: vec!["SSH".into()] });
        let linked = settings.render(Some(existing)).unwrap();
        assert!(linked.starts_with("# My editor\neditor = \"code\" # keep this\nextra = true\nkeepass_backups = 0\n"));
        assert!(linked.contains("# Terminal command") && linked.contains("# Linked KeePass"));
        assert!(!linked.contains("# Editor command") && !linked.contains("keepass_unlock"));
        assert_eq!(toml::from_str::<Settings>(&linked).unwrap(), settings);
        let edited = linked.lines().filter(|l| !l.starts_with("# Terminal")).collect::<Vec<_>>().join("\n");
        settings.terminal = "foot".into();
        settings.store.as_mut().unwrap().keyfile = Some("key".into());
        let changed = settings.render(Some(&edited)).unwrap();
        assert!(!changed.contains("# Terminal command"));
        assert!(changed.contains("# Optional path"));
        assert_eq!(toml::from_str::<Settings>(&changed).unwrap(), settings);
        settings.store = None;
        assert!(!settings.render(Some(&changed)).unwrap().contains("[store]"));
    }

    #[test]
    fn unrelated_gui_save_respects_live_backup_opt_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let mut settings = Settings::default();
        settings.create(&path).unwrap();
        fs::write(&path, "keepass_backups = 0 # no copies\r\n").unwrap();
        settings.editor = "code".into();
        settings.save_at(&path).unwrap();
        let text = fs::read_to_string(path).unwrap();
        assert!(text.starts_with("keepass_backups = 0 # no copies\r\n"));
        assert_eq!(toml::from_str::<Settings>(&text).unwrap().keepass_backups, 0);
    }

    #[test]
    fn older_unlock_forms_preserve_comments_during_changes() {
        for original in ["# policy\nremember_hours = 1 # personal\n", "# policy\n[keepass_unlock.timed] # personal\nminutes = 60\n"] {
            let mut settings: Settings = toml::from_str(original).unwrap();
            settings.keepass_unlock = Retention::MemoryOnly;
            let text = settings.render(Some(original)).unwrap();
            assert!(text.contains("# policy") && text.contains("# personal"), "{text}");
            assert!(!text.contains("# KeePass unlock mode"));
            assert_eq!(toml::from_str::<Settings>(&text).unwrap(), settings);
        }
    }

    #[test]
    fn old_hours_and_explicit_modes() {
        for (hours, expected) in [(0, Retention::MemoryOnly), (8, Retention::Timed { minutes: 480 }), (u32::MAX, Retention::MemoryOnly)] {
            let settings: Settings = toml::from_str(&format!("remember_hours = {hours}\neditor = 'edit'")).unwrap();
            assert_eq!(settings.keepass_unlock, expected);
            assert_eq!(settings.editor, "edit");
        }
        for mode in [Retention::MemoryOnly, Retention::Persistent, Retention::Timed { minutes: 45 }] {
            let settings = Settings { keepass_unlock: mode, ..Settings::default() };
            let text = toml::to_string(&settings).unwrap();
            assert!(!text.contains("remember_hours"));
            assert_eq!(toml::from_str::<Settings>(&text).unwrap(), settings);
        }
    }
}
