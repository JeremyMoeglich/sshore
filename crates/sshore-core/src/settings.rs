//! sshore's own settings (not ssh's).

use serde::{Deserialize, Serialize};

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
    /// Hours the database key stays in the system keyring after unlocking, so later starts and
    /// connections unlock without asking. 0 keeps it only while sshore runs.
    pub remember_hours: u32,
    /// The linked KeePass database, if any.
    pub store: Option<StoreConfig>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { terminal: String::new(), editor: String::new(), remember_hours: 8, store: None }
    }
}

impl Settings {
    pub fn load() -> Self {
        paths::settings_dir()
            .and_then(|dir| std::fs::read_to_string(dir.join("settings.toml")).ok())
            .and_then(|text| toml::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let dir = paths::settings_dir().ok_or_else(|| std::io::Error::other("no settings directory"))?;
        std::fs::create_dir_all(&dir)?;
        let text = toml::to_string(self).map_err(std::io::Error::other)?;
        std::fs::write(dir.join("settings.toml"), text)
    }
}
