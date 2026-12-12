//! sshore's own settings (not ssh's).

use serde::{Deserialize, Serialize};

use crate::keyring::Retention;
use crate::paths;
use crate::store::StoreConfig;

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// The linked KeePass database, if any.
    pub store: Option<StoreConfig>,
}

impl Settings {
    pub fn load() -> Self {
        let mut settings: Self = paths::settings_dir()
            .and_then(|dir| std::fs::read_to_string(dir.join("settings.toml")).ok())
            .and_then(|text| toml::from_str(&text).ok())
            .unwrap_or_default();
        // A shared settings file can come from a machine with a different
        // keyring. Never substitute persistence for an unavailable timer.
        if settings.store.is_some() && matches!(settings.keepass_unlock, Retention::Timed { .. }) && !crate::keyring::supports_timeout() {
            settings.keepass_unlock = Retention::MemoryOnly;
        }
        settings
    }

    pub fn save(&self) -> std::io::Result<()> {
        let dir = paths::settings_dir().ok_or_else(|| std::io::Error::other("no settings directory"))?;
        std::fs::create_dir_all(&dir)?;
        let text = toml::to_string(self).map_err(std::io::Error::other)?;
        std::fs::write(dir.join("settings.toml"), text)
    }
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
