//! Keeping the database key between runs, only where the system offers memory-only storage that
//! expires by itself: the Linux kernel keyring. Elsewhere nothing is kept.

use std::path::Path;

use crate::store::StoreKey;

/// Whether keys can be kept on this system at all.
pub const SUPPORTED: bool = cfg!(target_os = "linux");

#[cfg(target_os = "linux")]
mod imp {
    use linux_keyutils::{KeyError, KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, Permission};

    /// The user keyring, linked into this process's session keyring so the keys added to it are
    /// "possessed" and their timeout and permissions can be set. pam_keyinit links it at login,
    /// but sessions started otherwise (su, some service managers) lack the link.
    fn user_keyring() -> Result<KeyRing, KeyError> {
        let user = KeyRing::from_special_id(KeyRingIdentifier::User, false)?;
        if let Ok(session) = KeyRing::from_special_id(KeyRingIdentifier::Session, true) {
            let _ = session.link_keyring(user);
        }
        Ok(user)
    }

    pub fn store(description: &str, secret: &[u8], seconds: usize) -> Result<(), String> {
        let ring = user_keyring().map_err(|err| format!("kernel keyring: {err}"))?;
        let key = ring.add_key(description, secret).map_err(|err| format!("kernel keyring: {err}"))?;
        key.set_timeout(seconds).map_err(|err| format!("kernel keyring: {err}"))?;
        // Readable by the user's other processes (e.g. `sshore askpass` in a terminal), even when
        // they do not share this session keyring.
        let perms = KeyPermissionsBuilder::builder().posessor(Permission::ALL).user(Permission::ALL).build();
        key.set_perms(perms).map_err(|err| format!("kernel keyring: {err}"))
    }

    pub fn load(description: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let key = user_keyring().ok()?.search(description).ok()?;
        key.read_to_vec().ok().map(zeroize::Zeroizing::new)
    }

    pub fn remove(description: &str) {
        if let Some(key) = user_keyring().ok().and_then(|ring| ring.search(description).ok()) {
            let _ = key.invalidate();
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub fn store(_: &str, _: &[u8], _: usize) -> Result<(), String> {
        Err("no memory-only keyring with expiry on this system".into())
    }

    pub fn load(_: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        None
    }

    pub fn remove(_: &str) {}
}

fn description(database: &Path) -> String {
    let path = database.canonicalize().unwrap_or_else(|_| database.to_path_buf());
    format!("sshore:{}", path.display())
}

/// Keeps `key` for `database` until it expires after `seconds`.
pub fn store(database: &Path, key: &StoreKey, seconds: u64) -> Result<(), String> {
    imp::store(&description(database), &key.to_bytes(), seconds.try_into().unwrap_or(usize::MAX))
}

pub fn load(database: &Path) -> Option<StoreKey> {
    imp::load(&description(database)).and_then(|bytes| StoreKey::from_bytes(&bytes))
}

pub fn remove(database: &Path) {
    imp::remove(&description(database));
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn stores_loads_and_removes() {
        let database = std::env::temp_dir().join(format!("sshore-keyring-test-{}.kdbx", std::process::id()));
        let key = StoreKey::new("secret", None).unwrap();
        if store(&database, &key, 60).is_err() {
            return; // no kernel keyring access, e.g. in a container with seccomp
        }
        assert_eq!(load(&database).unwrap().to_bytes(), key.to_bytes());
        remove(&database);
        assert!(load(&database).is_none());
    }
}
