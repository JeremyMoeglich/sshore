//! Reuse of KeePass unlocks. Only a store with native expiry may hold a
//! timed unlock. The desktop credential store is strictly opt-in.
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::store::StoreKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Retention {
    MemoryOnly,
    Timed { minutes: u32 },
    Persistent,
}

/// What actually backs the running unlock. The kernel handle identifies
/// this particular timed key, including when another process stored it.
#[derive(Clone, Copy)]
pub enum Lease {
    MemoryOnly,
    Persistent,
    #[cfg(target_os = "linux")]
    Timed {
        minutes: u32,
        key: linux_keyutils::Key,
    },
}

impl Lease {
    pub fn mode(self) -> Retention {
        match self {
            Self::MemoryOnly => Retention::MemoryOnly,
            Self::Persistent => Retention::Persistent,
            #[cfg(target_os = "linux")]
            Self::Timed { minutes, .. } => Retention::Timed { minutes },
        }
    }

    /// Check validity without fetching any secret bytes or doing filesystem I/O.
    pub fn expired(self) -> bool {
        #[cfg(target_os = "linux")]
        if let Self::Timed { key, .. } = self {
            return key.read(&mut []).is_err();
        }
        false
    }
}

impl Default for Retention {
    fn default() -> Self {
        if cfg!(target_os = "linux") { Self::Timed { minutes: 480 } } else { Self::MemoryOnly }
    }
}

impl Retention {
    pub fn timed(minutes: u32) -> Option<Self> {
        (minutes > 0 && minutes.checked_mul(60).is_some()).then_some(Self::Timed { minutes })
    }

    pub fn load(self, database: &Path) -> Result<Option<(StoreKey, Lease)>, String> {
        let saved = match self {
            Self::MemoryOnly => return Ok(None),
            Self::Timed { minutes } => timed::load(database, minutes),
            Self::Persistent => persistent::load(database)?.map(|bytes| (bytes, Lease::Persistent)),
        };
        saved.map(|(bytes, lease)| StoreKey::from_bytes(&bytes).map(|key| (key, lease)).ok_or_else(|| "Invalid saved KeePass key".to_string())).transpose()
    }

    pub fn store(self, database: &Path, key: &StoreKey) -> Result<Lease, String> {
        match self {
            Self::MemoryOnly => Ok(Lease::MemoryOnly),
            Self::Timed { minutes } => {
                Self::timed(minutes).ok_or("Invalid KeePass timeout")?;
                timed::store(database, &key.to_bytes(), minutes)
            }
            Self::Persistent => persistent::store(database, &key.to_bytes()).map(|()| Lease::Persistent),
        }
    }

    pub fn remove(self, database: &Path) -> Result<(), String> {
        match self {
            Self::MemoryOnly => Ok(()),
            Self::Timed { .. } => timed::remove(database),
            Self::Persistent => persistent::remove(database),
        }
    }
}

pub use timed::available as supports_timeout;

#[cfg(target_os = "linux")]
mod timed {
    use super::*;
    use linux_keyutils::{KeyError, KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, Permission};

    fn description(database: &Path) -> String {
        let path = database.canonicalize().unwrap_or_else(|_| database.to_path_buf());
        format!("sshore:{}", path.display())
    }

    // Some sessions started without pam_keyinit lack the link that gives
    // this process possession of its user keyring.
    fn user_keyring() -> Result<KeyRing, KeyError> {
        let user = KeyRing::from_special_id(KeyRingIdentifier::User, false)?;
        if let Ok(session) = KeyRing::from_special_id(KeyRingIdentifier::Session, true) {
            let _ = session.link_keyring(user);
        }
        Ok(user)
    }

    // A build-time platform check is insufficient in restricted sessions.
    // Probe once per process when needed.
    pub fn available() -> bool {
        static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            let Ok(ring) = user_keyring() else { return false };
            let Ok(key) = ring.add_key(&format!("sshore-timeout-probe:{}", std::process::id()), b"probe") else { return false };
            let supported = key.set_timeout(1).is_ok();
            let _ = key.invalidate();
            supported
        })
    }

    pub fn store(database: &Path, secret: &[u8], minutes: u32) -> Result<Lease, String> {
        let ring = user_keyring().map_err(|err| format!("kernel keyring: {err}"))?;
        let key = ring.add_key(&description(database), secret).map_err(|err| format!("kernel keyring: {err}"))?;
        let perms = KeyPermissionsBuilder::builder().posessor(Permission::ALL).user(Permission::ALL).build();
        if let Err(err) = key.set_timeout((minutes * 60) as usize).and_then(|_| key.set_perms(perms)) {
            // A failed timeout must never turn Timed into a permanent key.
            let _ = key.invalidate();
            return Err(format!("kernel keyring: {err}"));
        }
        Ok(Lease::Timed { minutes, key })
    }

    pub fn load(database: &Path, minutes: u32) -> Option<(Zeroizing<Vec<u8>>, Lease)> {
        let key = user_keyring().ok()?.search(&description(database)).ok()?;
        Some((Zeroizing::new(key.read_to_vec().ok()?), Lease::Timed { minutes, key }))
    }

    pub fn remove(database: &Path) -> Result<(), String> {
        let result = user_keyring().and_then(|ring| ring.search(&description(database))).and_then(|key| key.invalidate());
        match result {
            Ok(()) | Err(KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked) => Ok(()),
            Err(err) => Err(format!("kernel keyring: {err}")),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod timed {
    use super::*;
    pub fn available() -> bool {
        false
    }
    pub fn store(_: &Path, _: &[u8], _: u32) -> Result<Lease, String> {
        Err("Key expiry is unavailable on this system".into())
    }
    pub fn load(_: &Path, _: u32) -> Option<(Zeroizing<Vec<u8>>, Lease)> {
        None
    }
    pub fn remove(_: &Path) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", target_os = "freebsd", target_os = "openbsd"))]
mod persistent {
    use super::*;
    use os_keyring::{Entry, Error};
    use sha2::{Digest as _, Sha256};

    // Derive the account from the configured path, even if the mount is
    // currently offline. Lock and unlink must still find the same key.
    fn entry(database: &Path) -> Result<Entry, String> {
        let digest = Sha256::digest(database.as_os_str().as_encoded_bytes());
        let id: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        Entry::new("sshore KeePass", &id).map_err(error)
    }

    fn error(err: Error) -> String {
        match err {
            Error::NoStorageAccess(_) => "The OS credential store is locked or access was denied.".into(),
            Error::PlatformFailure(_) => "The OS credential store is unavailable.".into(),
            Error::Ambiguous(_) => "The OS credential store has several entries for this database.".into(),
            _ => format!("OS credential store: {err}"),
        }
    }

    pub fn store(database: &Path, secret: &[u8]) -> Result<(), String> {
        entry(database)?.set_secret(secret).map_err(error)
    }

    pub fn load(database: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        match entry(database)?.get_secret() {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(Error::NoEntry) => Ok(None),
            Err(err) => Err(error(err)),
        }
    }

    pub fn remove(database: &Path) -> Result<(), String> {
        match entry(database)?.delete_credential() {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(err) => Err(error(err)),
        }
    }
}

// Never use the keyring crate's in-process mock as a persistent backend.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows", target_os = "freebsd", target_os = "openbsd")))]
mod persistent {
    use super::*;
    const ERROR: &str = "No OS credential store on this system";
    pub fn store(_: &Path, _: &[u8]) -> Result<(), String> {
        Err(ERROR.into())
    }
    pub fn load(_: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        Err(ERROR.into())
    }
    pub fn remove(_: &Path) -> Result<(), String> {
        Err(ERROR.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_only_never_uses_an_external_key() {
        let path = Path::new("unused");
        let key = StoreKey::new("test", None).unwrap();
        Retention::MemoryOnly.store(path, &key).unwrap();
        assert!(Retention::MemoryOnly.load(path).unwrap().is_none());
        assert!(Retention::timed(0).is_none());
        assert!(Retention::timed(u32::MAX).is_none());
        assert!(Retention::Timed { minutes: 0 }.store(path, &key).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn timed_keys_are_separate_from_memory_only() {
        if !supports_timeout() {
            return;
        }
        let db = tempfile::tempdir().unwrap().path().join("test.kdbx");
        let key = StoreKey::new("test", None).unwrap();
        let mode = Retention::Timed { minutes: 1 };
        let lease = mode.store(&db, &key).unwrap();
        assert!(!lease.expired());
        let (saved, reopened) = mode.load(&db).unwrap().unwrap();
        assert_eq!(saved.to_bytes(), key.to_bytes());
        assert_eq!(reopened.mode(), mode);
        assert!(Retention::MemoryOnly.load(&db).unwrap().is_none());
        mode.remove(&db).unwrap();
        assert!(lease.expired() && reopened.expired());
        assert!(mode.load(&db).unwrap().is_none());
    }
}
