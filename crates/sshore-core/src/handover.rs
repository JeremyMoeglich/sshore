//! Handing secrets from the app to the `sshore connect` it starts in a terminal.
//!
//! The app writes the secret, encrypted, to a private file and passes `sshore connect` a token
//! naming that file and holding the only copy of the key. `sshore connect` claims the file by
//! renaming it into its own place, so only one process ever gets it, and removes it when the
//! connection ends. Works the same on every platform: no keyring, no socket, no running app.
//!
//! The token is visible in the process list, the file only to the user: neither alone reveals
//! anything. A file nobody claimed is removed when the app drops its token: when the terminal
//! fails to start, or the app closes first. Should the app crash instead, the file is useless
//! without the token, which lived only in the app and the terminal's command line, and the next
//! start removes it.
//!
//! The optional [save] channel has separate keys and a shorter lifetime. Its caller
//! can request a password write after consent without acquiring a database key.

pub mod save;

use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead as _, KeyInit as _};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

use crate::paths;

const PREFIX: &str = "sshore-handover-";
const ID_LEN: usize = 16;
const KEY_LEN: usize = 32;

/// Names a handover file and holds the key to it: `<id>.<key>`, both hex. Dropping the token
/// removes the file unless it was claimed.
pub struct Token {
    id: [u8; ID_LEN],
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl Token {
    fn generate() -> Result<Self, String> {
        let mut id = [0; ID_LEN];
        let mut key = Zeroizing::new([0; KEY_LEN]);
        getrandom::fill(&mut id).and_then(|()| getrandom::fill(key.as_mut())).map_err(|err| format!("no randomness: {err}"))?;
        Ok(Self { id, key })
    }

    pub fn to_string(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{}.{}", hex(&self.id), hex(self.key.as_ref())))
    }

    pub fn parse(token: &str) -> Option<Self> {
        let (id, key) = token.split_once('.')?;
        let mut token = Self { id: [0; ID_LEN], key: Zeroizing::new([0; KEY_LEN]) };
        unhex(id, &mut token.id)?;
        unhex(key, token.key.as_mut())?;
        Some(token)
    }

    /// The key alone, for passing on to the processes that read a claimed file.
    pub fn key(&self) -> Zeroizing<String> {
        Zeroizing::new(hex(self.key.as_ref()))
    }

    /// Whether the handover file is still waiting to be claimed.
    pub fn pending(&self) -> bool {
        self.file().exists()
    }

    fn file(&self) -> PathBuf {
        paths::runtime_dir().join(format!("{PREFIX}{}", hex(&self.id)))
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.file());
    }
}

/// Encrypts `secret` into a new handover file; returns the token for it.
pub fn create(secret: &[u8]) -> Result<Token, String> {
    let token = Token::generate()?;
    // every key encrypts exactly one message, so a fixed nonce is safe
    let sealed = cipher(&token.key).encrypt(&Nonce::default(), secret).map_err(|_| "could not encrypt".to_string())?;
    paths::write_private(&token.file(), &sealed).map_err(|err| format!("could not write {}: {err}", token.file().display()))?;
    Ok(token)
}

/// Takes the handover file of `token`, moving it to `place` (in [`paths::runtime_dir`]: a rename
/// does not cross file systems), and decrypts it. `None` if it was already claimed, removed, or
/// does not belong to the token.
pub fn claim(token: &Token, place: &Path) -> Option<Zeroizing<Vec<u8>>> {
    std::fs::rename(token.file(), place).ok()?;
    read(place, &hex(token.key.as_ref()))
}

/// Decrypts a claimed handover file with the hex `key` from [`Token::key`].
pub fn read(file: &Path, key: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new([0; KEY_LEN]);
    unhex(key, bytes.as_mut())?;
    let sealed = std::fs::read(file).ok()?;
    cipher(&bytes).decrypt(&Nonce::default(), sealed.as_slice()).ok().map(Zeroizing::new)
}

/// Removes handover files older than an hour, left by an app that crashed before the terminal
/// it opened started. Without their tokens they cannot be read; this only tidies up.
pub fn remove_stale() {
    paths::remove_stale(PREFIX, std::time::Duration::from_secs(3600));
}

fn cipher(key: &[u8; KEY_LEN]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(key))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str, out: &mut [u8]) -> Option<()> {
    if text.len() != out.len() * 2 || !text.is_ascii() {
        return None;
    }
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hands_over_once() {
        let dir = paths::runtime_dir().join(format!("sshore-handover-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = create(b"secret").unwrap();
        let parsed = Token::parse(&token.to_string()).unwrap();
        let place = dir.join("claimed");
        assert_eq!(claim(&parsed, &place).unwrap().as_slice(), b"secret");
        assert!(claim(&parsed, &dir.join("again")).is_none(), "a second claim finds nothing");
        assert_eq!(read(&place, &parsed.key()).unwrap().as_slice(), b"secret");
        let other = Token::generate().unwrap();
        assert!(read(&place, &other.key()).is_none(), "another key does not open it");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
