//! Local OpenSSH key pairs. Only the public half leaves this module.
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chacha20::ChaCha20Rng;
use ssh_key::{EcdsaCurve, LineEnding, PrivateKey, getrandom::SysRng, rand_core::SeedableRng};

use crate::{paths, upload::PublicKey};

pub fn expand(path: &str) -> PathBuf {
    let path = Path::new(path);
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(home) = paths::home_dir()
    {
        return home.join(rest);
    }
    path.to_owned()
}

/// Offer key paths, without opening any private keys. An identity can itself
/// be a public key when the corresponding private key is in an agent.
pub fn choices(identities: Vec<PathBuf>, public: bool) -> Vec<PathBuf> {
    let dirs = paths::home_dir().into_iter().flat_map(|home| {
        [home.join(".ssh"), home.join(".ssh/keys"), home.join(".ssh/identities")]
    });
    discover(dirs, identities, public)
}

fn discover(dirs: impl Iterator<Item = PathBuf>, identities: Vec<PathBuf>, public: bool) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if name.ends_with("-cert.pub") || name.chars().any(char::is_control) {
                continue;
            }
            if name.ends_with(".pub") {
                files.push(if public { path } else { path.with_extension("") });
            } else if !public && (name.ends_with(".pem") || (name.starts_with("id_") && !name.contains('.'))) {
                files.push(path);
            }
        }
    }
    for file in identities {
        files.push(if public && !file.extension().is_some_and(|ext| ext == "pub") { file.with_added_extension("pub") } else { file });
    }
    files.sort();
    files.dedup();
    files.retain(|p| p.is_file() && p.to_str().is_some_and(|s| !s.ends_with("-cert.pub") && !s.chars().any(char::is_control)));
    files
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    #[default]
    Ed25519,
    EcdsaP256,
    MlDsa44Ed25519,
}

impl Algorithm {
    pub fn default_path(self) -> &'static str {
        match self {
            Self::Ed25519 => "~/.ssh/id_ed25519",
            Self::EcdsaP256 => "~/.ssh/id_ecdsa",
            Self::MlDsa44Ed25519 => "~/.ssh/id_mldsa44_ed25519",
        }
    }

    pub fn suggested_path(self) -> String {
        let base = self.default_path();
        for number in 1.. {
            let name = if number == 1 { base.to_owned() } else { format!("{base}_{number}") };
            let path = expand(&name);
            if path.symlink_metadata().is_err() && path.with_added_extension("pub").symlink_metadata().is_err() {
                return name;
            }
        }
        unreachable!()
    }

    fn ssh(self) -> ssh_key::Algorithm {
        match self {
            Self::Ed25519 => ssh_key::Algorithm::Ed25519,
            Self::EcdsaP256 => ssh_key::Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
            Self::MlDsa44Ed25519 => ssh_key::Algorithm::MlDsa44Ed25519,
        }
    }
}

/// Both destinations are checked before generation and created exclusively
/// when publishing, even if a different process chose the same name.
pub fn generate(algorithm: Algorithm, path: &Path, passphrase: Option<&str>) -> Result<PublicKey, String> {
    if path.file_name().is_none() || path.to_string_lossy().chars().any(char::is_control) || path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("pub")) {
        return Err("Enter a private key filename without the .pub suffix.".into());
    }
    if passphrase.is_some_and(|s| s.is_empty() || s.contains(['\0', '\n', '\r'])) {
        return Err("Enter a nonempty, single-line passphrase.".into());
    }
    let public = path.with_added_extension("pub");
    for dest in [path, &public] {
        match dest.symlink_metadata() {
            Ok(_) => return Err(format!("{} already exists. Choose a different name.", dest.display())),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("{}: {err}", dest.display())),
        }
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut dirs = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dirs, 0o700);
    dirs.recursive(true).create(parent).map_err(|e| format!("{}: {e}", parent.display()))?;

    // PrivateKey::random requires an infallible RNG. Seed it once per key
    // so OS entropy failures can be reported back to the dialog.
    let mut rng = ChaCha20Rng::try_from_rng(&mut SysRng).map_err(|e| e.to_string())?;
    let key = PrivateKey::random(&mut rng, algorithm.ssh()).map_err(|e| e.to_string())?;
    let line = key.public_key().to_openssh().map_err(|e| e.to_string())?;
    let parsed = PublicKey::parse(line.as_bytes())?;
    let key = match passphrase {
        Some(secret) => key.encrypt(&mut rng, secret).map_err(|e| e.to_string())?,
        None => key,
    };
    let pem = key.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?;

    let stage = || -> io::Result<_> {
        #[cfg(not(windows))]
        let mut private = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(windows)]
        let mut private = tempfile::Builder::new().make_in(parent, private_file)?;
        let mut public = tempfile::NamedTempFile::new_in(parent)?;
        private.write_all(pem.as_bytes())?;
        writeln!(public, "{line}")?;
        private.as_file().sync_all()?;
        public.as_file().sync_all()?;
        Ok((private, public))
    };
    let (private_file, public_file) = stage().map_err(|e| format!("{}: {e}", parent.display()))?;
    private_file.into_temp_path().persist_noclobber(path).map_err(|e| format!("{}: {}", path.display(), e.error))?;
    public_file.into_temp_path().persist_noclobber(&public).map_err(|e| {
        format!("Saved the private key at {}. Could not save {}: {}", path.display(), public.display(), e.error)
    })?;
    Ok(parsed)
}

// Protect the file at creation, including in a directory with shared permissions.
#[cfg(windows)]
fn private_file(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::{ffi::OsStrExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}};
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Security::*,
        Storage::FileSystem::*,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut token = null_mut();
    let mut bytes = 0;
    // Aligned storage for TOKEN_USER with its SID, and one access-allowed ACE.
    let mut user = [0usize; 32];
    let mut acl = [0u32; 32];
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let sd = (&raw mut descriptor).cast();
    let dacl = acl.as_mut_ptr().cast();
    // SAFETY: all buffers and the SID inside user live through CreateFileW.
    // The APIs check buffer sizes. Only successful calls yield owned handles.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        if GetTokenInformation(token.as_raw_handle(), TokenUser, user.as_mut_ptr().cast(), size_of_val(&user) as u32, &mut bytes) == 0 {
            return Err(io::Error::last_os_error());
        }
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if InitializeAcl(dacl, size_of_val(&acl) as u32, ACL_REVISION) == 0
            || AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS, sid) == 0
            || InitializeSecurityDescriptor(sd, 1) == 0
            || SetSecurityDescriptorDacl(sd, 1, dacl, 0) == 0
            || SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let handle = CreateFileW(name.as_ptr(), FILE_GENERIC_WRITE, FILE_SHARE_DELETE, &attrs, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut());
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(fs::File::from_raw_handle(handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_public_files_and_their_identities_separately() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".ssh");
        let extra = home.path().join("elsewhere");
        fs::create_dir(&dir).unwrap();
        for name in ["config", "my key", "my key.pub", "my key-cert.pub", "id_ed25519", "other.pub", "cloud.pem", "known_hosts"] {
            fs::write(dir.join(name), "").unwrap();
        }
        fs::write(&extra, "").unwrap();
        fs::write(extra.with_added_extension("pub"), "").unwrap();
        let list = |public| discover([dir.clone()].into_iter(), vec![extra.clone(), dir.join("my key")], public);
        assert_eq!(list(true), [dir.join("my key.pub"), dir.join("other.pub"), extra.with_added_extension("pub")]);
        assert_eq!(list(false), [dir.join("cloud.pem"), dir.join("id_ed25519"), dir.join("my key"), extra]);
    }

    #[test]
    fn protected_and_unprotected_keys_round_trip_in_openssh_format() {
        for (algorithm, expected) in [
            (Algorithm::Ed25519, "ssh-ed25519"),
            (Algorithm::EcdsaP256, "ecdsa-sha2-nistp256"),
            (Algorithm::MlDsa44Ed25519, "ssh-mldsa44-ed25519"),
        ] {
            round_trip(algorithm, expected);
        }
    }

    fn round_trip(algorithm: Algorithm, expected: &str) {
        let home = tempfile::tempdir().unwrap();
        for (name, password) in [("local key.test", Some("test passphrase")), ("plain", None)] {
            let path = home.path().join("new directory").join(name);
            let public = path.with_added_extension("pub");
            let reviewed = generate(algorithm, &path, password).unwrap();
            let stored = PublicKey::read(&public).unwrap();
            assert_eq!(stored.fingerprint, reviewed.fingerprint);
            assert_eq!(stored.algorithm, expected);
            assert_eq!(PublicKey::from_argument(&reviewed.argument()).unwrap().openssh(), stored.openssh());
            assert!(PublicKey::read(&path).is_err());
            let key = PrivateKey::from_openssh(fs::read(&path).unwrap()).unwrap();
            assert_eq!(key.is_encrypted(), password.is_some());
            let plain = if let Some(secret) = password { key.decrypt(secret).unwrap() } else { key };
            assert_eq!(plain.public_key().to_openssh().unwrap(), stored.openssh());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
                assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o077, 0);
            }
        }
    }

    #[test]
    fn keeps_both_paths_untouched_if_either_exists() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("me");
        let public = path.with_added_extension("pub");
        assert!(generate(Algorithm::Ed25519, &public, None).is_err());
        assert!(generate(Algorithm::Ed25519, &path, Some("")).is_err());
        for existing in [&path, &public] {
            fs::write(existing, "original").unwrap();
            assert!(generate(Algorithm::Ed25519, &path, None).is_err());
            assert_eq!(fs::read_to_string(existing).unwrap(), "original");
            assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);
            fs::remove_file(existing).unwrap();
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("missing", &public).unwrap();
            assert!(generate(Algorithm::Ed25519, &path, None).is_err());
            assert!(!path.exists());
            assert!(public.is_symlink());
        }
    }
}
