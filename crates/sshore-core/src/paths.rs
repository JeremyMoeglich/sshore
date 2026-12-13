//! Platform locations.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub fn home_dir() -> Option<PathBuf> {
    std::env::home_dir()
}

/// Where sshore keeps its own settings.
pub fn settings_dir() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        home_dir().map(|home| home.join("Library").join("Application Support"))
    } else {
        xdg("XDG_CONFIG_HOME").or_else(|| home_dir().map(|home| home.join(".config")))
    };
    base.map(|base| base.join("sshore"))
}

/// Where sshore keeps backups, sync state and terminal save preferences.
pub fn data_dir() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        home_dir().map(|home| home.join("Library").join("Application Support"))
    } else {
        xdg("XDG_DATA_HOME").or_else(|| home_dir().map(|home| home.join(".local").join("share")))
    };
    base.map(|base| base.join("sshore"))
}

/// A private directory for files that only live as long as a connection.
pub fn runtime_dir() -> PathBuf {
    xdg("XDG_RUNTIME_DIR").unwrap_or_else(std::env::temp_dir)
}

fn xdg(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from).filter(|path| path.is_absolute())
}

/// Removes the files in [`runtime_dir`] whose names start with `prefix` and that have not
/// changed for `age`.
pub fn remove_stale(prefix: &str, age: std::time::Duration) {
    let Ok(entries) = std::fs::read_dir(runtime_dir()) else { return };
    for entry in entries.flatten() {
        let old = entry.metadata().and_then(|meta| meta.modified()).ok().and_then(|time| time.elapsed().ok()).is_some_and(|elapsed| elapsed > age);
        if old && entry.file_name().to_string_lossy().starts_with(prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Writes `bytes` to `file`, readable only by the user, creating its directory.
pub fn write_private(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(file)?.write_all(bytes)
}

pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path).and_then(|mut file| file.read_to_end(&mut bytes)).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(bytes)
}

/// Keeps `bytes`, the content of `path` before sshore changed it, in `dir`, readable only by the
/// user, as `<name>-<hash of path>-<time>.<extension>`. The newest `keep` per file are kept.
pub fn backup(dir: &Path, path: &Path, bytes: &[u8], extension: &str, keep: usize) -> Result<(), String> {
    if keep == 0 {
        return Ok(());
    }
    let stem = path.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
    // files with the same name in different places keep separate backups
    let prefix = format!("{stem}-{:08x}-", fnv1a(path.to_string_lossy().as_bytes()) as u32);
    let suffix = format!(".{extension}");
    let save_backup = || -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }

        // Rotation can free an earlier timestamp in the same millisecond.
        // Always advance past the newest copy, even if the clock went back.
        let mut previous = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(stamp) = name.to_string_lossy().strip_prefix(&prefix).and_then(|s| s.strip_suffix(&suffix))
                && stamp.bytes().all(|b| b.is_ascii_digit())
                && let Ok(time) = stamp.parse::<u128>()
            {
                previous.push((time, entry.path()));
            }
        }
        previous.sort_unstable();
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_millis();
        let stamp = previous.last().map_or(now, |(t, _)| now.max(t.saturating_add(1)));
        atomic(&dir.join(format!("{prefix}{stamp}{suffix}")), bytes, true)?;
        for (_, old) in previous.iter().rev().skip(keep - 1) {
            let _ = std::fs::remove_file(old);
        }
        Ok(())
    };
    save_backup().map_err(|err| format!("backup of {} in {}: {err}", path.display(), dir.display()))
}

/// A stable hash for backup names.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3))
}

/// KDBX write lock v1 (docs/kdbx-write-lock.md). Pass the canonical database path.
/// The returned file must outlive the entire read/merge/replace transaction.
/// The empty sidecar survives replacement and unlock so every writer locks the same file.
pub(crate) fn lock_database(path: &Path) -> Result<File, String> {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().ok_or("missing database file name")?);
    name.push(".write-lock");
    let sidecar = path.with_file_name(name);
    let mut opts = File::options();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let lock = || -> std::io::Result<File> {
        let file = opts.open(&sidecar)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() != 0 {
            return Err(std::io::Error::other("expected an empty regular lock file"));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt as _;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(std::io::Error::other("a lock file cannot be a reparse point"));
            }
        }
        lock_for(&file, std::time::Duration::from_secs(10))?;
        Ok(file)
    };
    lock().map_err(|err| format!("cannot acquire {}: {err}", sidecar.display()))
}

pub(crate) fn lock_for(file: &File, timeout: std::time::Duration) -> std::io::Result<()> {
    // std maps this to flock(LOCK_EX | LOCK_NB) or an exclusive
    // LockFileEx range including byte zero. Keep that mapping interoperable.
    let start = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::Error(err)) => return Err(err),
            Err(std::fs::TryLockError::WouldBlock) => {
                if start.elapsed() >= timeout {
                    return Err(std::io::Error::other("another writer is still saving"));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
}

pub(crate) fn sync_directory(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Publish a private file atomically. With new=true a racing creator wins.
pub(crate) fn atomic(path: &Path, bytes: &[u8], new: bool) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut temp = tempfile::Builder::new().prefix(".sshore-").tempfile_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    if new {
        temp.persist_noclobber(path).map_err(|e| e.error)?;
    } else {
        temp.persist(path).map_err(|e| e.error)?;
    }
    sync_directory(dir)
}

/// Stage a complete file in the same directory. Check the original as late as
/// possible because some editors do not participate in the write lock protocol.
pub fn replace(path: &Path, bytes: &[u8], original: &[u8]) -> Result<(), String> {
    if try_replace(path, bytes, original)? {
        Ok(())
    } else {
        Err(format!("{} changed while saving; nothing was written, try again", path.display()))
    }
}

/// A false result means the staged file was discarded without replacing the original.
/// Only that outcome permits the KDBX writer to merge against a more recent revision.
pub(crate) fn try_replace(path: &Path, bytes: &[u8], original: &[u8]) -> Result<bool, String> {
    let dir = path.parent().ok_or_else(|| format!("{} has no directory", path.display()))?;
    let stage = || -> std::io::Result<tempfile::TempPath> {
        let mut file = tempfile::Builder::new().prefix(".sshore-").tempfile_in(dir)?;
        file.write_all(bytes)?;
        file.as_file().set_permissions(std::fs::metadata(path)?.permissions())?;
        file.as_file().sync_all()?;
        Ok(file.into_temp_path())
    };
    let temp = stage().map_err(|err| format!("{}: {err}", path.display()))?;
    if read(path)? != original {
        return Ok(false);
    }
    swap(&temp, path).map_err(|err| format!("{}: {err}", path.display()))?;
    sync_directory(dir).map_err(|err| format!("{} was replaced, but directory sync failed: {err}", path.display()))?;
    Ok(true)
}

/// Puts `temp` in place of `path`.
#[cfg(not(windows))]
fn swap(temp: &Path, path: &Path) -> std::io::Result<()> {
    std::fs::rename(temp, path)
}

/// Puts `temp` in place of `path`, keeping the file's access control list and attributes, which a
/// rename would replace with the directory's defaults.
#[cfg(windows)]
fn swap(temp: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ReplaceFileW(replaced: *const u16, replacement: *const u16, backup: *const u16, flags: u32, exclude: *mut u8, reserved: *mut u8) -> i32;
    }
    const REPLACEFILE_IGNORE_MERGE_ERRORS: u32 = 0x2;
    let wide = |path: &Path| path.as_os_str().encode_wide().chain([0]).collect::<Vec<u16>>();
    let (path, temp) = (wide(path), wide(temp));
    // SAFETY: both paths are NUL-terminated and outlive the call; the other pointers may be null.
    let replaced = unsafe {
        ReplaceFileW(path.as_ptr(), temp.as_ptr(), std::ptr::null(), REPLACEFILE_IGNORE_MERGE_ERRORS, std::ptr::null_mut(), std::ptr::null_mut())
    };
    if replaced == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_lock_uses_the_full_filename_and_survives_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("Team 01.KDBX");
        let sidecar = dir.path().join(".Team 01.KDBX.write-lock");
        let unrelated = dir.path().join("Team 01.KDBX.lock");
        write_private(&db, b"before").unwrap();
        write_private(&unrelated, b"other protocol").unwrap();
        let guard = lock_database(&db).unwrap();
        let peer = File::options().read(true).write(true).open(&sidecar).unwrap();
        assert!(matches!(peer.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        replace(&db, b"after", b"before").unwrap();
        assert!(matches!(peer.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        drop(guard);
        // A concurrent test spawning ssh may briefly hold an inherited
        // descriptor until exec. Exercise the same bounded wait as a writer.
        lock_for(&peer, std::time::Duration::from_secs(2)).unwrap();
        assert_eq!(std::fs::metadata(sidecar).unwrap().len(), 0);
        assert_eq!(read(&unrelated).unwrap(), b"other protocol");
    }

    #[test]
    fn write_lock_leaves_unexpected_contents_intact() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("Team.kdbx");
        let sidecar = dir.path().join(".Team.kdbx.write-lock");
        write_private(&sidecar, b"existing data").unwrap();
        assert!(lock_database(&db).is_err());
        assert_eq!(read(&sidecar).unwrap(), b"existing data");
        #[cfg(unix)]
        {
            std::fs::remove_file(&sidecar).unwrap();
            write_private(&db, b"").unwrap();
            std::os::unix::fs::symlink(&db, &sidecar).unwrap();
            assert!(lock_database(&db).is_err());
        }
    }

    #[test]
    fn replacement_preserves_external_changes_and_leaves_no_staging_files() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.kdbx");
        write_private(&db, b"external").unwrap();
        assert!(replace(&db, b"ours", b"older").is_err());
        assert_eq!(read(&db).unwrap(), b"external");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        replace(&db, b"ours", b"external").unwrap();
        assert_eq!(read(&db).unwrap(), b"ours");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(db).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
