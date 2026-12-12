//! Only a normal GUI launch needs a short-lived parent. It owns the terminal
//! until the window presents its first frame or reports a startup error.
use std::io::{self, BufRead, Write};
use std::process::{Command, Stdio};

use crate::app;

pub fn open() {
    // Cargo sets these for the program it runs, in both debug and release.
    // Always exercise the freshly built binary, even with an installed copy open.
    if std::env::var("CARGO_PKG_NAME").as_deref() == Ok(env!("CARGO_PKG_NAME")) && std::env::var_os("CARGO_MANIFEST_DIR").is_some() {
        return foreground();
    }
    if let Err(error) = launch() {
        fail(error);
    }
}

pub fn foreground() {
    if let Err(error) = app::run(|_| {}) {
        fail(error);
    }
}

fn fail(error: impl std::fmt::Display) -> ! {
    eprintln!("sshore: {error}");
    std::process::exit(1)
}

fn launch() -> io::Result<()> {
    let mut command = Command::new(std::env::current_exe()?);
    command.arg("--gui").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid is async-signal-safe. Leave the shell's session before exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 { Err(io::Error::last_os_error()) } else { Ok(()) }
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    let mut child = command.spawn()?;
    let mut line = String::new();
    io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line)?;
    match line.trim_end() {
        "ready" => Ok(()),
        "" => Err(io::Error::other(format!("window closed during startup ({})", child.wait()?))),
        message => Err(io::Error::other(message.to_owned())),
    }
}

// Desktop launchers already manage the window process. Only the private
// --gui child has a parent waiting for one line on the startup pipe.
pub fn gui(notify_parent: bool) {
    let ready = move || {
        if notify_parent {
            let _ = writeln!(io::stdout(), "ready");
        }
    };
    let instance = match platform::claim() {
        Ok(None) => return ready(),
        Ok(Some(instance)) => Some(instance),
        // A missing/unusable runtime directory shouldn't prevent opening the GUI.
        Err(_) => None,
    };
    if let Err(error) = app::run(move |activate| {
        if let Some(instance) = instance {
            std::thread::spawn(move || platform::listen(instance, activate));
        }
        ready();
    }) {
        if notify_parent {
            let _ = writeln!(io::stdout(), "{error}");
        }
        fail(error);
    }
}

// Keep independent home directories, configuration profiles and displays separate.
fn profile() -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hash = DefaultHasher::new();
    sshore_core::paths::home_dir().hash(&mut hash);
    sshore_core::paths::settings_dir().hash(&mut hash);
    let wayland = std::env::var_os("WAYLAND_DISPLAY");
    wayland.hash(&mut hash);
    if wayland.is_none() {
        std::env::var_os("DISPLAY").hash(&mut hash);
    }
    hash.finish()
}

#[cfg(unix)]
mod platform {
    use std::fs;
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::os::unix::net::UnixDatagram;

    // One wake-up byte, no commands or application data. A socket queues a
    // relaunch even if the first window is still being prepared.
    pub fn claim() -> io::Result<Option<UnixDatagram>> {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        claim_in(sshore_core::paths::runtime_dir().join(format!("sshore-{uid}")), uid)
    }

    fn claim_in(dir: std::path::PathBuf, uid: u32) -> io::Result<Option<UnixDatagram>> {
        if let Err(error) = fs::DirBuilder::new().mode(0o700).create(&dir)
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(error);
        }
        let meta = dir.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // Serialize only the probe and stale socket replacement. The kernel
        // drops the binding on exit, including a crash or kill.
        let guard = fs::File::open(&dir)?;
        guard.lock()?;
        let path = dir.join(format!("{:016x}.sock", super::profile()));
        let sender = UnixDatagram::unbound()?;
        sender.set_nonblocking(true)?;
        match sender.send_to(&[1], &path) {
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
            Err(error) => return Err(error),
        }
        UnixDatagram::bind(path).map(Some)
    }

    pub fn listen(socket: UnixDatagram, activate: impl Fn()) {
        while socket.recv(&mut [0]).is_ok() {
            activate();
        }
    }

    #[test]
    fn relaunch_signals_the_owner_and_recovers_after_exit() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("gui");
        let claim = || claim_in(dir.clone(), root.path().metadata().unwrap().uid());
        let owner = claim().unwrap().unwrap();
        assert!(claim().unwrap().is_none());
        owner.set_nonblocking(true).unwrap();
        assert_eq!(owner.recv(&mut [0]).unwrap(), 1);
        drop(owner);
        assert!(claim().unwrap().is_some());
    }
}

#[cfg(windows)]
mod platform {
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForSingleObject};

    pub fn claim() -> io::Result<Option<OwnedHandle>> {
        let name: Vec<_> = format!("Local\\sshore-{:016x}\0", super::profile()).encode_utf16().collect();
        // SAFETY: null security attributes select the default ACL. The name
        // is NUL-terminated and the returned handle is owned exactly once.
        unsafe {
            let raw = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let existing = GetLastError() == ERROR_ALREADY_EXISTS;
            let event = OwnedHandle::from_raw_handle(raw);
            if !existing {
                return Ok(Some(event));
            }
            if SetEvent(raw) == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(None)
        }
    }

    pub fn listen(event: OwnedHandle, activate: impl Fn()) {
        // SAFETY: the auto-reset event stays open for the entire wait.
        while unsafe { WaitForSingleObject(event.as_raw_handle(), INFINITE) } == WAIT_OBJECT_0 {
            activate();
        }
    }
}
