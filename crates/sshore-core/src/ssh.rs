//! Running OpenSSH itself.

use std::io::Write as _;
use std::process::Command;

use crate::askpass;
use crate::settings::Settings;
use crate::upload::PublicKey;

/// Runs one SSH session in this terminal, optionally to install a public key.
///
/// With a KeePass database linked, ssh asks sshore for passwords (see [`askpass`]), using the
/// ones the app handed over with `handover`, if any.
///
/// Terminals with their own terminfo entry (`xterm-ghostty`, `xterm-kitty`, ...) are announced
/// to the server as `xterm-256color`, which servers know; the terminals' own shell integrations
/// do the same for an `ssh` typed in them, but sshore starts ssh directly.
///
/// When ssh itself fails (exit code 255: unreachable host, failed authentication, ...), waits for
/// Enter first, so the error stays readable in terminals that close when their command exits.
pub fn connect(alias: &str, handover: Option<&str>, upload: Option<&PublicKey>) -> i32 {
    let mut command = Command::new("ssh");
    if let Some(key) = upload {
        eprintln!("Uploading {} {} to {alias}…", key.algorithm, key.fingerprint);
        // Keep the alias's authentication and routing, but run just the installer.
        command.args([
            "-T", "-oRemoteCommand=none", "-oSessionType=default", "-oStdinNull=no",
            "-oForkAfterAuthentication=no", "-oClearAllForwardings=yes",
        ]);
    }
    command.arg("--").arg(alias);
    if std::env::var("TERM").is_ok_and(|term| unknown_to_servers(&term)) {
        command.env("TERM", "xterm-256color");
    }
    let session = (handover.is_some() || Settings::load().store.is_some()).then(|| askpass::prepare(&mut command, alias, handover)).flatten();
    outlive_ssh();
    let terminal = TerminalMode::save();
    let result = match upload {
        Some(key) => key.install(&mut command),
        None => command.status().map(|status| status.code().unwrap_or(1)),
    };
    let code = match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("sshore: could not run ssh: {err}");
            255
        }
    };
    // askpass may have been interrupted while it hid the typed characters
    terminal.restore();
    drop(session);
    if code == 255 && upload.is_none() {
        // the terminal may be gone (closed window): nothing to show then
        let _ = write!(std::io::stderr(), "\nssh failed; press Enter to close.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    code
}

/// `TERM` values of terminals whose terminfo entry servers rarely have installed; without it,
/// `clear`, `less`, editors and line editing misbehave or refuse to run.
fn unknown_to_servers(term: &str) -> bool {
    matches!(term, "xterm-ghostty" | "xterm-kitty" | "wezterm" | "alacritty" | "foot" | "foot-extra" | "contour" | "rio")
}

/// Keeps this process alive through the signals that end the session (the terminal closing,
/// Ctrl+C), so it can clean up after ssh, which still gets them: handlers, unlike ignored
/// signals, are reset for the programs this process starts.
#[cfg(unix)]
fn outlive_ssh() {
    extern "C" fn ignore(_: libc::c_int) {}
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
        // SAFETY: installs a handler that does nothing, which is async-signal-safe.
        unsafe { libc::signal(signal, ignore as extern "C" fn(libc::c_int) as libc::sighandler_t) };
    }
}

/// Windows ends console programs when their window closes; whatever is left is removed by
/// [`askpass::remove_stale`].
#[cfg(not(unix))]
fn outlive_ssh() {}

/// The terminal's settings before ssh ran.
struct TerminalMode {
    #[cfg(unix)]
    saved: Option<libc::termios>,
}

impl TerminalMode {
    #[cfg(unix)]
    fn save() -> Self {
        let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr fills the struct when it succeeds; it is only read then.
        let saved = (unsafe { libc::tcgetattr(libc::STDIN_FILENO, termios.as_mut_ptr()) } == 0)
            .then(|| unsafe { termios.assume_init() });
        Self { saved }
    }

    #[cfg(unix)]
    fn restore(&self) {
        if let Some(termios) = &self.saved {
            // SAFETY: a termios previously filled by tcgetattr for the same descriptor.
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, termios) };
        }
    }

    #[cfg(not(unix))]
    fn save() -> Self {
        Self {}
    }

    #[cfg(not(unix))]
    fn restore(&self) {}
}
