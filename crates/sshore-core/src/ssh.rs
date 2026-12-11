//! Running OpenSSH itself.

use std::io::Write as _;
use std::process::{Command, Stdio};

use crate::askpass;
use crate::settings::Settings;

/// The effective configuration for `alias` as ssh computes it (`ssh -G`), as key/value pairs
/// in ssh's output order. Keys are lowercase.
pub fn effective_config(alias: &str) -> Result<Vec<(String, String)>, String> {
    effective_config_with(&[], alias)
}

/// [`effective_config`] with extra ssh `options` such as `-l user`.
pub fn effective_config_with(options: &[String], host: &str) -> Result<Vec<(String, String)>, String> {
    let output = Command::new("ssh")
        .arg("-G")
        .args(options)
        .arg("--")
        .arg(host)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("could not run ssh: {err}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect())
}

/// How ssh will authenticate, from its effective configuration. The server decides in the end;
/// this is what the client is willing to try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// Keys first, then a password if the server offers that (ssh's default).
    KeyThenPassword,
    KeyOnly,
    PasswordOnly,
    /// Neither keys nor passwords, e.g. only GSSAPI.
    Other,
}

impl Auth {
    pub fn of(values: &[(String, String)]) -> Self {
        let value = |key: &str| values.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        let preferred: Option<Vec<&str>> = value("preferredauthentications").map(|list| list.split(',').collect());
        let allowed = |method: &str, key: &str| {
            !matches!(value(key), Some("no" | "false")) && preferred.as_ref().is_none_or(|list| list.contains(&method))
        };
        let key = allowed("publickey", "pubkeyauthentication");
        let password = allowed("password", "passwordauthentication") || allowed("keyboard-interactive", "kbdinteractiveauthentication");
        match (key, password) {
            (true, true) => Self::KeyThenPassword,
            (true, false) => Self::KeyOnly,
            (false, true) => Self::PasswordOnly,
            (false, false) => Self::Other,
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::KeyThenPassword => "Key, then password",
            Self::KeyOnly => "Key only",
            Self::PasswordOnly => "Password",
            Self::Other => "Neither key nor password",
        }
    }

    pub fn uses_password(self) -> bool {
        matches!(self, Self::KeyThenPassword | Self::PasswordOnly)
    }
}

/// Runs `ssh <alias>` in this terminal and returns the exit code to exit with.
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
pub fn connect(alias: &str, handover: Option<&str>) -> i32 {
    let mut command = Command::new("ssh");
    command.arg("--").arg(alias);
    if std::env::var("TERM").is_ok_and(|term| unknown_to_servers(&term)) {
        command.env("TERM", "xterm-256color");
    }
    let _session = (handover.is_some() || Settings::load().store.is_some()).then(|| askpass::prepare(&mut command, alias, handover)).flatten();
    outlive_ssh();
    let terminal = TerminalMode::save();
    let code = match command.status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(err) => {
            eprintln!("sshore: could not run ssh: {err}");
            255
        }
    };
    // askpass may have been interrupted while it hid the typed characters
    terminal.restore();
    if code == 255 {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn values(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn reads_auth_methods() {
        let defaults = [("pubkeyauthentication", "true"), ("passwordauthentication", "yes"), ("kbdinteractiveauthentication", "yes")];
        assert_eq!(Auth::of(&values(&defaults)), Auth::KeyThenPassword);
        assert_eq!(Auth::of(&values(&[("pubkeyauthentication", "false")])), Auth::PasswordOnly);
        assert_eq!(
            Auth::of(&values(&[("passwordauthentication", "no"), ("kbdinteractiveauthentication", "no")])),
            Auth::KeyOnly
        );
        assert_eq!(Auth::of(&values(&[("preferredauthentications", "keyboard-interactive,password")])), Auth::PasswordOnly);
        assert_eq!(Auth::of(&values(&[("preferredauthentications", "gssapi-with-mic")])), Auth::Other);
        assert_eq!(Auth::of(&values(&[("pubkeyauthentication", "host-bound")])), Auth::KeyThenPassword);
    }
}
