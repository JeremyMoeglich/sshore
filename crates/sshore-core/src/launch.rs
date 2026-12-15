//! Opening the user's terminal running `sshore connect <alias>`, and their editor.
//!
//! The terminal runs sshore itself rather than `ssh`, so anything sshore needs to set up for
//! ssh happens inside the terminal. That works even with terminals whose new windows are
//! created by an already running server process that never sees our environment.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::handover::Token;
use crate::settings::Settings;
use crate::upload::PublicKey;

/// Opens a new terminal for the normal login or a one-shot public key upload.
pub fn open_in_terminal(alias: &str, handover: Option<&Token>, upload: Option<&PublicKey>, settings: &Settings) -> Result<(), String> {
    let mut cmd: Vec<OsString> = vec![own_executable()?.into(), "connect".into()];
    if let Some(token) = handover {
        cmd.extend(["--handover".into(), token.to_string().as_str().into()]);
    }
    if let Some(key) = upload {
        cmd.extend(["--upload-key".into(), key.argument().into()]);
    }
    cmd.push(alias.into());
    spawn_terminal(terminal_command(&cmd, settings)?)
}

/// The path of sshore's executable for the terminal to run. When an update (or a rebuild)
/// replaced the file while sshore runs, Linux reports the running one as `<path> (deleted)`;
/// the new one at `<path>` is used then.
fn own_executable() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|err| format!("cannot find sshore's own executable: {err}"))?;
    if !exe.exists()
        && let Some(path) = exe.to_str().and_then(|path| path.strip_suffix(" (deleted)")).map(PathBuf::from)
        && path.is_file()
    {
        return Ok(path);
    }
    Ok(exe)
}

/// Opens `file` in the editor from the settings, at `line` (from 1) where its command says how
/// (`{line}`), or in the system's default application for it.
pub fn open_in_editor(file: &Path, line: Option<usize>, settings: &Settings) -> Result<(), String> {
    let mut command = match settings.editor.trim() {
        "" => platform_opener(&[file.as_os_str().to_os_string()]),
        template => editor_command(template, file, line.unwrap_or(1)),
    };
    spawn_detached(&mut command)
}

/// `code --goto {file}:{line}`: whitespace-separated words, in which `{file}` and `{line}` are
/// replaced; the file is appended when the template does not place it.
fn editor_command(template: &str, file: &Path, line: usize) -> Command {
    let mut words = template.split_whitespace();
    let mut command = Command::new(words.next().unwrap_or_default());
    let mut placed = false;
    for word in words {
        let mut arg = OsString::new();
        let mut rest = word.replace("{line}", &line.to_string());
        while let Some(at) = rest.find("{file}") {
            arg.push(&rest[..at]);
            arg.push(file.as_os_str());
            rest = rest[at + "{file}".len()..].to_string();
            placed = true;
        }
        arg.push(rest);
        command.arg(arg);
    }
    if !placed {
        command.arg(file);
    }
    command
}

fn terminal_command(cmd: &[OsString], settings: &Settings) -> Result<Command, String> {
    match settings.terminal.trim() {
        "" => platform_terminal(cmd),
        template => Ok(from_template(template, "{cmd}", cmd)),
    }
}

/// `kitty -- {cmd}`: whitespace-separated words; `placeholder` expands to `args`, which are
/// appended when the template does not contain it. `template` must not be empty.
fn from_template(template: &str, placeholder: &str, args: &[OsString]) -> Command {
    let mut words = template.split_whitespace();
    let mut command = Command::new(words.next().unwrap_or_default());
    let mut placed = false;
    for word in words {
        if word == placeholder {
            command.args(args);
            placed = true;
        } else {
            command.arg(word);
        }
    }
    if !placed {
        command.args(args);
    }
    command
}

fn platform_opener(file: &[OsString]) -> Command {
    // ssh config files usually have no extension, so ask for a text editor where possible.
    let (program, args): (&str, &[&str]) = if cfg!(windows) {
        ("notepad", &[])
    } else if cfg!(target_os = "macos") {
        ("open", &["-t"])
    } else {
        ("xdg-open", &[])
    };
    let mut command = Command::new(program);
    command.args(args).args(file);
    command
}

/// sshore itself, in a new console: [`spawn_terminal`] opens it in the user's default
/// terminal (Windows Terminal or conhost).
#[cfg(windows)]
fn platform_terminal(cmd: &[OsString]) -> Result<Command, String> {
    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    Ok(command)
}

/// Starts `command` (program and arguments only) in a console of its own that inherits no handle
/// from sshore. Without explicit standard handles, Windows connects the new process to its new
/// console. `Command` passes sshore's own instead as soon as one is set (or the window was started
/// with any): those of the window are its startup pipe and NUL, so ssh would read nothing and
/// write into a closed pipe while the terminal stays blank. A terminal application (`wt ...`)
/// ignores the console it is given.
#[cfg(windows)]
fn spawn_terminal(command: Command) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{CREATE_NEW_CONSOLE, CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW};

    let program = command.get_program();
    let name = program.to_string_lossy().into_owned();
    let path = find_in_path(program).ok_or_else(|| format!("could not start {name}: not found"))?;
    let application: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let args: Vec<Vec<u16>> = command.get_args().map(|arg| arg.encode_wide().collect()).collect();
    let mut line = command_line(path.as_os_str().encode_wide().collect(), &args);
    line.push(0);
    // SAFETY: both structs are plain data for which all zeroes is valid; cb is set as required.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: NUL-terminated application name and mutable command line, which outlive the call;
    // null attributes, environment and directory are inherited from this process.
    let started = unsafe {
        CreateProcessW(
            application.as_ptr(), line.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 0, CREATE_NEW_CONSOLE,
            std::ptr::null(), std::ptr::null(), &startup, &mut info,
        )
    };
    if started == 0 {
        return Err(format!("could not start {name}: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: CreateProcessW returned these handles to us; nothing else closes them.
    unsafe {
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
    }
    Ok(())
}

/// A command line that the Microsoft C runtime (and Rust) split back into `program` and `args`.
/// The program name is read up to the closing quote without escapes, and paths contain no quotes.
#[cfg(any(windows, test))]
fn command_line(program: Vec<u16>, args: &[Vec<u16>]) -> Vec<u16> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let mut line = vec![QUOTE];
    line.extend(program);
    line.push(QUOTE);
    for arg in args {
        line.push(b' ' as u16);
        if !arg.is_empty() && !arg.iter().any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == QUOTE) {
            line.extend(arg);
            continue;
        }
        // Backslashes are literal unless they precede a quote: double those, then escape the quote.
        line.push(QUOTE);
        let mut backslashes = 0;
        for &c in arg {
            if c == BACKSLASH {
                backslashes += 1;
                continue;
            }
            let escapes = if c == QUOTE { 2 * backslashes + 1 } else { backslashes };
            line.extend(std::iter::repeat_n(BACKSLASH, escapes));
            line.push(c);
            backslashes = 0;
        }
        line.extend(std::iter::repeat_n(BACKSLASH, 2 * backslashes));
        line.push(QUOTE);
    }
    line
}

#[cfg(not(windows))]
fn platform_terminal(cmd: &[OsString]) -> Result<Command, String> {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(terminal) = std::env::var_os("TERMINAL") {
        candidates.push(terminal.to_string_lossy().into_owned());
    }
    candidates.extend(
        [
            "xdg-terminal-exec", "x-terminal-emulator", "ghostty", "kitty", "wezterm", "alacritty", "foot",
            "konsole", "gnome-terminal", "ptyxis", "xfce4-terminal", "xterm",
        ]
        .map(String::from),
    );
    // Finder launches with a minimal PATH. Use the terminal's executable so
    // arguments go straight to the child without entering shell history.
    #[cfg(target_os = "macos")]
    candidates.extend([
        "/Applications/kitty.app/Contents/MacOS/kitty",
        "/Applications/WezTerm.app/Contents/MacOS/wezterm",
        "/Applications/Ghostty.app/Contents/MacOS/ghostty",
        "/Applications/Alacritty.app/Contents/MacOS/alacritty",
    ].map(String::from));
    for candidate in &candidates {
        let Some(path) = find_in_path(candidate) else { continue };
        let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let mut command = Command::new(&path);
        command.args(terminal_args(&name)).args(cmd);
        return Ok(command);
    }
    Err("no terminal found; set one in Settings, e.g. `kitty -- {cmd}`".into())
}

/// Arguments that precede the command for known terminals.
#[cfg(not(windows))]
fn terminal_args(name: &str) -> &'static [&'static str] {
    match name {
        "xdg-terminal-exec" | "kitty" | "foot" => &[],
        "wezterm" => &["start", "--"],
        "gnome-terminal" | "ptyxis" => &["--"],
        "xfce4-terminal" => &["-x"],
        _ => &["-e"],
    }
}

/// `program` itself when it names a path, otherwise its file in `PATH`; on Windows, `name.exe`
/// stands for a `name` without extension. Unlike Windows' own search, the current directory is
/// not searched.
fn find_in_path(program: impl AsRef<std::ffi::OsStr>) -> Option<PathBuf> {
    let program = Path::new(program.as_ref());
    let mut names = vec![program.to_path_buf()];
    if cfg!(windows) && program.extension().is_none() {
        names.insert(0, program.with_extension("exe"));
    }
    // App execution aliases (WindowsApps\wt.exe) are reparse points that cannot be opened.
    let found = |path: &Path| if cfg!(windows) { path.symlink_metadata().is_ok_and(|meta| !meta.is_dir()) } else { path.is_file() };
    if program.components().count() > 1 {
        return names.into_iter().find(|path| found(path));
    }
    let dirs: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH")?).collect();
    dirs.iter().flat_map(|dir| names.iter().map(move |name| dir.join(name))).find(|path| found(path))
}

#[cfg(not(windows))]
fn spawn_terminal(mut command: Command) -> Result<(), String> {
    spawn_detached(&mut command)
}

/// Starts the terminal or editor so it outlives sshore and does not receive signals meant for it.
fn spawn_detached(command: &mut Command) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command.stdin(std::process::Stdio::null());
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command.spawn().map_err(|err| format!("could not start {program}: {err}"))?;
    // Reap it when it exits so it does not linger as a zombie while sshore runs.
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_command_places_file_and_line() {
        let args = |command: &Command| command.get_args().map(|arg| arg.to_string_lossy().into_owned()).collect::<Vec<_>>();
        let file = Path::new("/home/me/.ssh/config");
        assert_eq!(args(&editor_command("code --goto {file}:{line}", file, 12)), ["--goto", "/home/me/.ssh/config:12"]);
        assert_eq!(args(&editor_command("kate --line {line}", file, 3)), ["--line", "3", "/home/me/.ssh/config"]);
    }

    #[test]
    fn command_line_round_trips_through_the_c_runtime_rules() {
        let wide = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        let line = |args: &[&str]| String::from_utf16(&command_line(wide(r"C:\Program Files\sshore\sshore.exe"), &args.iter().map(|a| wide(a)).collect::<Vec<_>>())).unwrap();
        assert_eq!(line(&["connect", "web-1"]), r#""C:\Program Files\sshore\sshore.exe" connect web-1"#);
        assert_eq!(line(&["", "a b", r"C:\dir\", r#"say "hi""#, r#"x\"y"#]), r#""C:\Program Files\sshore\sshore.exe" "" "a b" C:\dir\ "say \"hi\"" "x\\\"y""#);
        assert_eq!(line(&[r"C:\my dir\"]), r#""C:\Program Files\sshore\sshore.exe" "C:\my dir\\""#);
    }
}
