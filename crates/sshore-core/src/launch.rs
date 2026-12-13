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

/// Opens a new terminal window running `sshore connect [--handover <token>] <alias>`.
pub fn open_in_terminal(alias: &str, handover: Option<&Token>, settings: &Settings) -> Result<(), String> {
    let mut cmd: Vec<OsString> = vec![own_executable()?.into(), "connect".into()];
    if let Some(token) = handover {
        cmd.extend(["--handover".into(), token.to_string().as_str().into()]);
    }
    cmd.push(alias.into());
    let mut command = terminal_command(&cmd, settings)?;
    spawn_detached(&mut command)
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

#[cfg(windows)]
fn platform_terminal(cmd: &[OsString]) -> Result<Command, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    // A new console opens in the user's default terminal (Windows Terminal or conhost).
    let mut command = Command::new(&cmd[0]);
    command.args(&cmd[1..]).creation_flags(CREATE_NEW_CONSOLE);
    Ok(command)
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

#[cfg(not(windows))]
fn find_in_path(program: &str) -> Option<PathBuf> {
    let program = Path::new(program);
    if program.components().count() > 1 {
        return program.is_file().then(|| program.to_path_buf());
    }
    std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join(program)).find(|path| path.is_file())
}

/// Starts the terminal so it outlives sshore and does not receive signals meant for it.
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
}
