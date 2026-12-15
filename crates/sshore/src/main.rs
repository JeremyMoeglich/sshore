mod app;
mod cli;
mod file_page;
mod group_picker;
mod host_page;
mod icons;
mod key_picker;
mod launch;
mod page;
mod store_dialog;
mod sync;
mod theme;

use sshore_core::askpass;

const HELP: &str = "\
Usage: sshore [--wait | list | connect <alias> | --completions <shell>]

  sshore                         Open or bring forward the window, then return
  sshore --wait                  Run a separate window in the foreground
  sshore list                    List configured SSH aliases, one per line
  sshore connect <alias>         Connect to a configured alias in this terminal
  sshore --completions <shell>   Print a script for bash, zsh, fish or powershell
  -h, --help                     Show this help
  -V, --version                  Show the version";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        // ssh runs sshore as its askpass program with the prompt as the only argument
        [prompt] if std::env::var_os(askpass::SESSION_VAR).is_some() => std::process::exit(askpass::run(prompt)),
        [] => launch::open(),
        [flag] if flag == "--wait" => launch::foreground(),
        [flag] if flag == "--desktop" => launch::gui(false),
        [flag] if flag == "--gui" => launch::gui(true),
        [flag] if matches!(flag.as_str(), "-h" | "--help") => println!("{HELP}"),
        [flag] if matches!(flag.as_str(), "-V" | "--version") => println!("sshore {}", env!("CARGO_PKG_VERSION")),
        [flag, shell] if flag == "--completions" => cli::completions(shell),
        [command] if command == "list" => std::process::exit(cli::list()),
        [command] if command == "connect" => {
            eprintln!("usage: sshore connect <alias>\nRun `sshore list` to see configured aliases.");
            std::process::exit(2);
        }
        [command, options @ .., alias] if command == "connect" => {
            let (handover, options) = match options {
                [flag, token, rest @ ..] if flag == "--handover" => (Some(token.as_str()), rest),
                _ => (None, options),
            };
            let upload = match options {
                [] => None,
                [flag, key] if flag == "--upload-key" => Some(key.as_str()),
                _ => {
                    eprintln!("{HELP}");
                    std::process::exit(2);
                }
            };
            std::process::exit(cli::connect(alias, handover, upload))
        }
        _ => {
            eprintln!("{HELP}");
            std::process::exit(2);
        }
    }
}
