mod app;
mod completions;
mod file_page;
mod group_picker;
mod host_page;
mod icons;
mod launch;
mod page;
mod store_dialog;
mod sync;
mod theme;

use sshore_core::{askpass, ssh};

const HELP: &str = "\
Usage: sshore [--wait | connect <alias> | --completions <shell>]

  sshore                         Open or bring forward the window, then return
  sshore --wait                  Run a separate window in the foreground
  sshore connect <alias>         Connect in this terminal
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
        [flag, shell] if flag == "--completions" => completions::print(shell),
        [command, alias] if command == "connect" => std::process::exit(ssh::connect(alias, None)),
        [command, flag, token, alias] if command == "connect" && flag == "--handover" => {
            std::process::exit(ssh::connect(alias, Some(token)))
        }
        _ => {
            eprintln!("{HELP}");
            std::process::exit(2);
        }
    }
}
