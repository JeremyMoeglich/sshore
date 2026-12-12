mod app;
mod file_page;
mod group_picker;
mod host_page;
mod icons;
mod page;
mod store_dialog;
mod sync;
mod theme;

use sshore_core::{askpass, ssh};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        // ssh runs sshore as its askpass program with the prompt as the only argument
        [prompt] if std::env::var_os(askpass::SESSION_VAR).is_some() => std::process::exit(askpass::run(prompt)),
        [] => app::run(),
        [command, alias] if command == "connect" => std::process::exit(ssh::connect(alias, None)),
        [command, flag, token, alias] if command == "connect" && flag == "--handover" => {
            std::process::exit(ssh::connect(alias, Some(token)))
        }
        _ => {
            eprintln!("usage: sshore [connect <alias>]");
            std::process::exit(2);
        }
    }
}
