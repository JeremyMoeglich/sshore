//! Shells load a static script once and request plain alias names on demand.
//! Keep config contents out of the script, including when a shared file changes.
use std::io::{self, Write};

use sshore_core::hosts::Hosts;

pub fn print(shell: &str) {
    let script = match shell {
        "bash" => include_str!("../assets/completions/sshore.bash"),
        "zsh" => include_str!("../assets/completions/_sshore"),
        "fish" => include_str!("../assets/completions/sshore.fish"),
        "powershell" => include_str!("../assets/completions/sshore.ps1"),
        "--aliases" => {
            let _ = write_aliases(&Hosts::load(), io::stdout().lock());
            return;
        }
        _ => {
            eprintln!("usage: sshore --completions <bash|zsh|fish|powershell>");
            std::process::exit(2);
        }
    };
    print!("{script}");
}

fn write_aliases(hosts: &Hosts, mut out: impl Write) -> io::Result<()> {
    for host in hosts.hosts() {
        let alias = host.alias();
        // One literal name per line. Tabs introduce descriptions in fish.
        if !alias.is_empty() && !alias.chars().any(char::is_control) {
            writeln!(out, "{alias}")?;
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn completion_follows_local_includes_and_keeps_aliases_literal() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let included = dir.path().join("team.conf");
        fs::write(&config, "Include team.conf\nHost web web-2 * !skip\n  HostName internal\n").unwrap();
        fs::write(&included, "Host db web *.local \"abc\tdef\" box$1\n").unwrap();
        let aliases = || {
            let mut out = Vec::new();
            write_aliases(&Hosts::load_from(&config), &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(aliases(), "db\nweb\nbox$1\nweb-2\n");
        fs::write(included, "Host db-new\n").unwrap();
        assert_eq!(aliases(), "db-new\nweb\nweb-2\n");
    }
}
