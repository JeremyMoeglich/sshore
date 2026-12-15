//! Listing, completion and connect use the same local SSH aliases as the sidebar.
use std::io::{self, Write};

use sshore_core::hosts::{Host, Hosts};
use sshore_core::{ssh, store, upload::PublicKey};

pub fn completions(shell: &str) {
    let script = match shell {
        "bash" => include_str!("../assets/completions/sshore.bash"),
        "zsh" => include_str!("../assets/completions/_sshore"),
        "fish" => include_str!("../assets/completions/sshore.fish"),
        "powershell" => include_str!("../assets/completions/sshore.ps1"),
        _ => {
            eprintln!("usage: sshore --completions <bash|zsh|fish|powershell>");
            std::process::exit(2);
        }
    };
    print!("{script}");
}

fn aliases(hosts: &Hosts) -> impl Iterator<Item = &str> {
    // One literal name per line. Tabs introduce descriptions in fish.
    hosts.hosts().iter().map(Host::alias).filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
}

fn report_errors(hosts: &Hosts) {
    for error in hosts.errors() {
        eprintln!("sshore: {error}");
    }
}

pub fn list() -> i32 {
    let hosts = Hosts::load();
    report_errors(&hosts);
    let mut out = io::stdout().lock();
    for alias in aliases(&hosts) {
        if let Err(error) = writeln!(out, "{alias}") {
            if error.kind() == io::ErrorKind::BrokenPipe {
                break;
            }
            eprintln!("sshore: could not write the alias list: {error}");
            return 1;
        }
    }
    i32::from(!hosts.errors().is_empty())
}

pub fn connect(alias: &str, handover: Option<&str>, upload: Option<&str>) -> i32 {
    let Some(encoded) = upload else { return run(alias, handover, None) };
    let code = match PublicKey::from_argument(encoded) {
        Ok(key) => run(alias, handover, Some(&key)),
        Err(error) => {
            eprintln!("sshore: {error}");
            1
        }
    };
    // A GUI upload opens a short-lived terminal. Keep every result readable,
    // including errors before ssh was started (e.g. a removed alias).
    let _ = write!(io::stderr(), "\nPress Enter to close.");
    let _ = io::stdin().read_line(&mut String::new());
    code
}

fn run(alias: &str, handover: Option<&str>, upload: Option<&PublicKey>) -> i32 {
    let hosts = Hosts::load();
    if aliases(&hosts).any(|name| name == alias) {
        drop(hosts);
        if let Err(error) = store::remove_legacy_index() {
            eprintln!("sshore: {error}");
        }
        return ssh::connect(alias, handover, upload);
    }
    if !hosts.errors().is_empty() {
        report_errors(&hosts);
        eprintln!("sshore: could not verify alias {alias:?} because the SSH config could not be fully read.");
        return 1;
    }
    if aliases(&hosts).next().is_none() {
        eprintln!("sshore: no SSH aliases found. Add a Host entry to ~/.ssh/config before connecting.");
        return 1;
    }
    eprintln!("sshore: unknown SSH alias {alias:?}.");
    let matches = suggestions(alias, aliases(&hosts));
    match matches.as_slice() {
        [] => {}
        [name] => eprintln!("Did you mean {name:?}?"),
        _ => {
            eprintln!("Did you mean one of these?");
            for name in matches {
                eprintln!("  {name}");
            }
        }
    }
    eprintln!("Run `sshore list` to see all configured aliases.");
    1
}

fn suggestions<'a>(input: &str, names: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let query = input.trim().to_lowercase();
    let len = query.chars().count();
    if len == 0 {
        return Vec::new();
    }
    let mut candidates = Vec::new();
    for name in names {
        let lower = name.to_lowercase();
        let size = lower.chars().count();
        let rank = if lower == query {
            (0, 0)
        } else if lower.starts_with(&query) {
            (1, size)
        } else if len >= 2 && lower.contains(&query) {
            (2, size)
        } else {
            // Count a swapped pair as one typo. Avoid quadratic comparisons
            // for unbounded arguments and names too different in length.
            let limit = (len / 3).clamp(1, 3);
            let distance = ((2..=256).contains(&len) && size.abs_diff(len) <= limit).then(|| strsim::osa_distance(&query, &lower));
            if let Some(distance) = distance.filter(|&d| d <= limit) {
                (3, distance)
            } else if len >= 3 && size <= len.saturating_mul(3) && is_abbreviation(&query, &lower) {
                (4, size)
            } else {
                continue;
            }
        };
        candidates.push((rank, name));
    }
    candidates.sort_unstable();
    candidates.into_iter().take(3).map(|(_, name)| name).collect()
}

// Anchor skipped-letter matches so "bstn" suggests "bastion" but skips "db-staging".
fn is_abbreviation(query: &str, name: &str) -> bool {
    let mut query = query.chars();
    let mut chars = name.chars();
    query.next() == chars.next() && query.all(|wanted| chars.any(|c| c == wanted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_typos_and_ranks_short_prefixes_before_substrings() {
        let names = ["prod-web", "web-2", "web-1", "web-backup", "bastion", "db-staging", "db"];
        let suggest = |input| suggestions(input, names.into_iter());
        assert_eq!(suggest("bastoin"), ["bastion"]);
        assert_eq!(suggest("bastiom"), ["bastion"]);
        assert_eq!(suggest("bstn"), ["bastion"]);
        assert_eq!(suggest("WEB"), ["web-1", "web-2", "web-backup"]);
        assert_eq!(suggest("DB"), ["db", "db-staging"]);
        assert!(suggest("unrelated").is_empty());
        assert!(suggest("").is_empty());
    }
}
