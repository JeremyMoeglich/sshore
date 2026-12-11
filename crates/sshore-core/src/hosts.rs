//! Finds the files ssh reads and the hosts defined in them.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::config::{Block, ConfigFile, is_concrete_pattern};
use crate::effective::{self, include_paths};

/// ssh's own limit for nested `Include`s.
const MAX_INCLUDE_DEPTH: usize = 16;

#[derive(Debug, Clone)]
pub struct SourceFile {
    path: PathBuf,
    config: ConfigFile,
}

impl SourceFile {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn config(&self) -> &ConfigFile {
        &self.config
    }
}

#[derive(Debug, Clone)]
pub struct Host {
    alias: String,
    file: usize,
    block: Block,
}

impl Host {
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// Index into [`Hosts::files`].
    pub fn file(&self) -> usize {
        self.file
    }

    pub fn block(&self) -> &Block {
        &self.block
    }
}

/// `~/.ssh/config`, the files it includes, and the concrete host aliases they define.
///
/// The system config is left out here: it holds defaults rather than hosts, which
/// [`effective`](crate::effective) applies.
#[derive(Debug, Clone, Default)]
pub struct Hosts {
    files: Vec<SourceFile>,
    hosts: Vec<Host>,
    errors: Vec<String>,
}

impl Hosts {
    pub fn load() -> Self {
        match effective::user_config() {
            Some(config) => Self::load_from(&config),
            None => Self::default(),
        }
    }

    pub fn load_from(path: &Path) -> Self {
        let mut hosts = Self::default();
        if path.exists() {
            let base = path.parent().unwrap_or(Path::new(""));
            hosts.read_file(path, base, 0, &mut HashSet::new(), &mut HashSet::new());
        }
        hosts
    }

    pub fn files(&self) -> &[SourceFile] {
        &self.files
    }

    /// Hosts in ssh's evaluation order; an alias appears once, at its first definition.
    pub fn hosts(&self) -> &[Host] {
        &self.hosts
    }

    /// Files that could not be read, as user-facing messages.
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    pub fn find(&self, alias: &str) -> Option<&Host> {
        self.hosts.iter().find(|host| host.alias == alias)
    }

    fn read_file(
        &mut self,
        path: &Path,
        base: &Path,
        depth: usize,
        visited: &mut HashSet<PathBuf>,
        seen_aliases: &mut HashSet<String>,
    ) {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        if !visited.insert(canonical) {
            return;
        }
        let config = match std::fs::read(path).map(String::from_utf8) {
            Ok(Ok(text)) => ConfigFile::parse(&text),
            Ok(Err(_)) => return self.errors.push(format!("{}: not valid UTF-8", path.display())),
            Err(err) => return self.errors.push(format!("{}: {err}", path.display())),
        };
        let file = self.files.len();
        self.files.push(SourceFile { path: path.to_path_buf(), config: config.clone() });

        // Walk lines in order so includes and hosts interleave the way ssh reads them.
        let blocks = config.blocks();
        let mut current: Option<&Block> = None;
        for (index, line) in config.lines().iter().enumerate() {
            if let Some(block) = blocks.iter().find(|block| block.header() == index) {
                current = Some(block);
                for pattern in block.host_patterns(&config).unwrap_or_default() {
                    if is_concrete_pattern(pattern) && seen_aliases.insert(pattern.clone()) {
                        self.hosts.push(Host { alias: pattern.clone(), file, block: block.clone() });
                    }
                }
            }
            let Some((keyword, args)) = line.directive() else { continue };
            // An Include inside a Host or Match block only applies when that block matches.
            if !keyword.eq_ignore_ascii_case("Include") || current.is_some_and(|block| !block.matches_all(&config)) {
                continue;
            }
            if depth >= MAX_INCLUDE_DEPTH {
                self.errors.push(format!("{}: includes nested too deeply", path.display()));
                continue;
            }
            for included in include_paths(args, base) {
                self.read_file(&included, base, depth + 1, visited, seen_aliases);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_includes_in_order_and_keeps_first_definition() {
        let dir = std::env::temp_dir().join(format!("sshore-hosts-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("conf.d")).unwrap();
        let main = dir.join("config");
        std::fs::write(
            &main,
            format!(
                "Host first\n  User a\nHost *\nInclude {}/conf.d/*.conf\nHost dup last\nInclude {}/skipped.conf\n",
                dir.display(),
                dir.display()
            ),
        )
        .unwrap();
        std::fs::write(dir.join("conf.d/b.conf"), "Host from-b *.wild\n").unwrap();
        std::fs::write(dir.join("conf.d/a.conf"), "# Team box\nHost from-a dup\n").unwrap();
        std::fs::write(dir.join("skipped.conf"), "Host conditional\n").unwrap();

        let hosts = Hosts::load_from(&main);
        let aliases: Vec<_> = hosts.hosts().iter().map(Host::alias).collect();
        assert_eq!(aliases, ["first", "from-a", "dup", "from-b", "last"]);
        let dup = hosts.find("dup").unwrap();
        assert!(hosts.files()[dup.file()].path().ends_with("conf.d/a.conf"));
        assert_eq!(dup.block().description(hosts.files()[dup.file()].config()), "Team box");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
