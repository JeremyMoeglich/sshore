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
    /// Included inside a block that does not apply to every host.
    conditional: bool,
}

impl SourceFile {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn config(&self) -> &ConfigFile {
        &self.config
    }

    /// Read only where the block that includes it applies.
    pub fn conditional(&self) -> bool {
        self.conditional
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
            hosts.read_file(path, base, &[], &mut HashSet::new(), &mut HashSet::new());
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

    pub fn file_index(&self, path: &Path) -> Option<usize> {
        self.files.iter().position(|file| file.path == path)
    }

    /// Files that could not be read, as user-facing messages.
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    pub fn find(&self, alias: &str) -> Option<&Host> {
        self.hosts.iter().find(|host| host.alias == alias)
    }

    /// Reads `path` inside the blocks of `scope` that include it: their `Host` patterns, or
    /// `None` for a `Match`, which is not decided here.
    fn read_file(&mut self, path: &Path, base: &Path, scope: &[Option<Vec<String>>], visited: &mut HashSet<PathBuf>, seen_aliases: &mut HashSet<String>) {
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
        let conditional = scope.iter().any(|patterns| patterns.as_deref() != Some(&["*".to_string()][..]));
        self.files.push(SourceFile { path: path.to_path_buf(), config: config.clone(), conditional });

        // Walk lines in order so includes and hosts interleave the way ssh reads them.
        let blocks = config.blocks();
        let mut current: Option<&Block> = None;
        for (index, line) in config.lines().iter().enumerate() {
            if let Some(block) = blocks.iter().find(|block| block.header() == index) {
                current = Some(block);
                // a host defined in an included file is defined only if the including blocks apply to it
                let reachable = |alias: &str| scope.iter().all(|patterns| patterns.as_ref().is_some_and(|patterns| effective::host_matches(alias, patterns)));
                for pattern in block.host_patterns(&config).unwrap_or_default() {
                    if is_concrete_pattern(pattern) && reachable(pattern) && seen_aliases.insert(pattern.clone()) {
                        self.hosts.push(Host { alias: pattern.clone(), file, block: block.clone() });
                    }
                }
                continue;
            }
            let Some((keyword, args)) = line.directive() else { continue };
            if !keyword.eq_ignore_ascii_case("Include") {
                continue;
            }
            // an Include inside a block is read only where the block applies
            if scope.len() >= MAX_INCLUDE_DEPTH {
                self.errors.push(format!("{}: includes nested too deeply", path.display()));
                continue;
            }
            let mut inner = scope.to_vec();
            inner.push(match current {
                Some(block) if !block.matches_all(&config) => block.host_patterns(&config).map(<[String]>::to_vec),
                // everywhere
                _ => Some(vec!["*".to_string()]),
            });
            for included in include_paths(args, base) {
                self.read_file(&included, base, &inner, visited, seen_aliases);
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
        // `conditional` is defined in a file only `Host dup last` includes, which never applies to it
        assert_eq!(aliases, ["first", "from-a", "dup", "from-b", "last"]);
        assert!(hosts.files().iter().find(|file| file.path().ends_with("skipped.conf")).unwrap().conditional());
        assert!(!hosts.files().iter().find(|file| file.path().ends_with("a.conf")).unwrap().conditional());
        // in the order ssh reads them
        let files: Vec<_> = hosts.files().iter().map(|file| file.path().file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(files, ["config", "a.conf", "b.conf", "skipped.conf"]);
        let dup = hosts.find("dup").unwrap();
        assert!(hosts.files()[dup.file()].path().ends_with("conf.d/a.conf"));
        assert_eq!(dup.block().description(hosts.files()[dup.file()].config()), "Team box");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
