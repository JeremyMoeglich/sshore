//! Merge in SSH reading order. Never sort rules, deduplicate repeated settings,
//! or put conflict markers into a file that ssh might read.
use std::collections::{HashMap, HashSet};

use crate::config::{ConfigFile, Line, is_concrete_pattern};

#[derive(Debug, Clone)]
pub struct Conflict {
    pub label: String,
    pub original: String,
    pub local: String,
    pub shared: String,
}

#[derive(Debug, Clone, Default)]
pub struct Merge {
    pub conflicts: Vec<Conflict>,
    // Uncontested text before, between and after the choices.
    spans: Vec<String>,
}

impl Merge {
    pub fn resolve(&self, shared: &[bool]) -> String {
        let mut text = String::new();
        for (i, span) in self.spans.iter().enumerate() {
            text.push_str(span);
            if let Some(c) = self.conflicts.get(i) {
                text.push_str(if shared.get(i) == Some(&true) { &c.shared } else { &c.local });
            }
        }
        text
    }

    fn append(&mut self, text: &str) {
        if self.spans.is_empty() {
            self.spans.push(String::new());
        }
        self.spans.last_mut().unwrap().push_str(text);
    }

    fn choose(&mut self, label: &str, original: &str, local: &str, shared: &str) {
        self.append("");
        self.conflicts.push(Conflict { label: label.into(), original: original.into(), local: local.into(), shared: shared.into() });
        self.spans.push(String::new());
    }

    fn combine(&mut self, label: &str, base: &str, local: &str, shared: &str, blocks: bool) {
        if local == shared || shared == base {
            return self.append(local);
        }
        if local == base {
            return self.append(shared);
        }
        let Some([b, l, s]) = sections([base, local, shared], blocks) else {
            return self.choose(label, base, local, shared);
        };
        let Some(order) = order(&b, &l, &s, blocks) else {
            return self.choose(label, base, local, shared);
        };
        for key in order {
            let [old, here, there] = [&b, &l, &s].map(|f| f.text.get(&key).map_or("", String::as_str));
            let name = if blocks { key.clone() } else { format!("{label} · {key}") };
            if here == there || there == old {
                self.append(here);
            } else if here == old {
                self.append(there);
            } else if blocks && [&b, &l, &s].iter().all(|f| f.text.contains_key(&key)) {
                self.combine(&name, old, here, there, false);
            } else {
                self.choose(&name, old, here, there);
            }
        }
    }
}

pub(super) fn merge(base: Option<&str>, local: &str, shared: &str) -> Merge {
    let mut result = Merge::default();
    match base {
        None if local != shared => result.choose("First sync", "", local, shared),
        _ => result.combine("File order or repeated rules", base.unwrap_or(""), local, shared, true),
    }
    result
}

#[derive(Default)]
struct Sections {
    keys: Vec<String>,
    text: HashMap<String, String>,
}

fn lines(lines: &[Line]) -> String {
    lines.iter().flat_map(|line| [line.text(), "\n"]).collect()
}

fn split(text: &str, blocks: bool) -> Option<Sections> {
    let file = ConfigFile::parse(text);
    let mut out = Sections::default();
    let mut add = |key: String, value: String| {
        out.keys.push(key.clone());
        out.text.insert(key, value).is_none().then_some(())
    };
    if blocks {
        let rules = file.blocks();
        let start = |i| rules.get(i).map_or(file.lines().len(), |b: &crate::config::Block| b.description_lines().start);
        add("Defaults".into(), lines(&file.lines()[..start(0)]))?;
        for (i, block) in rules.iter().enumerate() {
            let (keyword, args) = file.lines()[block.header()].directive()?;
            let key = if keyword.eq_ignore_ascii_case("host") {
                format!("Host {}", args.join(" ").to_ascii_lowercase())
            } else {
                format!("Match {}", args.join(" "))
            };
            add(key, lines(&file.lines()[start(i)..start(i + 1)]))?;
        }
    } else {
        let mut from = 0;
        for (i, line) in file.lines().iter().enumerate() {
            if let Some((keyword, _)) = line.directive() {
                let key = keyword.to_ascii_lowercase();
                if i > from {
                    add(format!("# before {key}"), lines(&file.lines()[from..i]))?;
                }
                add(key, format!("{}\n", line.text()))?;
                from = i + 1;
            }
        }
        if from < file.lines().len() {
            add("# end".into(), lines(&file.lines()[from..]))?;
        }
    }
    Some(out)
}

fn concrete(key: &str) -> bool {
    key.strip_prefix("Host ").is_some_and(|alias| !alias.contains(' ') && is_concrete_pattern(alias))
}

fn sections([base, local, shared]: [&str; 3], blocks: bool) -> Option<[Sections; 3]> {
    let base = split(base, blocks)?;
    let mut local = split(local, blocks)?;
    let mut shared = split(shared, blocks)?;
    if blocks {
        let mut renamed = HashMap::new();
        for side in [&mut local, &mut shared] {
            let removed: Vec<_> = base.keys.iter().filter(|k| !side.text.contains_key(*k)).collect();
            let added: Vec<_> = side.keys.iter().filter(|k| !base.text.contains_key(*k)).collect();
            if removed.is_empty() || added.is_empty() {
                continue;
            }
            // Only infer a rename for a single literal Host with the same body
            // and position. A delete plus unrelated insert must not inherit edits.
            let ([old], [new]) = (&removed[..], &added[..]) else { return None };
            let without_header = |s: &str| {
                let f = ConfigFile::parse(s);
                let header = f.blocks()[0].header();
                lines(&f.lines()[..header]) + &lines(&f.lines()[header + 1..])
            };
            if !concrete(old) || !concrete(new) || without_header(&base.text[*old]) != without_header(&side.text[*new]) {
                return None;
            }
            if renamed.insert((*new).clone(), (*old).clone()).is_some_and(|previous| &previous != *old) {
                return None;
            }
            let value = side.text.remove(*new)?;
            let index = side.keys.iter().position(|k| k == *new)?;
            side.keys[index] = (*old).clone();
            side.text.insert((*old).clone(), value);
            if side.keys != base.keys {
                return None;
            }
        }
        // The other side may have independently added the new name. After
        // remapping the rename this would otherwise introduce duplicate Hosts.
        if renamed.keys().any(|k| local.text.contains_key(k) || shared.text.contains_key(k)) {
            return None;
        }
    }
    Some([base, local, shared])
}

// Keep deleted keys as empty slots until we know if the other side edited them.
// Anchor insertions to the following original key, never to a line number.
fn order(base: &Sections, local: &Sections, shared: &Sections, blocks: bool) -> Option<Vec<String>> {
    let positions: HashMap<_, _> = base.keys.iter().enumerate().map(|(i, k)| (k, i)).collect();
    let additions = |side: &Sections| {
        let mut slots = vec![vec![]; base.keys.len() + 1];
        let mut next = base.keys.len();
        for key in side.keys.iter().rev() {
            if let Some(&i) = positions.get(key) {
                if i >= next {
                    return None;
                }
                next = i;
            } else {
                slots[next].push(key.clone());
            }
        }
        Some(slots)
    };
    let mut keys = vec![];
    for (i, (a, b)) in additions(local)?.into_iter().zip(additions(shared)?).enumerate() {
        if a != b && !a.is_empty() && !b.is_empty() {
            // Different additions at one spot only commute for disjoint aliases
            // or simple settings. Avoid guessing around patterns and comments.
            let independent = |k: &String| if blocks { concrete(k) } else { !k.starts_with('#') && k != "include" };
            if !a.iter().chain(&b).all(independent) || a.iter().any(|k| b.contains(k)) {
                return None;
            }
        }
        if a != b {
            keys.extend(a.into_iter().rev());
        }
        keys.extend(b.into_iter().rev());
        if let Some(key) = base.keys.get(i) {
            keys.push(key.clone());
        }
    }
    (keys.iter().collect::<HashSet<_>>().len() == keys.len()).then_some(keys)
}
