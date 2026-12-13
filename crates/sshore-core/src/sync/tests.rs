use super::*;
use tempfile::TempDir;

const BASE: &str = "# Gateway\nHost edge\n  User ops\n  Port 22\n";
struct Pair {
    dir: TempDir,
    local: PathBuf,
    shared: PathBuf,
}

impl Pair {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config");
        let shared = dir.path().join("team hosts");
        fs::write(&local, BASE).unwrap();
        Self { dir, local, shared }
    }

    fn linked() -> Self {
        let pair = Self::new();
        pair.link();
        assert!(matches!(pair.check(), Status::Missing));
        assert!(matches!(pair.run(Action::Create).unwrap(), Status::Synced));
        pair
    }

    fn link(&self) {
        assert!(matches!(self.run(Action::Link(self.shared.to_str().unwrap().into())).unwrap(), Status::Linked));
    }

    fn local_text(&self, body: &str) -> String {
        format!("#@sync: {}\n{body}", self.shared.display())
    }

    fn edit(&self, body: &str) {
        fs::write(&self.local, self.local_text(body)).unwrap();
    }

    fn job(&self) -> Job {
        Job {
            path: self.local.clone(),
            expected: target(&Loaded::read(&self.local).unwrap().config).map(String::from),
            configs: vec![self.local.clone()],
            passwords: false,
        }
    }

    // Drop all in-memory state between calls, as for a fresh launch.
    fn run(&self, action: Action) -> Result<Status, String> {
        self.job().run_in(action, self.dir.path())
    }

    fn check(&self) -> Status {
        self.run(Action::Check).unwrap()
    }

    fn assert_both(&self, text: &str) {
        assert_eq!(fs::read_to_string(&self.local).unwrap(), self.local_text(text));
        assert_eq!(fs::read_to_string(&self.shared).unwrap(), text);
    }
}

#[test]
fn fresh_process_reconciles_both_external_edits_and_subsequent_one_way_changes() {
    let pair = Pair::linked();
    pair.edit(&BASE.replace("ops", "local"));
    fs::write(&pair.shared, BASE.replace("22", "2200")).unwrap();
    assert!(matches!(pair.check(), Status::Synced));
    let merged = BASE.replace("ops", "local").replace("22", "2200");
    pair.assert_both(&merged);
    pair.edit(BASE);
    assert!(matches!(pair.check(), Status::Synced));
    pair.assert_both(BASE);
    fs::write(&pair.shared, &merged).unwrap();
    assert!(matches!(pair.check(), Status::Synced));
    pair.assert_both(&merged);
}

#[test]
fn first_link_requires_consent_and_no_silent_overwrite() {
    let pair = Pair::new();
    pair.edit(BASE);
    let incoming = BASE.replace("22", "8000");
    fs::write(&pair.shared, &incoming).unwrap();
    assert!(matches!(pair.check(), Status::Confirm));
    pair.link();
    let Status::Review(r) = pair.check() else { panic!() };
    assert!(r.base.is_none());
    assert_eq!(r.merge.resolve(&[true]), incoming);
    assert_eq!(r.merge.resolve(&[false]), BASE);
    assert_eq!(fs::read_to_string(&pair.local).unwrap(), pair.local_text(BASE));
    assert_eq!(fs::read_to_string(&pair.shared).unwrap(), incoming);
    assert!(matches!(pair.run(Action::Apply(r, incoming.clone())).unwrap(), Status::Synced));
    pair.assert_both(&incoming);
}

#[test]
fn conflict_preserves_disjoint_changes_and_rejects_stale_review() {
    let pair = Pair::linked();
    let here = BASE.replace("22", "2200").replace("Gateway", "new name");
    let there = BASE.replace("22", "2244").replace("ops", "staff");
    pair.edit(&here);
    fs::write(&pair.shared, &there).unwrap();
    let Status::Review(r) = pair.check() else { panic!() };
    assert_eq!(r.merge.conflicts.len(), 1);
    assert_eq!(r.merge.resolve(&[true]), there.replace("Gateway", "new name"));
    assert_eq!(r.merge.resolve(&[false]), here.replace("ops", "staff"));
    assert_eq!(r.base.as_deref(), Some(BASE));
    fs::write(&pair.shared, BASE).unwrap();
    assert!(pair.run(Action::Apply(r, here.clone())).is_err());
    assert_eq!(fs::read_to_string(&pair.local).unwrap(), pair.local_text(&here));
    assert_eq!(fs::read_to_string(&pair.shared).unwrap(), BASE);
    assert!(matches!(pair.check(), Status::Synced));
    pair.assert_both(&here);
}

#[test]
fn missing_target_never_recreated_and_failed_publish_keeps_base() {
    let pair = Pair::linked();
    fs::remove_file(&pair.shared).unwrap();
    let here = BASE.replace("ops", "new");
    pair.edit(&here);
    assert!(matches!(pair.check(), Status::Missing));
    assert!(!pair.shared.exists());
    fs::write(&pair.shared, BASE).unwrap();
    let original = pair.shared.metadata().unwrap().permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    fs::set_permissions(&pair.shared, readonly).unwrap();
    assert!(pair.run(Action::Check).unwrap_err().contains("read-only"));
    fs::set_permissions(&pair.shared, original).unwrap();
    assert_eq!(fs::read_to_string(&pair.shared).unwrap(), BASE);
    fs::write(&pair.shared, BASE.replace("22", "2200")).unwrap();
    assert!(matches!(pair.check(), Status::Synced));
    pair.assert_both(&here.replace("22", "2200"));
}

#[test]
fn pause_relink_disconnect_and_stale_jobs() {
    let pair = Pair::linked();
    let (state, lock) = state_path(pair.dir.path(), &pair.local).unwrap();
    drop(lock);
    let saved: State = toml::from_str(&fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(saved.base.as_deref(), Some(BASE));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&state).unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(fs::metadata(state.parent().unwrap()).unwrap().permissions().mode() & 0o077, 0);
    }
    let job = pair.job();
    assert!(matches!(pair.run(Action::Pause(true)).unwrap(), Status::Paused));
    fs::write(&pair.shared, "").unwrap();
    assert!(matches!(pair.check(), Status::Paused));
    assert!(matches!(pair.run(Action::Pause(false)).unwrap(), Status::Review(_)));
    let next = pair.dir.path().join("another");
    fs::write(&next, BASE.replace("22", "2200")).unwrap();
    pair.run(Action::Link(next.to_str().unwrap().into())).unwrap();
    assert!(job.run_in(Action::Check, pair.dir.path()).is_err());
    let Status::Review(r) = pair.check() else { panic!() };
    assert!(r.base.is_none());
    assert!(matches!(pair.run(Action::Disconnect).unwrap(), Status::Unlinked));
    assert!(!state.exists());
    assert_eq!(fs::metadata(state.with_extension("lock")).unwrap().len(), 0);
    assert_eq!(fs::read_to_string(&pair.local).unwrap(), BASE);
    assert_eq!(fs::read_to_string(&pair.shared).unwrap(), "");
    assert_eq!(fs::read_to_string(&next).unwrap(), BASE.replace("22", "2200"));
}

#[test]
fn review_incoming_commands_and_password_routing_without_executing_them() {
    let pair = Pair::linked();
    for change in ["  ProxyCommand example", "  Include config", "  StrictHostKeyChecking no", "Match exec true", "  LocalForward 8080 localhost:80"] {
        fs::write(&pair.shared, format!("{BASE}{change}\n")).unwrap();
        assert!(matches!(pair.check(), Status::Review(_)), "{change}");
        assert_eq!(fs::read_to_string(&pair.local).unwrap(), pair.local_text(BASE));
    }
    fs::write(&pair.shared, BASE.replace("22", "8000")).unwrap();
    let mut job = pair.job();
    job.passwords = true;
    assert!(matches!(job.run_in(Action::Check, pair.dir.path()).unwrap(), Status::Review(_)));
    assert_eq!(fs::read_to_string(&pair.local).unwrap(), pair.local_text(BASE));
}

#[test]
fn refuse_nested_metadata_invalid_text_and_self_links() {
    let pair = Pair::linked();
    for bad in ["#@sync: /other\n", "Host bad\n#@sync: /other\n", "Host bad\n  Port 66000\n", "Host bad\0\n", "<<<<<<< local\n"] {
        fs::write(&pair.shared, bad).unwrap();
        assert!(pair.run(Action::Check).is_err(), "{bad}");
        assert_eq!(fs::read_to_string(&pair.local).unwrap(), pair.local_text(BASE));
    }
    fs::remove_file(&pair.shared).unwrap();
    fs::hard_link(&pair.local, &pair.shared).unwrap();
    assert!(pair.run(Action::Check).is_err());
}

#[test]
fn metadata_is_outside_rules_and_crlf_is_per_copy() {
    let pair = Pair::new();
    fs::write(&pair.local, BASE.replace('\n', "\r\n")).unwrap();
    pair.link();
    let file = Loaded::read(&pair.local).unwrap().config;
    let original = edit::BlockEdit::read(&file, None);
    assert!(original.body.is_empty());
    let mut changed = original.clone();
    changed.body = "ServerAliveInterval 20".into();
    let (edited, _) = edit::save_block(&file, None, &original, &changed);
    assert_eq!(target(&edited), target(&file));
    assert!(matches!(pair.run(Action::Create).unwrap(), Status::Synced));
    let incoming = BASE.replace("ops", "staff");
    fs::write(&pair.shared, &incoming).unwrap();
    assert!(matches!(pair.check(), Status::Synced));
    assert_eq!(fs::read_to_string(&pair.local).unwrap(), pair.local_text(&incoming).replace('\n', "\r\n"));
    assert_eq!(fs::read_to_string(&pair.shared).unwrap(), incoming);
}

#[test]
fn independent_additions_deletions_and_renames() {
    let other = "Host other\n  User a\n";
    let both = format!("{BASE}{other}");
    for (base, here, there, expected) in [
        (BASE, BASE.replace("edge", "public"), BASE.replace("22", "443"), BASE.replace("edge", "public").replace("22", "443")),
        (&both, BASE.to_owned(), both.replace("ops", "team"), BASE.replace("ops", "team")),
        (BASE, both.clone(), format!("{BASE}Host third\n"), format!("{both}Host third\n")),
        (BASE, format!("{BASE}  Compression yes\n"), format!("{BASE}  ConnectTimeout 2\n"), format!("{BASE}  Compression yes\n  ConnectTimeout 2\n")),
    ] {
        let merged = merge::merge(Some(base), &here, &there);
        assert!(merged.conflicts.is_empty(), "{merged:?}");
        assert_eq!(merged.resolve(&[]), expected);
    }
}

#[test]
fn ambiguous_edits_require_a_decision() {
    let other = "Host *\n  Port 24\n";
    let both = format!("{BASE}{other}");
    for (base, here, there) in [
        (BASE, String::new(), BASE.replace("ops", "team")),
        (&both, format!("{other}{BASE}"), both.replace("ops", "team")),
        (BASE, BASE.replace("edge", "a"), BASE.replace("edge", "b")),
        (BASE, BASE.replace("edge", "public"), format!("{BASE}Host public\n  Port 2222\n")),
        (BASE, format!("{BASE}{BASE}"), BASE.replace("22", "80")),
        (BASE, format!("{BASE}  Compression yes\n"), format!("{BASE}  Compression no\n")),
    ] {
        assert!(!merge::merge(Some(base), &here, &there).conflicts.is_empty());
    }
}

#[test]
fn included_file_with_an_independent_link_and_an_incoming_loop() {
    let pair = Pair::linked();
    let main = pair.dir.path().join("main");
    fs::write(&main, "Include config\n").unwrap();
    let mut job = pair.job();
    job.configs.insert(0, main.clone());
    let incoming = format!("Include {}\n{BASE}", main.display());
    fs::write(&pair.shared, &incoming).unwrap();
    let Status::Review(r) = job.run_in(Action::Check, pair.dir.path()).unwrap() else { panic!() };
    assert!(job.run_in(Action::Apply(r, incoming), pair.dir.path()).unwrap_err().contains("Include loop"));
    assert_eq!(fs::read_to_string(&pair.local).unwrap(), pair.local_text(BASE));
}

#[test]
fn clearing_a_file_and_invalid_review_results_need_attention() {
    let pair = Pair::linked();
    pair.edit("");
    let Status::Review(r) = pair.check() else { panic!() };
    assert!(pair.run(Action::Apply(r, "#@sync: /second\n".into())).is_err());
    assert_eq!(fs::read_to_string(&pair.shared).unwrap(), BASE);
    assert_eq!(fs::read_to_string(&pair.local).unwrap(), pair.local_text(""));
}
