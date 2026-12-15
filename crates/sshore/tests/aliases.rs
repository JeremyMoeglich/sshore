#![cfg(unix)]

use std::fs;
use std::process::Command;

fn fixture() -> (tempfile::TempDir, Command) {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".ssh")).unwrap();
    // Echo the arguments instead of making a network connection.
    std::os::unix::fs::symlink("/bin/echo", home.path().join("ssh")).unwrap();
    let mut cli = Command::new(env!("CARGO_BIN_EXE_sshore"));
    cli.env_clear().env("HOME", home.path()).env("PATH", home.path());
    (home, cli)
}

#[test]
fn list_follows_includes_and_keeps_names_literal() {
    let (home, mut cli) = fixture();
    let config = home.path().join(".ssh/config");
    let included = home.path().join(".ssh/team.conf");
    fs::write(config, "Include team.conf\nHost web web-2 * !skip\n  HostName internal\n").unwrap();
    fs::write(&included, "Host db web *.local \"abc\tdef\" box$1\n").unwrap();
    cli.arg("list");
    let out = cli.output().unwrap();
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    assert_eq!(out.stdout, b"db\nweb\nbox$1\nweb-2\n");
    fs::write(included, "Host db-new\n").unwrap();
    assert_eq!(cli.output().unwrap().stdout, b"db-new\nweb\nweb-2\n");
}

#[test]
fn typo_suggests_an_alias_without_starting_ssh() {
    let (home, mut cli) = fixture();
    fs::write(home.path().join(".ssh/config"), "Host bastion\nHost *\n").unwrap();
    let out = cli.args(["connect", "bastoin"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(error.contains("unknown SSH alias \"bastoin\""));
    assert!(error.contains("Did you mean \"bastion\"?"));
    assert!(error.contains("sshore list"));
}

#[test]
fn exact_alias_goes_to_ssh_unchanged() {
    let (home, mut cli) = fixture();
    fs::write(home.path().join(".ssh/config"), "Host DB-01 DB-02\n").unwrap();
    let out = cli.args(["connect", "DB-01"]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"-- DB-01\n");
}

#[test]
#[cfg(not(target_os = "macos"))]
fn connect_removes_only_the_obsolete_keepass_index() {
    let (home, mut cli) = fixture();
    fs::write(home.path().join(".ssh/config"), "Host web\n").unwrap();
    let data = home.path().join("data/sshore");
    fs::create_dir_all(&data).unwrap();
    let index = data.join("store-index.toml");
    let other = data.join("never-save");
    fs::write(&index, b"old cache").unwrap();
    fs::write(&other, b"me@web").unwrap();
    cli.env("XDG_DATA_HOME", home.path().join("data")).args(["connect", "web"]);
    for _ in 0..2 {
        let out = cli.output().unwrap();
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        assert!(!index.exists());
        assert_eq!(fs::read(&other).unwrap(), b"me@web");
    }

    // An unexpected directory must survive, and cleanup errors must be visible.
    fs::create_dir(&index).unwrap();
    let out = cli.output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("store-index.toml"));
    assert!(index.is_dir());
}

#[test]
fn upload_uses_one_login_and_the_same_password_handover_as_connect() {
    use std::os::unix::fs::PermissionsExt;
    use sshore_core::{handover, paths, upload::PublicKey};

    let (dir, mut cli) = fixture();
    let home = dir.path();
    let settings = home.join(if cfg!(target_os = "macos") { "Library/Application Support/sshore" } else { ".config/sshore" });
    fs::create_dir_all(&settings).unwrap();
    fs::write(settings.join("settings.toml"), "[store]\ndatabase = 'unused.kdbx'\n").unwrap();
    fs::write(home.join(".ssh/config"), "Host web\n  HostName example.test\n  User deploy\n").unwrap();
    let public = home.join("test.pub");
    fs::write(&public, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti test\n").unwrap();
    let key = PublicKey::read(&public).unwrap();
    let ssh = home.join("ssh");
    fs::remove_file(&ssh).unwrap();
    fs::write(&ssh, r#"#!/bin/sh
set -eu
echo login >> "$HOME/logins"
[ "$SSH_ASKPASS_REQUIRE" = force ]
[ "$("$SSH_ASKPASS" "deploy@example.test's password: ")" = fixture ]
while [ "$1" != -- ]; do
    case "$1" in -T|-o*) shift ;; *) exit 1 ;; esac
done
[ "$#" = 3 ] && [ "$2" = web ] || exit 1
export PATH=/usr/bin:/bin
exec sh -c "$3"
"#).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();

    let handoff = handover::create(b"[[saved]]\nalias='web'\nuser='deploy'\ntitle='web'\npassword='fixture'\n").unwrap();
    cli.env("XDG_RUNTIME_DIR", paths::runtime_dir());
    cli.args(["connect", "--handover", &handoff.to_string(), "--upload-key", &key.argument(), "web"]);
    let out = cli.output().unwrap();
    let message = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && message.contains("Public key added"), "{message}");
    assert_eq!(fs::read(home.join(".ssh/authorized_keys")).unwrap(), fs::read(public).unwrap());
    assert_eq!(fs::read_to_string(home.join("logins")).unwrap(), "login\n");
    assert!(!handoff.pending());
}
