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
