// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end tests of what the real `cerbero` binary does without a terminal.
//! The commands that ask questions are in `vault.rs`.

use std::process::{Command, Output, Stdio};

#[allow(
    clippy::expect_used,
    reason = "test helper; failing to start the binary must fail the test"
)]
fn cerbero(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cerbero"))
        .args(args)
        .env_remove("CERBERO_VAULT")
        .stdin(Stdio::null())
        .output()
        .expect("the cerbero binary should start")
}

#[test]
fn version_prints_program_and_format_versions() {
    let out = cerbero(&["--version"]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.starts_with("cerbero "),
        "unexpected output: {stdout}"
    );
    assert!(
        stdout.contains("vault format "),
        "unexpected output: {stdout}"
    );
}

#[test]
fn wrong_usage_fails_with_exit_code_2() {
    for args in [
        &[][..],
        &["no-such-command"],
        &["add", "login"],
        &["add", "no-such-kind", "name"],
        &["add", "login", " name"],
        &["show"],
    ] {
        let out = cerbero(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{args:?}");
    }
}

#[test]
fn a_missing_or_unreadable_vault_is_reported_without_asking_for_a_password() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.cerbero");
    let garbage = directory.path().join("garbage.cerbero");
    std::fs::write(&garbage, "not a vault").unwrap();

    for args in [
        &["list"][..],
        &["show", "x"],
        &["add", "login", "x"],
        &["edit", "x"],
        &["remove", "x"],
        &["passwd"],
        &["recover"],
    ] {
        for (path, message) in [(&missing, "there is no vault"), (&garbage, "this file")] {
            let mut args = args.to_vec();
            args.extend(["--vault", path.to_str().unwrap()]);
            let out = cerbero(&args);
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert_eq!(out.status.code(), Some(1), "{args:?}");
            assert!(stderr.contains(message), "{args:?}: {stderr}");
        }
    }
    assert!(!missing.exists());
}
