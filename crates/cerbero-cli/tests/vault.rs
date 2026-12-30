// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end tests of the commands that ask questions. Each one runs the real
//! `cerbero` binary in a pseudo-terminal. Every secret here is synthetic.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "the helpers are not marked as tests, but only tests call them"
)]

use cerbero_core::{
    Entry, EntryKind, KdfParams, MasterPassword, RecoveryKey, SecretString, Vault, Visibility,
};
use rexpect::process::WaitStatus;
use rexpect::session::{PtySession, spawn_command};
use std::fs::{self, File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const MASTER: &str = "synthetic master password";
const NEW_MASTER: &str = "another synthetic master";
const RECOVERY_PROMPT: &str = "Recovery key (hidden, you can paste it): ";
const SECRET: &str = "synthetic-Secret 1";
const TIMEOUT_MS: u64 = 60_000;

/// A directory with a vault that has the cheapest parameters allowed.
struct Fixture {
    directory: TempDir,
}

impl Fixture {
    fn empty_directory() -> Self {
        Self {
            directory: tempfile::tempdir().unwrap(),
        }
    }

    fn with_entries(entries: Vec<Entry>) -> Self {
        Self::with_recovery_key(entries).0
    }

    fn with_recovery_key(entries: Vec<Entry>) -> (Self, RecoveryKey) {
        let fixture = Self::empty_directory();
        let params = KdfParams::new(64 * 1024, 2, 1).unwrap();
        let (mut vault, key) = Vault::create(&MasterPassword::new(MASTER), params).unwrap();
        for entry in entries {
            vault.add_entry(entry).unwrap();
        }
        fs::write(fixture.vault(), vault.save().unwrap()).unwrap();
        (fixture, key)
    }

    fn vault(&self) -> PathBuf {
        self.directory.path().join("test.cerbero")
    }

    fn open(&self) -> Vault {
        open(&self.vault(), MASTER)
    }

    /// Starts `cerbero` on this vault, and optionally sends its stdout to a file.
    fn start(&self, args: &[&str], stdout: Option<&Path>) -> PtySession {
        // `rexpect` turns the echo of the terminal off, which would hide a
        // password prompt that shows what is typed. Turn it on again first.
        let mut command = Command::new("sh");
        let script = if let Some(path) = stdout {
            command.env("STDOUT_FILE", path);
            r#"stty echo && exec "$0" "$@" > "$STDOUT_FILE""#
        } else {
            r#"stty echo && exec "$0" "$@""#
        };
        command
            .args(["-c", script, env!("CARGO_BIN_EXE_cerbero")])
            .args(args)
            .env("CERBERO_VAULT", self.vault());
        spawn_command(command, Some(TIMEOUT_MS)).unwrap()
    }

    /// Runs a command that only asks for the master password. Returns its exit
    /// code and everything that the terminal showed.
    fn run(&self, args: &[&str], password: &str) -> (i32, String) {
        let mut session = self.start(args, None);
        let mut shown = answer(&mut session, "Master password: ", password);
        let (code, rest) = finish(session);
        shown.push_str(&rest);
        (code, shown)
    }
}

fn open(path: &Path, password: &str) -> Vault {
    Vault::open_with_password(&fs::read(path).unwrap(), &MasterPassword::new(password)).unwrap()
}

/// Waits for a prompt and answers it. Returns what was shown before the prompt.
fn answer(session: &mut PtySession, prompt: &str, text: &str) -> String {
    let before = session.exp_string(prompt).unwrap();
    session.send_line(text).unwrap();
    before
}

fn finish(mut session: PtySession) -> (i32, String) {
    let shown = session.exp_eof().unwrap();
    match session.process().wait().unwrap() {
        WaitStatus::Exited(_, code) => (code, shown),
        other => panic!("unexpected end {other:?}: {shown}"),
    }
}

fn entry(kind: EntryKind, name: &str, fields: &[(&str, Visibility, &[u8])]) -> Entry {
    let mut entry = Entry::new(kind, name, 1_000).unwrap();
    for (name, visibility, value) in fields {
        entry.set_field(name, *visibility, value, 1_000).unwrap();
    }
    entry
}

fn login(name: &str) -> Entry {
    let secret = SECRET.as_bytes();
    entry(
        EntryKind::Login,
        name,
        &[
            ("host", Visibility::Visible, b"host.example"),
            ("password", Visibility::Secret, secret),
        ],
    )
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn files_in(directory: &Path) -> usize {
    fs::read_dir(directory).unwrap().count()
}

/// Answers `init` up to the recovery key and returns the key.
fn init_until_recovery_key(session: &mut PtySession) -> SecretString {
    let mut shown = answer(session, "New master password: ", MASTER);
    shown.push_str(&answer(session, "Repeat it: ", MASTER));
    let (before, key) = session
        .exp_regex(r"([0-9A-Z]{4}-){12}[0-9A-Z]{4}[0-9A-Z*~$=]")
        .unwrap();
    shown.push_str(&before);
    assert!(!shown.contains(MASTER), "the password was echoed: {shown}");
    SecretString::from(key)
}

#[test]
fn init_creates_a_vault_that_both_keys_open() {
    use cerbero_core::ExposeSecret;

    let fixture = Fixture::empty_directory();
    let path = fixture.directory.path().join("new/dir/vault.cerbero");
    let stdout = fixture.directory.path().join("stdout");
    let mut session = fixture.start(&["init", "--vault", path.to_str().unwrap()], Some(&stdout));
    let key = init_until_recovery_key(&mut session);
    let key = key.expose_secret();

    let prompt = "confirm that you have it: ";
    answer(&mut session, prompt, "wrong");
    assert!(!path.exists(), "the vault exists before the confirmation");
    // Lower case is accepted, as when the key is typed to recover.
    let last_group = key.rsplit('-').next().unwrap().to_lowercase();
    answer(&mut session, prompt, &last_group);
    assert_eq!(finish(session).0, 0);

    let vault = open(&path, MASTER);
    assert_eq!((vault.revision(), vault.entries().len()), (1, 0));
    assert_eq!(vault.kdf_params(), KdfParams::DEFAULT);
    let recovery_key = RecoveryKey::from_text(key).unwrap();
    assert!(Vault::open_with_recovery_key(&fs::read(&path).unwrap(), &recovery_key).is_ok());

    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(files_in(path.parent().unwrap()), 1);
    // Redirecting the output must not write the recovery key to a file.
    let stdout = fs::read_to_string(stdout).unwrap();
    assert!(stdout.starts_with("Vault created at "), "{stdout}");
    assert!(!stdout.contains(&key[..9]));
}

#[test]
fn init_without_confirming_the_recovery_key_creates_nothing() {
    let fixture = Fixture::empty_directory();
    let mut session = fixture.start(&["init"], None);
    init_until_recovery_key(&mut session);
    for _ in 0..3 {
        answer(&mut session, "confirm that you have it: ", "wrong");
    }
    let (code, shown) = finish(session);
    assert_eq!(code, 1);
    assert!(shown.contains("No vault was created"), "{shown}");
    assert_eq!(files_in(fixture.directory.path()), 0);
}

#[test]
fn init_never_replaces_a_file() {
    let fixture = Fixture::with_entries(vec![login("kept")]);
    let before = fs::read(fixture.vault()).unwrap();
    let (code, shown) = finish(fixture.start(&["init"], None));
    assert_eq!(code, 1);
    assert!(shown.contains("there is already a file"), "{shown}");
    assert_eq!(fs::read(fixture.vault()).unwrap(), before);
}

#[test]
fn init_rejects_empty_and_mistyped_passwords_and_warns_about_short_ones() {
    let fixture = Fixture::empty_directory();

    let mut session = fixture.start(&["init"], None);
    answer(&mut session, "New master password: ", "");
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("cannot be empty"), "{shown}");

    // Each mistake asks again, up to three times.
    let mut session = fixture.start(&["init"], None);
    answer(&mut session, "New master password: ", "short");
    answer(&mut session, "Use it anyway? [y/N] ", "");
    for _ in 0..2 {
        answer(&mut session, "New master password: ", MASTER);
        answer(&mut session, "Repeat it: ", "another synthetic password");
        session.exp_string("are different").unwrap();
    }
    let (code, shown) = finish(session);
    assert!(
        code == 1 && shown.contains("Nothing was changed"),
        "{shown}"
    );

    assert_eq!(files_in(fixture.directory.path()), 0);
}

#[test]
fn a_credential_can_be_added_shown_and_listed() {
    let fixture = Fixture::with_entries(vec![login("a-login")]);
    fs::set_permissions(fixture.vault(), Permissions::from_mode(0o644)).unwrap();

    let mut session = fixture.start(&["add", "console", "vcenter-prod"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "host (Enter to skip): ", " vcenter.example ");
    // What is typed at a visible prompt is echoed. This proves that the check
    // for the hidden prompt below can fail.
    let echoed = answer(&mut session, "username (Enter to skip): ", "admin");
    assert!(echoed.contains("vcenter.example"), "{echoed}");
    // A typing mistake is noticed, and both prompts come back.
    answer(&mut session, "password (hidden): ", "synthetic-Secret 2");
    let mut hidden = answer(&mut session, "repeat password: ", SECRET);
    hidden += &answer(&mut session, "password (hidden): ", SECRET);
    assert!(hidden.contains("are different"), "{hidden}");
    hidden += &answer(&mut session, "repeat password: ", SECRET);
    let (code, shown) = finish(session);
    assert_eq!(code, 0, "{shown}");
    assert!(!hidden.contains("synthetic-Secret"), "echoed: {hidden}");
    assert!(shown.contains("Saved vcenter-prod. Revision 2."), "{shown}");
    assert!(!shown.contains(SECRET), "the password was echoed: {shown}");

    let vault = fixture.open();
    let saved = &vault.entries()[1];
    assert_eq!(saved.kind(), EntryKind::HypervisorConsole);
    let field = |name| saved.field(name).unwrap();
    assert_eq!(field("host").expose_value(), b"vcenter.example");
    assert_eq!(field("password").expose_value(), SECRET.as_bytes());
    assert_eq!(field("password").visibility(), Visibility::Secret);
    assert_eq!(mode(&fixture.vault()), 0o600);

    let (code, shown) = fixture.run(&["show", "vcenter-prod"], MASTER);
    assert_eq!(code, 0);
    assert!(shown.contains("vcenter-prod (console)"), "{shown}");
    assert!(shown.contains("username  admin"), "{shown}");
    assert!(shown.contains("password  [hidden"), "{shown}");
    assert!(!shown.contains(SECRET) && !shown.contains(MASTER));

    let (code, shown) = fixture.run(&["show", "vcenter-prod", "--reveal"], MASTER);
    assert_eq!(code, 0);
    assert!(shown.contains(&format!("password  {SECRET}")), "{shown}");

    let (code, shown) = fixture.run(&["list"], MASTER);
    assert_eq!(code, 0);
    let first = shown.find("login    a-login       host.example").unwrap();
    let second = shown
        .find("console  vcenter-prod  vcenter.example")
        .unwrap();
    assert!(first < second, "{shown}");
    assert!(!shown.contains(SECRET));
}

#[test]
fn a_failed_add_leaves_the_vault_as_it_was() {
    let fixture = Fixture::with_entries(vec![login("taken")]);
    let before = fs::read(fixture.vault()).unwrap();

    let (code, shown) = fixture.run(&["add", "login", "taken"], MASTER);
    assert!(code == 1 && shown.contains("already an entry"), "{shown}");

    let mut session = fixture.start(&["add", "login", "new"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "host (Enter to skip): ", "");
    answer(&mut session, "username (Enter to skip): ", "");
    answer(&mut session, "password (hidden): ", "");
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("cannot be empty"), "{shown}");

    let mut session = fixture.start(&["add", "login", "new"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "host (Enter to skip): ", "");
    answer(&mut session, "username (Enter to skip): ", "");
    for _ in 0..3 {
        answer(&mut session, "password (hidden): ", SECRET);
        answer(&mut session, "repeat password: ", "mistyped");
    }
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("Nothing was saved"), "{shown}");

    // The up arrow, which a terminal sends as an escape sequence.
    let mut session = fixture.start(&["add", "login", "new"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "host (Enter to skip): ", "host\u{1b}[A");
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("control character"), "{shown}");

    assert_eq!(fs::read(fixture.vault()).unwrap(), before);
}

#[test]
fn edit_changes_only_what_was_answered() {
    let fixture = Fixture::with_entries(vec![login("other"), login("server")]);

    let mut session = fixture.start(&["edit", "server"], None);
    answer(&mut session, "Master password: ", MASTER);
    // Keep the host, add a user name and replace the password.
    answer(
        &mut session,
        "host [host.example] (Enter to keep, - to remove): ",
        "",
    );
    answer(&mut session, "username (Enter to skip): ", "admin");
    answer(&mut session, "Enter to keep): ", "synthetic-Secret 2");
    answer(&mut session, "repeat password: ", "synthetic-Secret 2");
    let (code, shown) = finish(session);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Saved server. Revision 2."), "{shown}");
    assert!(!shown.contains("synthetic-Secret"), "{shown}");

    let vault = fixture.open();
    let [other, server] = vault.entries() else {
        panic!("the vault should have two entries");
    };
    let value = |entry: &Entry, name| entry.field(name).map(|f| f.expose_value().to_vec());
    assert_eq!(value(server, "host").unwrap(), b"host.example");
    assert_eq!(value(server, "username").unwrap(), b"admin");
    assert_eq!(value(server, "password").unwrap(), b"synthetic-Secret 2");
    assert!(server.modified() > server.created());
    assert_eq!(value(other, "password").unwrap(), SECRET.as_bytes());
    assert_eq!(other.modified(), 1_000);

    // Remove the host and keep the password.
    let mut session = fixture.start(&["edit", "server"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "- to remove): ", "-");
    answer(&mut session, "username [admin]", "");
    answer(&mut session, "new password", "");
    assert_eq!(finish(session).0, 0);
    let vault = fixture.open();
    assert!(value(&vault.entries()[1], "host").is_none());
    assert_eq!(
        value(&vault.entries()[1], "password").unwrap(),
        b"synthetic-Secret 2"
    );
}

#[test]
fn edit_without_answers_does_not_write_the_vault() {
    let fixture = Fixture::with_entries(vec![login("server")]);
    let before = fs::read(fixture.vault()).unwrap();
    let mut session = fixture.start(&["edit", "server"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "host [", "");
    answer(&mut session, "username", "");
    answer(&mut session, "new password", "");
    let (code, shown) = finish(session);
    assert!(
        code == 0 && shown.contains("Nothing was changed"),
        "{shown}"
    );
    assert_eq!(fs::read(fixture.vault()).unwrap(), before);
}

#[test]
fn remove_asks_first_and_removes_one_entry() {
    let fixture = Fixture::with_entries(vec![login("kept"), login("old")]);
    let before = fs::read(fixture.vault()).unwrap();

    let mut session = fixture.start(&["remove", "old"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(
        &mut session,
        "Remove old (login)? This cannot be undone. [y/N] ",
        "",
    );
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("cancelled"), "{shown}");
    assert_eq!(fs::read(fixture.vault()).unwrap(), before);

    let mut session = fixture.start(&["remove", "old"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "[y/N] ", "y");
    let (code, shown) = finish(session);
    assert!(
        code == 0 && shown.contains("Removed old. Revision 2."),
        "{shown}"
    );
    let vault = fixture.open();
    assert_eq!(vault.entries().len(), 1);
    assert_eq!(vault.entries()[0].name(), "kept");
}

#[test]
fn edit_and_remove_refuse_an_entry_they_cannot_identify_or_handle() {
    let note = entry(EntryKind::SecureNote, "note", &[]);
    let fixture = Fixture::with_entries(vec![login("twice"), login("twice"), note]);
    let before = fs::read(fixture.vault()).unwrap();
    for (args, message) in [
        (["edit", "twice"], "several entries"),
        (["remove", "twice"], "several entries"),
        (["edit", "unknown"], "no entry called"),
        (["remove", "unknown"], "no entry called"),
        (["edit", "note"], "cannot be edited yet"),
    ] {
        let (code, shown) = fixture.run(&args, MASTER);
        assert!(code == 1 && shown.contains(message), "{args:?}: {shown}");
    }
    assert_eq!(fs::read(fixture.vault()).unwrap(), before);
}

#[test]
fn a_wrong_password_and_an_unknown_name_fail() {
    let fixture = Fixture::with_entries(vec![login("known")]);
    let (code, shown) = fixture.run(&["show", "known", "--reveal"], "wrong");
    assert!(code == 1 && shown.contains("wrong password"), "{shown}");
    assert!(!shown.contains(SECRET));

    let (code, shown) = fixture.run(&["show", "unknown"], MASTER);
    assert!(code == 1 && shown.contains("no entry called"), "{shown}");
}

#[test]
fn stored_control_characters_never_reach_the_terminal() {
    let hostile = "\u{1b}]0;owned\u{7}";
    let fixture = Fixture::with_entries(vec![entry(
        EntryKind::SecureNote,
        "note",
        &[
            ("host", Visibility::Visible, hostile.as_bytes()),
            ("binary", Visibility::Secret, &[0xFF, 0x1B]),
        ],
    )]);
    for args in [&["list"][..], &["show", "note", "--reveal"]] {
        let (code, shown) = fixture.run(args, MASTER);
        assert_eq!(code, 0);
        assert!(!shown.contains(hostile), "{shown:?}");
        assert!(shown.contains(r"\u{1b}]0;owned"), "{shown:?}");
    }
}

/// Checks a vault after its master password changed from `MASTER` to
/// `NEW_MASTER`: only the new one and the same recovery key open it.
fn assert_password_changed(fixture: &Fixture, recovery_key: &RecoveryKey) {
    let file = fs::read(fixture.vault()).unwrap();
    assert!(Vault::open_with_password(&file, &MasterPassword::new(MASTER)).is_err());
    let vault = open(&fixture.vault(), NEW_MASTER);
    assert_eq!(vault.revision(), 2);
    assert_eq!(vault.kdf_params(), KdfParams::DEFAULT);
    let password = vault.entries()[0].field("password").unwrap();
    assert_eq!(password.expose_value(), SECRET.as_bytes());
    assert!(Vault::open_with_recovery_key(&file, recovery_key).is_ok());
    assert_eq!(mode(&fixture.vault()), 0o600);
}

#[test]
fn passwd_replaces_the_master_password_and_keeps_the_recovery_key() {
    let (fixture, key) = Fixture::with_recovery_key(vec![login("kept")]);
    let mut session = fixture.start(&["passwd"], None);
    let mut shown = answer(&mut session, "Master password: ", MASTER);
    shown += &answer(&mut session, "New master password: ", NEW_MASTER);
    shown += &answer(&mut session, "Repeat it: ", NEW_MASTER);
    let (code, rest) = finish(session);
    shown += &rest;
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("Older copies"), "{shown}");
    assert!(!shown.contains(MASTER) && !shown.contains(NEW_MASTER));
    assert_password_changed(&fixture, &key);
}

#[test]
fn recover_sets_a_master_password_with_only_the_recovery_key() {
    use cerbero_core::ExposeSecret;

    let (fixture, key) = Fixture::with_recovery_key(vec![login("kept")]);
    let text = key.to_text();
    let text = text.expose_secret();
    let mut session = fixture.start(&["recover"], None);
    let mut shown = answer(&mut session, RECOVERY_PROMPT, &text[1..]);
    shown += &session.exp_string("does not have 53 characters").unwrap();
    // As someone could copy it from paper.
    let typed = format!(" {} ", text.to_lowercase().replace('-', " "));
    shown += &answer(&mut session, RECOVERY_PROMPT, &typed);
    // A mistake here does not ask for the recovery key again.
    shown += &answer(&mut session, "New master password: ", NEW_MASTER);
    shown += &answer(&mut session, "Repeat it: ", "mistyped");
    shown += &answer(&mut session, "New master password: ", NEW_MASTER);
    shown += &answer(&mut session, "Repeat it: ", NEW_MASTER);
    let (code, rest) = finish(session);
    shown += &rest;
    assert_eq!(code, 0, "{shown}");
    assert!(!shown.contains(NEW_MASTER), "{shown}");
    assert!(!shown.contains(&text[5..14]), "the key was echoed: {shown}");
    assert!(
        !shown.contains(&typed[6..15]),
        "the key was echoed: {shown}"
    );
    assert_password_changed(&fixture, &key);
}

#[test]
fn a_failed_passwd_or_recover_leaves_the_vault_as_it_was() {
    use cerbero_core::ExposeSecret;

    let (fixture, key) = Fixture::with_recovery_key(vec![login("kept")]);
    let (_, other_key) = Fixture::with_recovery_key(Vec::new());
    let before = fs::read(fixture.vault()).unwrap();

    let (code, shown) = fixture.run(&["passwd"], "wrong");
    assert!(code == 1 && shown.contains("wrong password"), "{shown}");

    let mut session = fixture.start(&["passwd"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "New master password: ", "");
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("cannot be empty"), "{shown}");

    // A well-formed key of another vault.
    let mut session = fixture.start(&["recover"], None);
    let text = other_key.to_text();
    answer(&mut session, RECOVERY_PROMPT, text.expose_secret());
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("wrong recovery key"), "{shown}");

    let mut session = fixture.start(&["recover"], None);
    for _ in 0..3 {
        answer(&mut session, RECOVERY_PROMPT, "0000");
    }
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("53 characters"), "{shown}");

    let mut session = fixture.start(&["recover"], None);
    let text = key.to_text();
    answer(&mut session, RECOVERY_PROMPT, text.expose_secret());
    answer(&mut session, "New master password: ", "");
    let (code, shown) = finish(session);
    assert!(code == 1 && shown.contains("cannot be empty"), "{shown}");

    assert_eq!(fs::read(fixture.vault()).unwrap(), before);
}

#[test]
fn only_one_command_at_a_time_can_change_a_vault() {
    let fixture = Fixture::with_entries(vec![login("kept")]);
    let lock = File::create(fixture.directory.path().join("test.cerbero.lock")).unwrap();
    lock.lock().unwrap();
    let (code, shown) = finish(fixture.start(&["add", "login", "new"], None));
    assert!(code == 1 && shown.contains("another cerbero"), "{shown}");

    // Reading does not need the lock, because a save replaces the file whole.
    assert_eq!(fixture.run(&["list"], MASTER).0, 0);
}

#[test]
fn saving_through_a_symbolic_link_keeps_the_link() {
    let fixture = Fixture::with_entries(Vec::new());
    let target = fixture.directory.path().join("target.cerbero");
    fs::rename(fixture.vault(), &target).unwrap();
    std::os::unix::fs::symlink(&target, fixture.vault()).unwrap();

    let mut session = fixture.start(&["add", "rdp", "new"], None);
    answer(&mut session, "Master password: ", MASTER);
    answer(&mut session, "host (Enter to skip): ", "");
    answer(&mut session, "username (Enter to skip): ", "");
    answer(&mut session, "password (hidden): ", SECRET);
    answer(&mut session, "repeat password: ", SECRET);
    let (code, shown) = finish(session);
    assert_eq!(code, 0, "{shown}");

    assert!(fixture.vault().is_symlink());
    assert_eq!(open(&target, MASTER).entries()[0].name(), "new");
}

#[test]
fn the_default_vault_is_in_the_user_data_directory() {
    let home = tempfile::tempdir().unwrap();
    for (xdg, expected) in [
        (None, ".local/share/cerbero/vault.cerbero"),
        (Some(home.path().join("xdg")), "xdg/cerbero/vault.cerbero"),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cerbero"));
        command.arg("list").env("HOME", home.path());
        command
            .env_remove("CERBERO_VAULT")
            .env_remove("XDG_DATA_HOME");
        if let Some(xdg) = xdg {
            command.env("XDG_DATA_HOME", xdg);
        }
        let stderr = String::from_utf8(command.output().unwrap().stderr).unwrap();
        let expected = home.path().join(expected);
        assert!(stderr.contains(expected.to_str().unwrap()), "{stderr}");
    }
}
