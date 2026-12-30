// SPDX-License-Identifier: AGPL-3.0-only
//! What each command does.

use cerbero_core::{
    Entry, EntryKind, ExposeSecret, Field, KdfParams, MasterPassword, RecoveryKey, Vault,
    Visibility,
};
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::args::{Args, Command, Kind};
use crate::error::Error;
use crate::terminal;
use crate::text::{printable, printable_value};
use crate::vault_file::{self, ExclusiveVault, StagedFile};

/// NIST SP 800-63B-4 asks for 15 characters when a password is the only factor.
const RECOMMENDED_PASSWORD_LEN: usize = 15;
const ATTEMPTS: usize = 3;

pub fn run(args: Args) -> Result<(), Error> {
    let path = match args.vault {
        Some(path) => path,
        None => vault_file::default_path()?,
    };
    match args.command {
        Command::Init => init(&path),
        Command::Add { kind, name } => add(&path, kind, &name),
        Command::Show { name, reveal } => show(&path, &name, reveal),
        Command::List => list(&path),
    }
}

fn init(path: &Path) -> Result<(), Error> {
    // Check before asking for anything. `publish` checks again.
    if path.symlink_metadata().is_ok() {
        return Err(Error::VaultExists(path.to_owned()));
    }
    let password = ask_new_master_password()?;
    let (mut vault, recovery_key) = Vault::create(&password, KdfParams::DEFAULT)?;
    let contents = vault.save()?;
    drop((vault, password));

    // The complete vault is on disk before the key is shown, but it gets its
    // name only once the user has the key. Stopping halfway leaves no vault
    // that lacks a recovery key.
    vault_file::create_directory(path)?;
    let staged = StagedFile::write(path, &contents)?;
    hand_over(&recovery_key)?;
    staged.publish()?;
    print_line(&format!("Vault created at {}", path.display()))
}

fn ask_new_master_password() -> Result<MasterPassword, Error> {
    let password = terminal::ask_secret("New master password: ")?;
    if password.is_empty() {
        return Err(Error::Input("the master password cannot be empty"));
    }
    if password.chars().count() < RECOMMENDED_PASSWORD_LEN {
        let answer = terminal::ask(&format!(
            "This password has fewer than {RECOMMENDED_PASSWORD_LEN} characters. Whoever copies \
             the vault file can try to guess it.\nSeveral random words are stronger and easier to \
             remember. Use it anyway? [y/N] "
        ))?;
        if !matches!(answer.as_str(), "y" | "Y" | "yes") {
            return Err(Error::InitCancelled);
        }
    }
    let repeated = terminal::ask_secret("Repeat it: ")?;
    if !same(&password, &repeated) {
        return Err(Error::Input(
            "the passwords are different. No vault was created",
        ));
    }
    Ok(MasterPassword::new(&password))
}

/// Shows the recovery key and checks that the user has it.
fn hand_over(recovery_key: &RecoveryKey) -> Result<(), Error> {
    let key = recovery_key.to_text();
    let key = key.expose_secret();
    terminal::print(
        "\nRECOVERY KEY. Write it down or print it now. It will not be shown again.\n\n  ",
    )?;
    terminal::print(key)?;
    terminal::print(
        "\n\nIt opens the vault without the master password, so keep it away from the vault \
         file.\nIt also stays in the history of this window: close the window when you finish.\n\n",
    )?;
    let last_group = key.rsplit('-').next().unwrap_or(key);
    for _ in 0..ATTEMPTS {
        let typed = terminal::ask("Type its last group to confirm that you have it: ")?;
        if same(&as_written(&typed), last_group) {
            return Ok(());
        }
        terminal::print("That is not the last group.\n")?;
    }
    Err(Error::RecoveryKeyNotConfirmed)
}

/// Applies the substitutions that the format accepts in a typed recovery key.
fn as_written(typed: &str) -> Zeroizing<String> {
    let mut written = Zeroizing::new(String::with_capacity(typed.len()));
    written.extend(typed.chars().map(|c| match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    }));
    written
}

fn same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn add(path: &Path, kind: Kind, name: &str) -> Result<(), Error> {
    let file = ExclusiveVault::lock(path)?;
    let mut vault = open(&file.read()?)?;
    if vault.entries().iter().any(|entry| entry.name() == name) {
        return Err(Error::NameTaken(printable(name).to_string()));
    }

    let now = now();
    let mut entry = Entry::new(kind.into(), name, now)?;
    for field in ["host", "username"] {
        let value = terminal::ask(&format!("{field} (Enter to skip): "))?;
        if !value.is_empty() {
            entry.set_field(field, Visibility::Visible, value.as_bytes(), now)?;
        }
    }
    let password = ask_password_to_store()?;
    entry.set_field("password", Visibility::Secret, password.as_bytes(), now)?;

    vault.add_entry(entry)?;
    file.replace(&vault.save()?)?;
    print_line(&format!("Saved {name}. Revision {}.", vault.revision()))
}

/// Asks twice, because a typing mistake in hidden text would only be noticed
/// when the password does not work. Asks again after a mismatch, so that the
/// user keeps the fields already typed.
fn ask_password_to_store() -> Result<Zeroizing<String>, Error> {
    for _ in 0..ATTEMPTS {
        let password = terminal::ask_secret("password (hidden): ")?;
        if password.is_empty() {
            return Err(Error::Input(
                "the password cannot be empty. Nothing was saved",
            ));
        }
        if same(&password, &terminal::ask_secret("repeat password: ")?) {
            return Ok(password);
        }
        terminal::print("The passwords are different.\n")?;
    }
    Err(Error::Input(
        "the passwords are different. Nothing was saved",
    ))
}

fn show(path: &Path, name: &str, reveal: bool) -> Result<(), Error> {
    let vault = open(&vault_file::read(path)?)?;
    // The format allows repeated names, so show every match.
    let mut found = false;
    for entry in vault.entries().iter().filter(|entry| entry.name() == name) {
        found = true;
        print_line(&format!(
            "{} ({})",
            *printable(entry.name()),
            kind_name(entry.kind())
        ))?;
        let width = width(entry.fields().iter().map(Field::name));
        for field in entry.fields() {
            let value = if reveal || field.visibility() == Visibility::Visible {
                printable_value(field.expose_value())
            } else {
                Zeroizing::new("[hidden, use --reveal]".to_owned())
            };
            print_line_of(&[&format!("  {:width$}  ", field.name()), &value])?;
        }
    }
    if found {
        Ok(())
    } else {
        Err(Error::NoEntry(printable(name).to_string()))
    }
}

fn list(path: &Path) -> Result<(), Error> {
    let vault = open(&vault_file::read(path)?)?;
    if vault.entries().is_empty() {
        eprintln!("The vault is empty. Add a credential with `cerbero add`.");
        return Ok(());
    }
    let mut rows: Vec<_> = vault
        .entries()
        .iter()
        .map(|entry| {
            let host = entry
                .field("host")
                .filter(|field| field.visibility() == Visibility::Visible)
                .map_or_default(|field| printable_value(field.expose_value()));
            (printable(entry.name()), kind_name(entry.kind()), host)
        })
        .collect();
    rows.sort_by(|(a, ..), (b, ..)| a.as_str().cmp(b.as_str()));
    let name_width = width(rows.iter().map(|(name, ..)| name.as_str()));
    let kind_width = width(rows.iter().map(|(_, kind, _)| *kind));
    for (name, kind, host) in &rows {
        let row = Zeroizing::new(format!(
            "{kind:kind_width$}  {:name_width$}  {}",
            name.as_str(),
            host.as_str()
        ));
        print_line(row.trim_end())?;
    }
    Ok(())
}

/// Opens a vault with the master password. Asks for it only if this build can
/// read the file.
fn open(contents: &[u8]) -> Result<Vault, Error> {
    Vault::check_file(contents)?;
    let password = MasterPassword::new(&terminal::ask_secret("Master password: ")?);
    Ok(Vault::open_with_password(contents, &password)?)
}

fn kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Login => "login",
        EntryKind::SshKey => "ssh-key",
        EntryKind::Rdp => "rdp",
        EntryKind::HypervisorConsole => "console",
        EntryKind::SecureNote => "note",
    }
}

fn width<'a>(texts: impl Iterator<Item = &'a str>) -> usize {
    texts.map(|text| text.chars().count()).max().unwrap_or(0)
}

/// Seconds since the Unix epoch, or zero if the clock is set before it.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

fn print_line(line: &str) -> Result<(), Error> {
    print_line_of(&[line])
}

/// Prints one line to stdout. Writing the line in a single call keeps it out of
/// the buffer of `Stdout`, which is never wiped.
fn print_line_of(parts: &[&str]) -> Result<(), Error> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut line = Zeroizing::new(String::with_capacity(length + 1));
    line.extend(parts.iter().copied());
    line.push('\n');
    match io::stdout().write_all(line.as_bytes()) {
        // The reader has seen enough, as in `cerbero list | head -1`.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result.map_err(Error::Output),
    }
}
