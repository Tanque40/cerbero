// SPDX-License-Identifier: AGPL-3.0-only
//! What each command does.

use cerbero_core::{
    Entry, EntryId, EntryKind, ExposeSecret, Field, KdfParams, MasterPassword, RecoveryKey, Vault,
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
const VISIBLE_FIELDS: [&str; 2] = ["host", "username"];

pub fn run(args: Args) -> Result<(), Error> {
    let path = match args.vault {
        Some(path) => path,
        None => vault_file::default_path()?,
    };
    match args.command {
        Command::Init => init(&path),
        Command::Add { kind, name } => add(&path, kind, &name),
        Command::Show { name, reveal } => show(&path, &name, reveal),
        Command::Edit { name } => edit(&path, &name),
        Command::Remove { name } => remove(&path, &name),
        Command::List => list(&path),
        Command::Passwd => passwd(&path),
        Command::Recover => recover(&path),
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

/// Asks again after a mismatch or a rejected short password, so that `recover`
/// does not make the user type the recovery key again.
fn ask_new_master_password() -> Result<MasterPassword, Error> {
    for _ in 0..ATTEMPTS {
        let password = terminal::ask_secret("New master password: ")?;
        if password.is_empty() {
            return Err(Error::Input(
                "the master password cannot be empty. Nothing was changed",
            ));
        }
        if password.chars().count() < RECOMMENDED_PASSWORD_LEN {
            let answer = terminal::ask(&format!(
                "This password has fewer than {RECOMMENDED_PASSWORD_LEN} characters. Whoever \
                 copies the vault file can try to guess it.\nSeveral random words are stronger \
                 and easier to remember. Use it anyway? [y/N] "
            ))?;
            if !is_yes(&answer) {
                continue;
            }
        }
        if same(&password, &terminal::ask_secret("Repeat it: ")?) {
            return Ok(MasterPassword::new(&password));
        }
        terminal::print("The passwords are different.\n")?;
    }
    Err(Error::NoNewMasterPassword)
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
    for field in VISIBLE_FIELDS {
        let value = terminal::ask(&format!("{field} (Enter to skip): "))?;
        if !value.is_empty() {
            entry.set_field(field, Visibility::Visible, value.as_bytes(), now)?;
        }
    }
    let password = ask_password_to_store("password (hidden): ")?.ok_or(Error::Input(
        "the password cannot be empty. Nothing was saved",
    ))?;
    entry.set_field("password", Visibility::Secret, password.as_bytes(), now)?;

    vault.add_entry(entry)?;
    file.replace(&vault.save()?)?;
    print_line(&format!("Saved {name}. Revision {}.", vault.revision()))
}

/// Asks twice, because a typing mistake in hidden text would only be noticed
/// when the password does not work. Asks again after a mismatch, so that the
/// user keeps the fields already typed. Returns nothing for an empty answer.
fn ask_password_to_store(prompt: &str) -> Result<Option<Zeroizing<String>>, Error> {
    for _ in 0..ATTEMPTS {
        let password = terminal::ask_secret(prompt)?;
        if password.is_empty() {
            return Ok(None);
        }
        if same(&password, &terminal::ask_secret("repeat password: ")?) {
            return Ok(Some(password));
        }
        terminal::print("The passwords are different.\n")?;
    }
    Err(Error::Input(
        "the passwords are different. Nothing was saved",
    ))
}

fn edit(path: &Path, name: &str) -> Result<(), Error> {
    let file = ExclusiveVault::lock(path)?;
    let mut vault = open(&file.read()?)?;
    let id = find_one(&vault, name)?;
    let no_entry = || Error::NoEntry(printable(name).to_string());
    let entry = vault.entry_mut(id).ok_or_else(no_entry)?;
    if !matches!(
        entry.kind(),
        EntryKind::Login | EntryKind::Rdp | EntryKind::HypervisorConsole
    ) {
        return Err(Error::NotEditable(printable(name).to_string()));
    }

    let now = now();
    let mut changed = false;
    for field in VISIBLE_FIELDS {
        changed |= edit_visible_field(entry, field, now)?;
    }
    if let Some(password) = ask_password_to_store("new password (hidden, Enter to keep): ")? {
        entry.set_field("password", Visibility::Secret, password.as_bytes(), now)?;
        changed = true;
    }
    if !changed {
        return print_line("Nothing was changed.");
    }
    file.replace(&vault.save()?)?;
    print_line(&format!(
        "Saved {}. Revision {}.",
        *printable(name),
        vault.revision()
    ))
}

/// Shows the current value and asks for a new one. Returns whether it changed.
fn edit_visible_field(entry: &mut Entry, name: &str, now: i64) -> Result<bool, Error> {
    let Some(current) = entry.field(name) else {
        let value = terminal::ask(&format!("{name} (Enter to skip): "))?;
        if value.is_empty() {
            return Ok(false);
        }
        entry.set_field(name, Visibility::Visible, value.as_bytes(), now)?;
        return Ok(true);
    };
    // Another program could have stored this field as secret. Respect that.
    let visibility = current.visibility();
    let shown = match visibility {
        Visibility::Visible => printable_value(current.expose_value()),
        Visibility::Secret => Zeroizing::new("hidden".to_owned()),
    };
    let value = terminal::ask(&format!(
        "{name} [{}] (Enter to keep, - to remove): ",
        *shown
    ))?;
    match value.as_str() {
        "" => Ok(false),
        "-" => Ok(entry.remove_field(name, now)),
        value => {
            entry.set_field(name, visibility, value.as_bytes(), now)?;
            Ok(true)
        }
    }
}

fn remove(path: &Path, name: &str) -> Result<(), Error> {
    let file = ExclusiveVault::lock(path)?;
    let mut vault = open(&file.read()?)?;
    let id = find_one(&vault, name)?;
    let name = printable(name);
    let kind = vault
        .entry(id)
        .map_or("entry", |entry| kind_name(entry.kind()));
    let answer = terminal::ask(&format!(
        "Remove {} ({kind})? This cannot be undone. [y/N] ",
        *name
    ))?;
    if !is_yes(&answer) {
        return Err(Error::Cancelled);
    }
    drop(vault.remove_entry(id));
    file.replace(&vault.save()?)?;
    print_line(&format!(
        "Removed {}. Revision {}.",
        *name,
        vault.revision()
    ))
}

/// The only entry with this name. Changing one of several would be a guess.
fn find_one(vault: &Vault, name: &str) -> Result<EntryId, Error> {
    let mut matches = vault.entries().iter().filter(|entry| entry.name() == name);
    let entry = matches
        .next()
        .ok_or_else(|| Error::NoEntry(printable(name).to_string()))?;
    if matches.next().is_some() {
        return Err(Error::AmbiguousName(printable(name).to_string()));
    }
    Ok(entry.id())
}

fn is_yes(answer: &str) -> bool {
    matches!(answer, "y" | "Y" | "yes")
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

fn passwd(path: &Path) -> Result<(), Error> {
    let file = ExclusiveVault::lock(path)?;
    let mut vault = open(&file.read()?)?;
    replace_master_password(&file, &mut vault)
}

fn recover(path: &Path) -> Result<(), Error> {
    let file = ExclusiveVault::lock(path)?;
    let contents = file.read()?;
    Vault::check_file(&contents)?;
    let recovery_key = ask_recovery_key()?;
    let mut vault = Vault::open_with_recovery_key(&contents, &recovery_key)?;
    drop(recovery_key);
    terminal::print("The recovery key is correct. Choose a new master password.\n")?;
    replace_master_password(&file, &mut vault)
}

/// Asks again after a typing mistake, which the check symbol of the key reveals
/// without trying to open the vault.
fn ask_recovery_key() -> Result<RecoveryKey, Error> {
    let mut attempt = 1;
    loop {
        let typed = terminal::ask_secret("Recovery key (hidden, you can paste it): ")?;
        match RecoveryKey::from_text(typed.trim()) {
            Ok(key) => return Ok(key),
            Err(error) if attempt == ATTEMPTS || typed.is_empty() => return Err(error.into()),
            Err(error) => terminal::print(&format!("Try again: {error}.\n"))?,
        }
        attempt += 1;
    }
}

fn replace_master_password(file: &ExclusiveVault, vault: &mut Vault) -> Result<(), Error> {
    let password = ask_new_master_password()?;
    let params = at_least_default(vault.kdf_params())?;
    vault.change_password(&password, params)?;
    file.replace(&vault.save()?)?;
    print_line(&format!(
        "Master password changed. Revision {}. The recovery key is still the same.\n\
         Older copies of the vault still open with the old password. If someone else may have \
         a copy and that password, this change does not lock them out: create a new vault and \
         change the stored passwords on their servers.",
        vault.revision()
    ))
}

/// Raises old parameters to the current default, and never lowers any of them.
fn at_least_default(current: KdfParams) -> Result<KdfParams, Error> {
    let default = KdfParams::DEFAULT;
    let params = KdfParams::new(
        current.memory_kib().max(default.memory_kib()),
        current.iterations().max(default.iterations()),
        current.lanes().max(default.lanes()),
    );
    params.map_err(|error| Error::Vault(error.into()))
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

#[cfg(test)]
mod tests {
    use super::at_least_default;
    use cerbero_core::KdfParams;

    #[test]
    fn a_new_password_never_gets_weaker_parameters() {
        let params = |memory, iterations, lanes| KdfParams::new(memory, iterations, lanes).unwrap();
        let weak = params(64 * 1024, 2, 1);
        assert_eq!(at_least_default(weak).unwrap(), KdfParams::DEFAULT);
        let mixed = params(1024 * 1024, 2, 8);
        assert_eq!(at_least_default(mixed).unwrap(), params(1024 * 1024, 3, 8));
    }
}
