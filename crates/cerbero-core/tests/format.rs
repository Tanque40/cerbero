// SPDX-License-Identifier: AGPL-3.0-only
//! Integration tests for the vault format, through the public API only.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "clippy.toml allows them in tests, but not in the helpers around them"
)]

mod common;

use cerbero_core::{
    Entry, EntryKind, HeaderError, KdfParams, MasterPassword, OpenError, RecoveryKey, Vault,
    VaultError, Visibility,
};
use common::{hex, load, text};
use proptest::prelude::*;
use std::sync::OnceLock;

/// Offset of the password slot's `m_cost`.
const M_COST: usize = 36;
const HEADER_LEN: usize = 255;

/// The least that the public API accepts, to keep the tests fast.
fn params() -> KdfParams {
    KdfParams::new(65_536, 2, 1).unwrap()
}

struct Sample {
    file: Vec<u8>,
    password: MasterPassword,
    recovery_key: RecoveryKey,
}

fn sample() -> Sample {
    let vector = load("vault-v1-entries.json");
    Sample {
        file: hex(&vector["file"]),
        password: MasterPassword::new(text(&vector["password"])),
        recovery_key: RecoveryKey::from_text(text(&vector["recovery_key"])).unwrap(),
    }
}

impl Sample {
    /// Both ways of opening `file`, which must fail with the same kind of error.
    fn assert_rejected(&self, file: &[u8], what: &str) {
        let error = Vault::open_with_password(file, &self.password).expect_err(what);
        assert!(
            matches!(
                error,
                OpenError::Header(_) | OpenError::WrongPasswordOrCorrupted
            ),
            "{what}: {error:?}"
        );
        self.assert_recovery_rejected(file, what);
    }

    fn assert_recovery_rejected(&self, file: &[u8], what: &str) {
        let error = Vault::open_with_recovery_key(file, &self.recovery_key).expect_err(what);
        assert!(
            matches!(
                error,
                OpenError::Header(_) | OpenError::WrongRecoveryKeyOrCorrupted
            ),
            "{what}: {error:?}"
        );
    }

    /// Flips one bit and checks that the file no longer opens.
    fn assert_flip_rejected(&self, bit: usize) {
        let mut file = self.file.clone();
        file[bit / 8] ^= 1 << (bit % 8);
        self.assert_rejected(&file, &format!("bit {bit}"));
    }
}

/// Bits 17 to 21 of `m_cost` ask for 128 MiB to 2 GiB and are still within the
/// reader bounds, so trying them really allocates that much.
fn needs_much_memory(bit: usize) -> bool {
    (M_COST * 8 + 17..=M_COST * 8 + 21).contains(&bit)
}

#[test]
fn flipping_any_bit_is_detected() {
    let sample = sample();
    for bit in 0..sample.file.len() * 8 {
        if needs_much_memory(bit) {
            let mut file = sample.file.clone();
            file[bit / 8] ^= 1 << (bit % 8);
            sample.assert_recovery_rejected(&file, &format!("bit {bit}"));
        } else {
            sample.assert_flip_rejected(bit);
        }
    }
}

#[test]
#[ignore = "slow: derives keys with up to 2 GiB of memory"]
fn flipping_the_memory_cost_bits_is_detected() {
    let sample = sample();
    let bits: Vec<_> = (0..sample.file.len() * 8)
        .filter(|bit| needs_much_memory(*bit))
        .collect();
    assert_eq!(bits.len(), 5);
    for bit in bits {
        sample.assert_flip_rejected(bit);
    }
}

#[test]
fn truncated_or_extended_files_are_rejected() {
    let sample = sample();
    for len in 0..sample.file.len() {
        sample.assert_rejected(&sample.file[..len], &format!("length {len}"));
    }
    let extended = [sample.file.as_slice(), &[0]].concat();
    sample.assert_rejected(&extended, "one extra byte");
}

#[test]
fn each_reader_check_reports_its_own_error() {
    let sample = sample();
    let rejected = |offset: usize, bytes: &[u8]| {
        let mut file = sample.file.clone();
        file[offset..offset + bytes.len()].copy_from_slice(bytes);
        match Vault::open_with_password(&file, &sample.password) {
            Err(OpenError::Header(error)) => error,
            other => panic!("offset {offset}: {other:?}"),
        }
    };
    let cost = |value: u32| value.to_le_bytes();

    // 1. Magic. A short file is covered by the truncation test.
    assert_eq!(rejected(0, b"c"), HeaderError::NotAVault);
    assert_eq!(rejected(7, b"!"), HeaderError::NotAVault);
    // 2. Version.
    assert_eq!(rejected(8, &[0]), HeaderError::UnsupportedVersion(0));
    assert_eq!(rejected(8, &[2]), HeaderError::UnsupportedVersion(2));
    // 3. Flags.
    assert_eq!(rejected(11, &[0x80]), HeaderError::UnsupportedFlags);
    // 4. Cipher.
    assert_eq!(rejected(28, &[2]), HeaderError::UnsupportedCipher);
    // 5. Slot count, types and lengths.
    for (offset, value) in [(30, 1), (30, 3), (31, 2), (32, 117), (152, 1), (153, 73)] {
        assert_eq!(rejected(offset, &[value]), HeaderError::UnsupportedSlots);
    }
    // 6. Key derivation.
    assert_eq!(rejected(34, &[2]), HeaderError::UnsupportedKdf);
    for (offset, value) in [
        (M_COST, 31),
        (M_COST, 4_194_305),
        (M_COST + 4, 0),
        (M_COST + 4, 33),
        (M_COST + 8, 0),
        (M_COST + 8, 17),
    ] {
        assert_eq!(
            rejected(offset, &cost(value)),
            HeaderError::KdfParamsOutOfRange
        );
    }
    // 7. Payload length.
    let max = 64 * 1024 * 1024 + 16;
    for length in [0, 15, 16, 4096, 4111, 4113, max + 4096, u32::MAX] {
        assert_eq!(
            rejected(HEADER_LEN - 4, &cost(length)),
            HeaderError::InvalidPayloadLength
        );
    }
    // 8. File length.
    for length in [8192 + 16, max] {
        assert_eq!(
            rejected(HEADER_LEN - 4, &cost(length)),
            HeaderError::FileLengthMismatch
        );
    }
}

#[test]
fn a_vault_goes_through_its_whole_life() {
    let password = MasterPassword::new("synthetic-password-1");
    let (mut vault, recovery_key) = Vault::create(&password, params()).unwrap();
    let mut entry = Entry::new(EntryKind::Login, "example", 100).unwrap();
    let id = entry.id();
    entry
        .set_field("password", Visibility::Secret, b"fake", 100)
        .unwrap();
    vault.add_entry(entry).unwrap();
    let first = vault.save().unwrap();
    assert_eq!(vault.revision(), 1);

    // The file shows nothing of its contents.
    for secret in ["example", "fake", "synthetic"] {
        assert!(!first.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }

    // Wrong keys give the same error as a damaged file.
    let wrong = MasterPassword::new("synthetic-password-2");
    assert_eq!(
        Vault::open_with_password(&first, &wrong).unwrap_err(),
        OpenError::WrongPasswordOrCorrupted
    );
    let (_, other_key) = Vault::create(&password, params()).unwrap();
    assert_eq!(
        Vault::open_with_recovery_key(&first, &other_key).unwrap_err(),
        OpenError::WrongRecoveryKeyOrCorrupted
    );

    // Forgotten password: open with the recovery key and set a new one.
    let mut vault = Vault::open_with_recovery_key(&first, &recovery_key).unwrap();
    vault.change_password(&wrong, params()).unwrap();
    vault
        .entry_mut(id)
        .unwrap()
        .set_field("password", Visibility::Secret, b"new", 200)
        .unwrap();
    let second = vault.save().unwrap();
    assert!(Vault::open_with_password(&second, &password).is_err());
    assert!(Vault::open_with_recovery_key(&second, &recovery_key).is_ok());

    // Rotate the recovery key: the old one stops working, the password does not.
    let mut vault = Vault::open_with_password(&second, &wrong).unwrap();
    assert_eq!(vault.revision(), 2);
    let new_key = vault.rotate_recovery_key().unwrap();
    let third = vault.save().unwrap();
    assert!(Vault::open_with_recovery_key(&third, &recovery_key).is_err());
    assert!(Vault::open_with_password(&third, &wrong).is_ok());
    let mut vault = Vault::open_with_recovery_key(&third, &new_key).unwrap();
    let entry = vault.entry(id).unwrap();
    assert_eq!(entry.field("password").unwrap().expose_value(), b"new");
    assert_eq!((entry.created(), entry.modified()), (100, 200));

    assert!(vault.remove_entry(id).is_some());
    assert!(vault.remove_entry(id).is_none());
    assert!(vault.entries().is_empty());
}

#[test]
fn saving_twice_never_repeats_the_ciphertext() {
    let sample = sample();
    let mut vault = Vault::open_with_recovery_key(&sample.file, &sample.recovery_key).unwrap();
    let (first, second) = (vault.save().unwrap(), vault.save().unwrap());
    let nonce = HEADER_LEN - 28..HEADER_LEN - 4;
    assert_ne!(first[nonce.clone()], second[nonce]);
    assert_ne!(first[HEADER_LEN..], second[HEADER_LEN..]);
    // Both key slots stay as they were (section 8.5).
    assert_eq!(first[..HEADER_LEN - 28], sample.file[..HEADER_LEN - 28]);
}

#[test]
fn an_entry_moved_between_copies_of_a_vault_is_not_duplicated() {
    let sample = sample();
    let open = || Vault::open_with_recovery_key(&sample.file, &sample.recovery_key).unwrap();
    let (mut vault, mut copy) = (open(), open());
    let id = copy.entries()[0].id();
    let moved = copy.remove_entry(id).unwrap();
    assert_eq!(vault.add_entry(moved), Err(VaultError::DuplicateEntry));
    assert!(vault.save().is_ok());
}

type FieldInput = (String, bool, Vec<u8>);
type EntryInput = (usize, String, i64, Vec<FieldInput>);

fn entries() -> impl Strategy<Value = Vec<EntryInput>> {
    let field = (
        "[a-z0-9_]{1,64}",
        any::<bool>(),
        prop::collection::vec(any::<u8>(), 0..300),
    );
    let entry = (
        0..5_usize,
        "\\PC{1,100}",
        any::<i64>(),
        prop::collection::vec(field, 0..8),
    );
    prop::collection::vec(entry, 0..12)
}

/// Everything visible in a vault's entries, to compare two of them.
fn contents(vault: &Vault) -> Vec<String> {
    vault
        .entries()
        .iter()
        .map(|entry| {
            let fields: Vec<_> = entry
                .fields()
                .iter()
                .map(|f| (f.name(), f.visibility(), f.expose_value()))
                .collect();
            let times = (entry.created(), entry.modified());
            format!(
                "{:?} {:?} {:?} {times:?} {fields:?}",
                entry.id(),
                entry.kind(),
                entry.name()
            )
        })
        .collect()
}

proptest! {
    #[test]
    fn opening_a_saved_vault_returns_the_same_entries(inputs in entries()) {
        const KINDS: [EntryKind; 5] = [
            EntryKind::Login,
            EntryKind::SshKey,
            EntryKind::Rdp,
            EntryKind::HypervisorConsole,
            EntryKind::SecureNote,
        ];
        // Opening with the recovery key skips Argon2id, so many cases are cheap.
        static SAMPLE: OnceLock<Sample> = OnceLock::new();
        let sample = SAMPLE.get_or_init(sample);
        let mut vault = Vault::open_with_recovery_key(&sample.file, &sample.recovery_key).unwrap();
        for (kind, name, time, fields) in inputs {
            let mut entry = Entry::new(KINDS[kind], &name, time).unwrap();
            for (name, secret, value) in fields {
                let visibility = if secret { Visibility::Secret } else { Visibility::Visible };
                entry.set_field(&name, visibility, &value, time).unwrap();
            }
            vault.add_entry(entry).unwrap();
        }
        let file = vault.save().unwrap();
        let reopened = Vault::open_with_recovery_key(&file, &sample.recovery_key).unwrap();
        prop_assert_eq!(contents(&vault), contents(&reopened));
        prop_assert_eq!(vault.revision(), reopened.revision());
        prop_assert_eq!((file.len() - HEADER_LEN - 16) % 4096, 0);
    }
}

#[test]
fn a_file_can_be_checked_without_a_key() {
    let password = MasterPassword::new("synthetic");
    let params = KdfParams::new(64 * 1024, 2, 1).unwrap();
    let file = Vault::create(&password, params).unwrap().0.save().unwrap();
    assert_eq!(Vault::check_file(&file), Ok(()));
    assert!(Vault::check_file(&file[..file.len() - 1]).is_err());
    assert!(Vault::check_file(b"not a vault").is_err());
}
