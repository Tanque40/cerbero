// SPDX-License-Identifier: AGPL-3.0-only
//! Opens every committed test vector through the public API. The writer side,
//! which needs fixed nonces and keys, is checked in `src/vault.rs`.

#![allow(
    clippy::unwrap_used,
    reason = "clippy.toml allows them in tests, but not in the helpers around them"
)]

mod common;

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use cerbero_core::{
    EntryKind, ExposeSecret, MasterPassword, RecoveryKey, RecoveryKeyError, Vault, Visibility,
};
use common::{hex, load, number, text};
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

#[test]
fn argon2id_matches_rfc_9106() {
    let vector = load("argon2id-rfc9106.json");
    let cost = |name: &str| u32::try_from(number(&vector[name])).unwrap();
    let tag = hex(&vector["tag"]);
    let params = ParamsBuilder::new()
        .m_cost(cost("m_cost"))
        .t_cost(cost("t_cost"))
        .p_cost(cost("p_cost"))
        .data(AssociatedData::new(&hex(&vector["associated_data"])).unwrap())
        .output_len(tag.len())
        .build()
        .unwrap();
    let mut memory = vec![argon2::Block::new(); params.block_count()];
    let mut out = vec![0; tag.len()];
    let secret = hex(&vector["secret"]);
    Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params)
        .unwrap()
        .hash_password_into_with_memory(
            &hex(&vector["password"]),
            &hex(&vector["salt"]),
            &mut out,
            &mut memory,
        )
        .unwrap();
    assert_eq!(out, tag);
}

#[test]
fn recovery_keys_are_read_as_specified() {
    let vectors = load("recovery-key-encoding.json");
    for vector in vectors["accepted"].as_array().unwrap() {
        let key = RecoveryKey::from_text(text(&vector["text"])).unwrap();
        let expected = vectors["valid"]
            .as_array()
            .unwrap()
            .iter()
            .find(|valid| valid["key"] == vector["key"])
            .unwrap();
        assert_eq!(
            key.to_text().expose_secret(),
            text(&expected["encoded"]),
            "{}",
            vector["why"]
        );
    }
    for vector in vectors["rejected"].as_array().unwrap() {
        let expected = match text(&vector["error"]) {
            "check" => RecoveryKeyError::CheckFailed,
            "length" => RecoveryKeyError::WrongLength,
            "character" => RecoveryKeyError::InvalidCharacter,
            other => panic!("unknown error {other}"),
        };
        let error = RecoveryKey::from_text(text(&vector["text"])).unwrap_err();
        assert_eq!(error, expected, "{}", vector["why"]);
    }
}

fn assert_contents(vault: &Vault, vector: &Value) {
    assert_eq!(vault.id().as_bytes().as_slice(), hex(&vector["vault_id"]));
    assert_eq!(vault.revision(), number(&vector["revision"]));
    let expected = vector["entries"].as_array().unwrap();
    assert_eq!(vault.entries().len(), expected.len());
    for (entry, expected) in vault.entries().iter().zip(expected) {
        let kind = match entry.kind() {
            EntryKind::Login => "login",
            EntryKind::SshKey => "ssh_key",
            EntryKind::Rdp => "rdp",
            EntryKind::HypervisorConsole => "hypervisor_console",
            EntryKind::SecureNote => "secure_note",
        };
        assert_eq!(kind, text(&expected["kind"]));
        assert_eq!(entry.id().as_bytes().as_slice(), hex(&expected["id"]));
        assert_eq!(entry.name(), text(&expected["name"]));
        assert_eq!(Some(entry.created()), expected["created"].as_i64());
        assert_eq!(Some(entry.modified()), expected["modified"].as_i64());
        let fields = expected["fields"].as_array().unwrap();
        assert_eq!(entry.fields().len(), fields.len());
        for (field, expected) in entry.fields().iter().zip(fields) {
            assert_eq!(field.name(), text(&expected["name"]));
            assert_eq!(field.expose_value(), hex(&expected["value"]));
            let secret = field.visibility() == Visibility::Secret;
            assert_eq!(Some(secret), expected["secret"].as_bool());
        }
    }
}

#[test]
fn every_vault_opens_with_its_password_and_its_recovery_key() {
    for name in [
        "vault-v1-empty.json",
        "vault-v1-entries.json",
        "vault-v1-password-changed.json",
    ] {
        let vector = load(name);
        let file = hex(&vector["file"]);

        let password = MasterPassword::new(text(&vector["password"]));
        assert_contents(
            &Vault::open_with_password(&file, &password).unwrap(),
            &vector,
        );
        let recovery_key = RecoveryKey::from_text(text(&vector["recovery_key"])).unwrap();
        assert_contents(
            &Vault::open_with_recovery_key(&file, &recovery_key).unwrap(),
            &vector,
        );
    }
}

#[test]
fn a_password_typed_with_combining_accents_opens_the_vault() {
    let vector = load("vault-v1-empty.json");
    let decomposed: String = text(&vector["password"]).nfd().collect();
    assert_ne!(decomposed, text(&vector["password"]));
    let password = MasterPassword::new(&decomposed);
    assert!(Vault::open_with_password(&hex(&vector["file"]), &password).is_ok());
}

#[test]
fn a_password_change_keeps_the_recovery_key_and_retires_the_password() {
    let before = load("vault-v1-empty.json");
    let after = load("vault-v1-password-changed.json");
    assert_eq!(before["recovery_key"], after["recovery_key"]);
    let old_password = MasterPassword::new(text(&before["password"]));
    assert!(Vault::open_with_password(&hex(&after["file"]), &old_password).is_err());
}
