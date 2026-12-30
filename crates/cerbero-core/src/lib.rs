// SPDX-License-Identifier: AGPL-3.0-only
//! Vault format and cryptography for Cerbero.
//!
//! This crate performs no I/O: it receives and returns bytes. Callers own
//! files, terminals, the clock and the network. See `docs/languages/rust.md`
//! for the rules that apply to secret material, and `docs/format/vault-v1.md`
//! for the format that this crate implements.
//!
//! Start with [`Vault::create`], [`Vault::open_with_password`] and
//! [`Vault::open_with_recovery_key`].

#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr)]

mod aead;
mod bytes;
mod entry;
mod header;
mod kdf;
mod keys;
mod payload;
mod random;
mod recovery;
mod vault;

#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;

pub use entry::{Entry, EntryError, EntryId, EntryKind, Field, Visibility};
pub use header::{HeaderError, VaultId};
pub use kdf::{KdfError, KdfParams, MasterPassword};
pub use random::RandomError;
pub use recovery::{RecoveryKey, RecoveryKeyError};
pub use secrecy::{ExposeSecret, SecretString};
pub use vault::{OpenError, Vault, VaultError};

/// Version of the vault format that this build reads and writes.
///
/// Version 1 is stable: its layout and its test vectors never change, and every
/// later version of Cerbero must open the vaults written by this one. See
/// `docs/format/vault-v1.md`.
pub const FORMAT_VERSION: u16 = 1;
