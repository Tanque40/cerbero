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

/// Latest vault format version that is declared stable.
///
/// Version 0 means "no stable format yet": this build already reads and writes
/// files laid out as version 1, but they may still change and must not hold
/// real secrets. It becomes 1 when every condition in
/// `docs/format/vault-v1.md` is met, including measuring the default Argon2id
/// parameters on the maintainers' machines.
pub const FORMAT_VERSION: u16 = 0;
