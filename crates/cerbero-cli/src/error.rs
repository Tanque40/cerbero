// SPDX-License-Identifier: AGPL-3.0-only
//! Reasons for a command to fail, as shown to the user.

use cerbero_core::{EntryError, HeaderError, OpenError, RecoveryKeyError, VaultError};
use std::io;
use std::path::PathBuf;
use thiserror::Error;

/// Messages never contain secret material. Entry names are escaped by whoever
/// builds the error, because they are printed to a terminal.
#[derive(Debug, Error)]
pub enum Error {
    #[error("there is no vault at {}. Create one with `cerbero init`", .0.display())]
    NoVault(PathBuf),
    #[error("there is already a file at {}. Nothing was changed", .0.display())]
    VaultExists(PathBuf),
    #[error("another cerbero command is changing this vault. Try again when it ends")]
    VaultBusy,
    #[error("cannot tell where to keep the vault: the home directory is unknown. Use --vault")]
    NoDefaultPath,
    #[error("cannot {action} {}: {source}", .path.display())]
    File {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("cannot ask for input, because there is no usable terminal: {0}")]
    Terminal(io::Error),
    #[error("cannot write the output: {0}")]
    Output(io::Error),
    #[error("{0}")]
    Input(&'static str),
    #[error("cancelled. Nothing was changed")]
    Cancelled,
    #[error("no new master password was chosen. Nothing was changed")]
    NoNewMasterPassword,
    #[error("the recovery key was not confirmed. No vault was created, so discard that key")]
    RecoveryKeyNotConfirmed,
    #[error("there is already an entry called {0}. Nothing was changed")]
    NameTaken(String),
    #[error("there is no entry called {0}. See the names with `cerbero list`")]
    NoEntry(String),
    #[error("there are several entries called {0}. Nothing was changed")]
    AmbiguousName(String),
    #[error("{0} is not a login, rdp or console credential, so it cannot be edited yet")]
    NotEditable(String),
    #[error("this file cannot be opened: {0}")]
    Header(#[from] HeaderError),
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error("{0}. Nothing was changed")]
    RecoveryKey(#[from] RecoveryKeyError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Entry(#[from] EntryError),
}
