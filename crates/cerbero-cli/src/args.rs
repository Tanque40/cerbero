// SPDX-License-Identifier: AGPL-3.0-only
//! Command-line arguments. No argument ever carries a secret.

use cerbero_core::EntryKind;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::sync::LazyLock;

static VERSION: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{} (vault format {})",
        env!("CARGO_PKG_VERSION"),
        cerbero_core::FORMAT_VERSION
    )
});

/// Password and secrets vault for infrastructure administrators.
#[derive(Debug, Parser)]
#[command(name = "cerbero", version = VERSION.as_str())]
pub struct Args {
    /// Vault file to use instead of the default one.
    #[arg(long, global = true, env = "CERBERO_VAULT", value_name = "PATH")]
    pub vault: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create an empty vault and show its recovery key once.
    Init,
    /// Add a credential. Asks for its fields, and hides the password.
    Add {
        kind: Kind,
        /// Name to find the credential by, such as `vcenter-prod`.
        #[arg(value_parser = entry_name)]
        name: String,
    },
    /// Show a credential, with its secret values hidden.
    Show {
        name: String,
        /// Print the secret values too.
        #[arg(long)]
        reveal: bool,
    },
    /// Change the host, user name or password of a credential.
    Edit { name: String },
    /// Remove an entry, after asking for confirmation.
    Remove { name: String },
    /// List every entry, without secret values.
    List,
    /// Change the master password. The recovery key stays the same.
    Passwd,
    /// Open the vault with the recovery key and choose a new master password.
    Recover,
}

/// Kinds of credential that `cerbero add` can create.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Kind {
    /// User name and password.
    Login,
    /// Remote Desktop credentials.
    Rdp,
    /// Hypervisor console, such as Nutanix or vCenter.
    Console,
}

impl From<Kind> for EntryKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Login => Self::Login,
            Kind::Rdp => Self::Rdp,
            Kind::Console => Self::HypervisorConsole,
        }
    }
}

/// Refuses names that would be hard to type again or to read in a list.
fn entry_name(name: &str) -> Result<String, &'static str> {
    if name.is_empty() || name.len() > 1024 {
        Err("a name must have between 1 and 1024 bytes")
    } else if name.trim() != name {
        Err("a name cannot start or end with a space")
    } else if name.contains(char::is_control) {
        Err("a name cannot contain control characters")
    } else {
        Ok(name.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{Args, entry_name};
    use clap::CommandFactory;

    #[test]
    fn the_argument_definition_is_consistent() {
        Args::command().debug_assert();
    }

    #[test]
    fn names_that_are_hard_to_type_or_read_are_refused() {
        for name in ["", " a", "a ", "a\nb", "a\u{1b}[31m", &"a".repeat(1025)] {
            assert!(entry_name(name).is_err(), "accepted {name:?}");
        }
        assert_eq!(
            entry_name("servidor año 1").as_deref(),
            Ok("servidor año 1")
        );
    }
}
