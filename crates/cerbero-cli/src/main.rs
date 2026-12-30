// SPDX-License-Identifier: AGPL-3.0-only
//! `cerbero` command-line interface.

mod args;
mod commands;
mod error;
mod terminal;
mod text;
mod vault_file;

use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    // Clap prints usage errors itself and exits with code 2.
    match commands::run(args::Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cerbero: {error}");
            ExitCode::FAILURE
        }
    }
}
