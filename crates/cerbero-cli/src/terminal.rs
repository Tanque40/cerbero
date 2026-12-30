// SPDX-License-Identifier: AGPL-3.0-only
//! Questions to the user.
//!
//! Everything here uses the terminal itself and not stdin, stdout or stderr, so
//! redirecting a command never captures a prompt or the recovery key.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use zeroize::Zeroizing;

use crate::error::Error;

#[cfg(not(windows))]
const INPUT: &str = "/dev/tty";
#[cfg(not(windows))]
const OUTPUT: &str = "/dev/tty";
#[cfg(windows)]
const INPUT: &str = "CONIN$";
#[cfg(windows)]
const OUTPUT: &str = "CONOUT$";

const MAX_LINE_LEN: usize = 4096;

fn open_output() -> Result<File, Error> {
    OpenOptions::new()
        .write(true)
        .open(OUTPUT)
        .map_err(Error::Terminal)
}

/// Writes text to the terminal.
pub fn print(text: &str) -> Result<(), Error> {
    open_output()?
        .write_all(text.as_bytes())
        .map_err(Error::Terminal)
}

/// Asks for a line that can be seen while it is typed. Surrounding spaces are
/// removed.
pub fn ask(prompt: &str) -> Result<Zeroizing<String>, Error> {
    let input = File::open(INPUT).map_err(Error::Terminal)?;
    print(prompt)?;
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE_LEN));
    let mut ended = false;
    #[allow(
        clippy::unbuffered_bytes,
        reason = "a buffered reader would keep a copy that is never wiped"
    )]
    for byte in input.bytes() {
        let byte = byte.map_err(Error::Terminal)?;
        if byte == b'\n' {
            ended = true;
            break;
        }
        if line.len() == MAX_LINE_LEN {
            return Err(Error::Input("the line is too long"));
        }
        line.push(byte);
    }
    if !ended {
        return Err(Error::Input("the input ended before the answer"));
    }
    let line = std::str::from_utf8(&line)
        .map_err(|_| Error::Input("the answer is not valid UTF-8 text"))?
        .trim();
    if line.contains(char::is_control) {
        return Err(Error::Input(
            "the answer contains a control character, such as an arrow key",
        ));
    }
    Ok(Zeroizing::new(line.to_owned()))
}

/// Asks for a secret without showing it. Nothing is removed from it.
pub fn ask_secret(prompt: &str) -> Result<Zeroizing<String>, Error> {
    let secret = rpassword::prompt_password(prompt).map_err(Error::Terminal)?;
    let secret = Zeroizing::new(secret);
    // `rpassword` puts this character in place of bytes that are not UTF-8.
    // Storing it would silently change the secret.
    if secret.contains(char::REPLACEMENT_CHARACTER) {
        return Err(Error::Input("the secret is not valid UTF-8 text"));
    }
    Ok(secret)
}
