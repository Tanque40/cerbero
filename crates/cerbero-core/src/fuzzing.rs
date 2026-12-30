// SPDX-License-Identifier: AGPL-3.0-only
//! Entry points for the fuzz targets in `fuzz/`. Only compiled with
//! `--cfg fuzzing`, which `cargo fuzz` sets, so it is not part of the API.

use crate::header::{HEADER_LEN, VaultFile};
use crate::payload;

/// Parses a vault file as far as possible without a key. A header that is
/// accepted must encode back to the same bytes.
pub fn header(file: &[u8]) {
    if let Ok(parsed) = VaultFile::parse(file) {
        assert_eq!(parsed.header.to_bytes(), file[..HEADER_LEN]);
    }
}

/// Parses a decrypted payload. One that is accepted must encode back to the
/// same bytes, so there is a single way to write each vault.
pub fn payload(plaintext: &[u8]) {
    if let Ok((revision, entries)) = payload::decode(plaintext)
        && let Ok(encoded) = payload::encode(revision, &entries)
        && plaintext.len().is_multiple_of(payload::PADDING_BLOCK)
    {
        assert!(*encoded == plaintext);
    }
}
