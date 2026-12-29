// SPDX-License-Identifier: AGPL-3.0-only
//! Random bytes from the operating system.

use thiserror::Error;

/// The operating system could not provide random bytes.
///
/// Nothing can be encrypted safely without them, so the operation stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the operating system's random number generator failed")]
pub struct RandomError;

/// Fills `buffer` with random bytes.
pub(crate) fn fill(buffer: &mut [u8]) -> Result<(), RandomError> {
    getrandom::fill(buffer).map_err(|_| RandomError)
}

/// Returns `N` random bytes. For public values only (salts, nonces and
/// identifiers): the array is returned by value, which can leave copies on the
/// stack. Secrets use [`fill`] on memory that is wiped.
pub(crate) fn array<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut bytes = [0; N];
    fill(&mut bytes)?;
    Ok(bytes)
}
