// SPDX-License-Identifier: AGPL-3.0-only
//! Master password and its derivation with Argon2id (format specification,
//! sections 3 and 6).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretSlice};
use std::fmt;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::aead::KEY_LEN;
use crate::keys::Kek;

pub(crate) const SALT_LEN: usize = 32;

const KIB_PER_LANE_MIN: u32 = 8;
const READER_MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
const READER_MAX_ITERATIONS: u32 = 32;
const READER_MAX_LANES: u32 = 16;
const WRITER_MIN_MEMORY_KIB: u32 = 64 * 1024;
const WRITER_MIN_ITERATIONS: u32 = 2;

/// Errors from choosing Argon2id parameters or deriving a key with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum KdfError {
    /// The parameters are below the minimum that Cerbero accepts for writing.
    #[error("the key derivation parameters are too weak")]
    TooWeak,
    /// The parameters are outside the range that a reader accepts.
    #[error("the key derivation parameters are out of range")]
    OutOfRange,
    /// The memory that the parameters ask for could not be allocated.
    #[error("not enough memory to derive the key")]
    OutOfMemory,
    /// Argon2id refused the password. It accepts up to 4 GiB.
    #[error("the password is too long")]
    PasswordTooLong,
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
}

impl KdfParams {
    /// Parameters for new vaults: 512 MiB, 3 iterations, 4 lanes.
    pub const DEFAULT: Self = Self {
        memory_kib: 512 * 1024,
        iterations: 3,
        lanes: 4,
    };

    /// Chooses parameters for writing a vault.
    ///
    /// # Errors
    ///
    /// [`KdfError::TooWeak`] below 64 MiB or 2 iterations, and
    /// [`KdfError::OutOfRange`] above 4 GiB, 32 iterations or 16 lanes, or with
    /// no lanes.
    pub fn new(memory_kib: u32, iterations: u32, lanes: u32) -> Result<Self, KdfError> {
        let params = Self::from_file(memory_kib, iterations, lanes);
        // Report "too weak" first: it is the more useful message for a value
        // that is also below the reader's range, such as zero iterations.
        params.check_writer_minimum()?;
        params.check_reader_bounds()?;
        Ok(params)
    }

    /// Takes parameters from a file without checking them. The header parser
    /// calls [`Self::check_reader_bounds`] at the point the format requires.
    pub(crate) const fn from_file(memory_kib: u32, iterations: u32, lanes: u32) -> Self {
        Self {
            memory_kib,
            iterations,
            lanes,
        }
    }

    /// Memory, in KiB.
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Number of passes over the memory.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Number of lanes.
    #[must_use]
    pub const fn lanes(&self) -> u32 {
        self.lanes
    }

    /// Bounds the work that an untrusted file can cause.
    pub(crate) fn check_reader_bounds(&self) -> Result<(), KdfError> {
        let in_range = (1..=READER_MAX_LANES).contains(&self.lanes)
            && (1..=READER_MAX_ITERATIONS).contains(&self.iterations)
            && (KIB_PER_LANE_MIN * self.lanes..=READER_MAX_MEMORY_KIB).contains(&self.memory_kib);
        if in_range {
            Ok(())
        } else {
            Err(KdfError::OutOfRange)
        }
    }

    /// Refuses to protect a vault with less than the format's writer minimum.
    pub(crate) fn check_writer_minimum(&self) -> Result<(), KdfError> {
        if self.memory_kib < WRITER_MIN_MEMORY_KIB || self.iterations < WRITER_MIN_ITERATIONS {
            Err(KdfError::TooWeak)
        } else {
            Ok(())
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The master password, normalized to Unicode NFC.
///
/// Normalization makes the same password give the same key on every system: "é"
/// can be typed as one code point or as "e" plus an accent. Nothing else is
/// changed, not even surrounding spaces. The copy held here is wiped when
/// dropped; the caller must wipe its own.
pub struct MasterPassword(SecretSlice<u8>);

impl MasterPassword {
    /// Copies and normalizes a password. This does not judge its strength, so an
    /// empty password is accepted: warning about it is up to the caller.
    #[must_use]
    pub fn new(password: &str) -> Self {
        // NFC never makes UTF-8 text more than three times longer. Reserving
        // that much up front means the buffer never moves, because a move would
        // leave an unwiped copy behind.
        let mut normalized = Zeroizing::new(String::with_capacity(password.len() * 3));
        if password.is_ascii() {
            normalized.push_str(password);
        } else {
            normalized.extend(password.nfc());
        }
        Self(SecretBox::new(Box::from(normalized.as_bytes())))
    }
}

impl fmt::Debug for MasterPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterPassword([REDACTED])")
    }
}

/// Key-encryption key derived from the password. Meant to live for one wrap or
/// unwrap, and wiped when dropped.
pub(crate) struct PasswordKek(SecretBox<[u8; KEY_LEN]>);

impl PasswordKek {
    /// Runs Argon2id. This is slow and uses `params.memory_kib()` of memory.
    pub(crate) fn derive(
        password: &MasterPassword,
        salt: &[u8; SALT_LEN],
        params: KdfParams,
    ) -> Result<Self, KdfError> {
        params.check_reader_bounds()?;
        let argon2_params = Params::new(
            params.memory_kib,
            params.iterations,
            params.lanes,
            Some(KEY_LEN),
        )
        .map_err(|_| KdfError::OutOfRange)?;

        // The crate can allocate this memory itself, but it does not wipe it
        // afterwards. Its final blocks are enough to compute the key.
        let block_count = argon2_params.block_count();
        let mut memory = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(block_count)
            .map_err(|_| KdfError::OutOfMemory)?;
        memory.resize(block_count, Block::new());

        let mut key = SecretBox::<[u8; KEY_LEN]>::default();
        Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params)
            .hash_password_into_with_memory(
                password.0.expose_secret(),
                salt,
                key.expose_secret_mut(),
                memory.as_mut_slice(),
            )
            .map_err(|_| KdfError::PasswordTooLong)?;
        Ok(Self(key))
    }

    pub(crate) fn as_kek(&self) -> Kek<'_> {
        Kek(self.0.expose_secret())
    }
}

#[cfg(test)]
mod tests {
    use super::{KdfError, KdfParams, MasterPassword};
    use secrecy::ExposeSecret;

    #[test]
    fn the_writer_refuses_weak_or_absurd_parameters() {
        assert!(KdfParams::new(65_536, 2, 1).is_ok());
        for weak in [(65_535, 2, 1), (65_536, 1, 1), (0, 0, 0)] {
            assert_eq!(
                KdfParams::new(weak.0, weak.1, weak.2),
                Err(KdfError::TooWeak)
            );
        }
        for out_of_range in [
            (4_194_305, 3, 4),
            (65_536, 33, 4),
            (65_536, 3, 17),
            (65_536, 3, 0),
        ] {
            assert_eq!(
                KdfParams::new(out_of_range.0, out_of_range.1, out_of_range.2),
                Err(KdfError::OutOfRange)
            );
        }
        assert_eq!(KdfParams::new(524_288, 3, 4), Ok(KdfParams::DEFAULT));
    }

    #[test]
    fn reader_bounds_are_inclusive() {
        for (memory, iterations, lanes, accepted) in [
            (8, 1, 1, true),
            (7, 1, 1, false),
            (128, 1, 16, true),
            (127, 1, 16, false),
            (4_194_304, 32, 16, true),
            (4_194_305, 32, 16, false),
            (64, 0, 1, false),
            (64, 33, 1, false),
            (64, 1, 0, false),
            (4_194_304, 1, 17, false),
            (u32::MAX, u32::MAX, u32::MAX, false),
        ] {
            let params = KdfParams::from_file(memory, iterations, lanes);
            assert_eq!(params.check_reader_bounds().is_ok(), accepted, "{params:?}");
        }
    }

    #[test]
    fn passwords_are_normalized_and_otherwise_untouched() {
        let bytes = |text: &str| MasterPassword::new(text).0.expose_secret().to_vec();
        assert_eq!(bytes("e\u{301}"), "\u{e9}".as_bytes());
        assert_eq!(bytes("  a B\t"), b"  a B\t");
        // U+1D160 is the worst case for growth: 4 bytes become 12.
        assert_eq!(bytes("\u{1d160}").len(), 12);
    }

    #[test]
    fn debug_does_not_reveal_the_password() {
        let shown = format!("{:?}", MasterPassword::new("synthetic-password"));
        assert_eq!(shown, "MasterPassword([REDACTED])");
    }

    /// Not a pass/fail benchmark: it prints the time that ADR 0006 asks the
    /// maintainers to measure. Run it in release mode:
    /// `cargo test --release -p cerbero-core -- --ignored --nocapture default_parameters`
    #[test]
    #[ignore = "slow: uses the production Argon2id parameters"]
    #[allow(
        clippy::print_stderr,
        reason = "reports a measurement to the person running it"
    )]
    fn default_parameters_timing() {
        let password = MasterPassword::new("synthetic-password");
        for run in 1..=5 {
            let start = std::time::Instant::now();
            super::PasswordKek::derive(&password, &[7; 32], KdfParams::DEFAULT).unwrap();
            eprintln!("run {run}: {:.3} s", start.elapsed().as_secs_f64());
        }
    }
}
