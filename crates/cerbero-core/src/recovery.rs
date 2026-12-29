// SPDX-License-Identifier: AGPL-3.0-only
//! Recovery key and its written form (format specification, section 7).

use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use std::fmt;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::aead::KEY_LEN;
use crate::keys::Kek;
use crate::random::{self, RandomError};

/// Crockford's alphabet. The first 32 symbols carry data; the last five appear
/// only as the check symbol.
const ALPHABET: &[u8; 37] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U";
const DATA_SYMBOLS: usize = 52;
const GROUP_LEN: usize = 4;
/// 52 data symbols, 12 hyphens and the check symbol.
const ENCODED_LEN: usize = DATA_SYMBOLS + DATA_SYMBOLS / GROUP_LEN - 1 + 1;

/// Errors from reading a written recovery key. They say what is wrong with the
/// text, never what the text was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RecoveryKeyError {
    /// A character that does not belong to the alphabet.
    #[error("the recovery key contains an invalid character")]
    InvalidCharacter,
    /// Too many or too few characters.
    #[error("the recovery key does not have 53 characters")]
    WrongLength,
    /// The check symbol does not match: there is a typing mistake.
    #[error("the recovery key has a typing mistake")]
    CheckFailed,
}

/// A random 256-bit key that opens the vault without the master password.
///
/// Cerbero never stores it. Show it once with [`RecoveryKey::to_text`], then
/// drop it, which wipes it from memory.
pub struct RecoveryKey(SecretBox<[u8; KEY_LEN]>);

impl RecoveryKey {
    pub(crate) fn generate() -> Result<Self, RandomError> {
        let mut key = SecretBox::<[u8; KEY_LEN]>::default();
        random::fill(key.expose_secret_mut())?;
        Ok(Self(key))
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    /// The recovery key has 256 bits of entropy already, so it is used as a
    /// key-encryption key directly.
    pub(crate) fn as_kek(&self) -> Kek<'_> {
        Kek(self.0.expose_secret())
    }

    /// Encodes the key for the user to write down: 13 groups of 4 symbols, with
    /// a check symbol at the end of the last one.
    #[must_use]
    pub fn to_text(&self) -> SecretString {
        let key = self.0.expose_secret();
        let mut text = Zeroizing::new(String::with_capacity(ENCODED_LEN));
        for index in 0..DATA_SYMBOLS {
            if index > 0 && index % GROUP_LEN == 0 {
                text.push('-');
            }
            text.push(char::from(ALPHABET[usize::from(symbol_at(key, index))]));
        }
        text.push(char::from(ALPHABET[check_value(key)]));
        SecretString::from(text.as_str())
    }

    /// Reads a key that the user typed. Ignores hyphens and spaces, accepts
    /// lower case, and reads `O` as `0` and `I` or `L` as `1`.
    ///
    /// # Errors
    ///
    /// [`RecoveryKeyError`] if the text is not a well-formed recovery key. A
    /// well-formed key can still be the key of another vault.
    pub fn from_text(text: &str) -> Result<Self, RecoveryKeyError> {
        let mut symbols = Zeroizing::new([0_u8; DATA_SYMBOLS + 1]);
        let mut count = 0;
        for character in text.chars().filter(|c| !matches!(c, '-' | ' ')) {
            let value = symbol_value(character).ok_or(RecoveryKeyError::InvalidCharacter)?;
            *symbols
                .get_mut(count)
                .ok_or(RecoveryKeyError::WrongLength)? = value;
            count += 1;
        }
        if count != symbols.len() {
            return Err(RecoveryKeyError::WrongLength);
        }
        let (check, data) = symbols.split_last().ok_or(RecoveryKeyError::WrongLength)?;
        if data.iter().any(|value| *value >= 32) {
            return Err(RecoveryKeyError::InvalidCharacter);
        }

        let mut key = SecretBox::<[u8; KEY_LEN]>::default();
        let bytes = key.expose_secret_mut();
        for (index, value) in data.iter().enumerate() {
            // Each symbol holds 5 bits, so it touches one or two bytes.
            let bit = index * 5;
            let [high, low] = (u16::from(*value) << (11 - bit % 8)).to_be_bytes();
            bytes[bit / 8] |= high;
            if let Some(next) = bytes.get_mut(bit / 8 + 1) {
                *next |= low;
            } else if low != 0 {
                // The four padding bits after the last byte must be zero.
                return Err(RecoveryKeyError::CheckFailed);
            }
        }
        if check_value(bytes) != usize::from(*check) {
            return Err(RecoveryKeyError::CheckFailed);
        }
        Ok(Self(key))
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}

/// The 5 bits that start at bit `index * 5`, reading zeros after the end.
fn symbol_at(key: &[u8; KEY_LEN], index: usize) -> u8 {
    let bit = index * 5;
    let high = key[bit / 8];
    let low = key.get(bit / 8 + 1).copied().unwrap_or(0);
    let window = u16::from_be_bytes([high, low]);
    ((window >> (11 - bit % 8)) & 0x1F) as u8
}

/// The key as a big-endian integer, modulo 37.
fn check_value(key: &[u8; KEY_LEN]) -> usize {
    key.iter()
        .fold(0, |acc, byte| (acc * 256 + usize::from(*byte)) % 37)
}

fn symbol_value(character: char) -> Option<u8> {
    let symbol = match character.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    let position = ALPHABET.iter().position(|s| char::from(*s) == symbol)?;
    u8::try_from(position).ok()
}

#[cfg(test)]
mod tests {
    use super::{ALPHABET, ENCODED_LEN, RecoveryKey, RecoveryKeyError};
    use crate::common::{hex, load, text};
    use secrecy::ExposeSecret;

    #[test]
    fn matches_the_encoding_vectors() {
        let vectors = load("recovery-key-encoding.json");
        let valid = vectors["valid"].as_array().unwrap();
        assert!(valid.len() >= 7);
        for vector in valid {
            let bytes = hex(&vector["key"]);
            let encoded = text(&vector["encoded"]);
            assert_eq!(encoded.len(), ENCODED_LEN);
            let key = RecoveryKey::from_bytes(bytes.clone().try_into().unwrap());
            assert_eq!(key.to_text().expose_secret(), encoded);
            let decoded = RecoveryKey::from_text(encoded).unwrap();
            assert_eq!(decoded.0.expose_secret().as_slice(), bytes);
        }
    }

    #[test]
    fn every_single_typo_and_adjacent_swap_is_detected() {
        let key = RecoveryKey::from_bytes(std::array::from_fn(|i| ALPHABET[i] ^ 0xA5));
        let encoded = key.to_text().expose_secret().replace('-', "");
        for position in 0..encoded.len() {
            for replacement in ALPHABET {
                let mut typo = encoded.clone().into_bytes();
                if typo[position] == *replacement {
                    continue;
                }
                typo[position] = *replacement;
                let typo = String::from_utf8(typo).unwrap();
                assert!(RecoveryKey::from_text(&typo).is_err(), "{typo}");
            }
            let mut swapped = encoded.clone().into_bytes();
            if position + 1 < swapped.len() && swapped[position] != swapped[position + 1] {
                swapped.swap(position, position + 1);
                let swapped = String::from_utf8(swapped).unwrap();
                assert!(RecoveryKey::from_text(&swapped).is_err(), "{swapped}");
            }
        }
    }

    #[test]
    fn errors_do_not_depend_on_unusual_input() {
        for (input, error) in [
            ("", RecoveryKeyError::WrongLength),
            ("é", RecoveryKeyError::InvalidCharacter),
            (&"0".repeat(54), RecoveryKeyError::WrongLength),
            (&"-".repeat(500), RecoveryKeyError::WrongLength),
        ] {
            assert_eq!(RecoveryKey::from_text(input).unwrap_err(), error);
        }
    }

    #[test]
    fn debug_does_not_reveal_the_key() {
        let key = RecoveryKey::from_bytes([0xAB; 32]);
        assert_eq!(format!("{key:?}"), "RecoveryKey([REDACTED])");
        let shown = format!("{:?}", key.to_text());
        assert!(shown.contains("REDACTED"), "{shown}");
    }
}
