// SPDX-License-Identifier: AGPL-3.0-only
//! XChaCha20-Poly1305, the only cipher of format version 1.

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const TAG_LEN: usize = 16;

/// A nonce. It is public, but MUST be new and random for every encryption.
pub(crate) type Nonce = [u8; NONCE_LEN];

/// Encryption or decryption failed. Deliberately carries no detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AeadError;

/// Encrypts `buffer` in place and returns the authentication tag, which also
/// covers `aad`.
pub(crate) fn seal(
    key: &[u8; KEY_LEN],
    nonce: &Nonce,
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], AeadError> {
    XChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(nonce.into(), aad, buffer.into())
        .map(Into::into)
        .map_err(|_| AeadError)
}

/// Verifies `tag` and only then decrypts `buffer` in place. On error, `buffer`
/// still holds the ciphertext.
pub(crate) fn open(
    key: &[u8; KEY_LEN],
    nonce: &Nonce,
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    XChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(nonce.into(), aad, buffer.into(), tag.into())
        .map_err(|_| AeadError)
}

#[cfg(test)]
mod tests {
    use super::{open, seal};
    use crate::common::{hex, load};

    #[test]
    fn matches_the_draft_test_vector() {
        let vector = load("xchacha20poly1305-draft03.json");
        let key = hex(&vector["key"]).try_into().unwrap();
        let nonce = hex(&vector["nonce"]).try_into().unwrap();
        let aad = hex(&vector["aad"]);
        let mut buffer = hex(&vector["plaintext"]);

        let tag = seal(&key, &nonce, &aad, &mut buffer).unwrap();
        assert_eq!(buffer, hex(&vector["ciphertext"]));
        assert_eq!(tag.to_vec(), hex(&vector["tag"]));

        open(&key, &nonce, &aad, &mut buffer, &tag).unwrap();
        assert_eq!(buffer, hex(&vector["plaintext"]));
    }

    #[test]
    fn a_failed_open_leaves_the_ciphertext_untouched() {
        let (key, nonce) = ([1; 32], [2; 24]);
        let mut buffer = *b"synthetic";
        let tag = seal(&key, &nonce, b"aad", &mut buffer).unwrap();
        let ciphertext = buffer;
        assert!(open(&key, &nonce, b"other", &mut buffer, &tag).is_err());
        assert_eq!(buffer, ciphertext);
    }
}
