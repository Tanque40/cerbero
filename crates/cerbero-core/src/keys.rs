// SPDX-License-Identifier: AGPL-3.0-only
//! The data key and its wrapped copies (format specification, sections 3 and 5).

use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};

use crate::aead::{self, AeadError, KEY_LEN, Nonce, TAG_LEN};
use crate::random::{self, RandomError};

pub(crate) const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;

/// Random key that encrypts the payload. Lives as long as the open vault and is
/// wiped when dropped.
#[derive(Debug)]
pub(crate) struct DataKey(SecretBox<[u8; KEY_LEN]>);

/// A key-encryption key borrowed from whoever owns it: the key derived from the
/// password, or the recovery key.
#[derive(Clone, Copy)]
pub(crate) struct Kek<'a>(pub(crate) &'a [u8; KEY_LEN]);

impl DataKey {
    pub(crate) fn generate() -> Result<Self, RandomError> {
        let mut key = SecretBox::<[u8; KEY_LEN]>::default();
        random::fill(key.expose_secret_mut())?;
        Ok(Self(key))
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        self.0.expose_secret()
    }

    /// Encrypts this key under `kek`.
    pub(crate) fn wrap(
        &self,
        kek: Kek<'_>,
        nonce: &Nonce,
        aad: &[u8],
    ) -> Result<[u8; WRAPPED_KEY_LEN], AeadError> {
        // Encrypt a copy that is wiped, so that a failure can never return the
        // plain key.
        let mut buffer = SecretBox::<[u8; KEY_LEN]>::default();
        buffer.expose_secret_mut().copy_from_slice(self.expose());
        let tag = aead::seal(kek.0, nonce, aad, buffer.expose_secret_mut())?;
        let mut wrapped = [0; WRAPPED_KEY_LEN];
        wrapped[..KEY_LEN].copy_from_slice(buffer.expose_secret());
        wrapped[KEY_LEN..].copy_from_slice(&tag);
        Ok(wrapped)
    }

    /// Decrypts a wrapped data key.
    pub(crate) fn unwrap(
        wrapped: &[u8; WRAPPED_KEY_LEN],
        kek: Kek<'_>,
        nonce: &Nonce,
        aad: &[u8],
    ) -> Result<Self, AeadError> {
        let (ciphertext, tag) = wrapped.split_first_chunk().ok_or(AeadError)?;
        let tag = tag.try_into().map_err(|_| AeadError)?;
        let mut key = SecretBox::new(Box::new(*ciphertext));
        aead::open(kek.0, nonce, aad, key.expose_secret_mut(), tag)?;
        Ok(Self(key))
    }
}
