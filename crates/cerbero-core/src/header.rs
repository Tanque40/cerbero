// SPDX-License-Identifier: AGPL-3.0-only
//! Vault header and key slots (format specification, sections 4.1, 4.2 and 5).
//!
//! Everything here is public data. Nothing in it is trusted until the payload,
//! which authenticates the whole header, decrypts.

use thiserror::Error;

use crate::aead::{NONCE_LEN, Nonce, TAG_LEN};
use crate::bytes::Reader;
use crate::kdf::{KdfError, KdfParams, SALT_LEN};
use crate::keys::WRAPPED_KEY_LEN;
use crate::payload::{MAX_PLAINTEXT_LEN, PADDING_BLOCK};

const MAGIC: [u8; 8] = *b"CERBERO\0";
const LAYOUT_VERSION: u16 = 1;
const FLAGS: u16 = 0;
const AEAD_XCHACHA20_POLY1305: u16 = 1;
const KDF_ARGON2ID: u16 = 1;
const SLOT_COUNT: u8 = 2;
const PASSWORD_SLOT: u8 = 1;
const RECOVERY_SLOT: u8 = 2;

const VAULT_ID_LEN: usize = 16;
const PASSWORD_BODY_LEN: u16 = 118;
const RECOVERY_BODY_LEN: u16 = 72;
pub(crate) const HEADER_LEN: usize = 255;

/// Random identifier of a vault. Set at creation and never changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultId(pub(crate) [u8; VAULT_ID_LEN]);

impl VaultId {
    /// The identifier's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; VAULT_ID_LEN] {
        &self.0
    }
}

/// Why a file was rejected before deriving any key.
///
/// These errors reveal nothing about the password or the contents, so they can
/// be specific.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HeaderError {
    /// The file is too short to be a vault, or does not start like one.
    #[error("not a Cerbero vault")]
    NotAVault,
    /// The file uses a format version that this build does not know.
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u16),
    /// A reserved flag is set.
    #[error("the vault uses unsupported flags")]
    UnsupportedFlags,
    /// The encryption algorithm is unknown.
    #[error("the vault uses an unsupported encryption algorithm")]
    UnsupportedCipher,
    /// The key slots are not the two that version 1 defines.
    #[error("the vault has unsupported key slots")]
    UnsupportedSlots,
    /// The key derivation algorithm is unknown.
    #[error("the vault uses an unsupported key derivation algorithm")]
    UnsupportedKdf,
    /// The key derivation parameters are outside the accepted range.
    #[error("the vault's key derivation parameters are out of range")]
    KdfParamsOutOfRange,
    /// The declared payload length is impossible.
    #[error("the vault declares an invalid payload length")]
    InvalidPayloadLength,
    /// The file is longer or shorter than the header says.
    #[error("the vault file is truncated or has extra data")]
    FileLengthMismatch,
}

#[derive(Clone)]
pub(crate) struct PasswordSlot {
    pub(crate) params: KdfParams,
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) wrap_nonce: Nonce,
    pub(crate) wrapped_data_key: [u8; WRAPPED_KEY_LEN],
}

#[derive(Clone)]
pub(crate) struct RecoverySlot {
    pub(crate) wrap_nonce: Nonce,
    pub(crate) wrapped_data_key: [u8; WRAPPED_KEY_LEN],
}

pub(crate) struct Header {
    pub(crate) vault_id: VaultId,
    pub(crate) password_slot: PasswordSlot,
    pub(crate) recovery_slot: RecoverySlot,
    pub(crate) payload_nonce: Nonce,
    /// Length of the payload ciphertext, including its tag.
    pub(crate) payload_length: u32,
}

/// A vault file split into its parts, after passing every check that needs no
/// secret.
pub(crate) struct VaultFile<'a> {
    pub(crate) header: Header,
    /// The header exactly as it is in the file: the payload's associated data.
    pub(crate) header_bytes: &'a [u8],
    pub(crate) ciphertext: &'a [u8],
    pub(crate) tag: &'a [u8; TAG_LEN],
}

impl<'a> VaultFile<'a> {
    pub(crate) fn parse(file: &'a [u8]) -> Result<Self, HeaderError> {
        let (header_bytes, payload) = file
            .split_at_checked(HEADER_LEN)
            .ok_or(HeaderError::NotAVault)?;
        let header = Header::parse(header_bytes)?;
        if usize::try_from(header.payload_length) != Ok(payload.len()) {
            return Err(HeaderError::FileLengthMismatch);
        }
        let (ciphertext, tag) = payload
            .split_last_chunk()
            .ok_or(HeaderError::FileLengthMismatch)?;
        Ok(Self {
            header,
            header_bytes,
            ciphertext,
            tag,
        })
    }
}

impl Header {
    /// Runs checks 1 to 7 of section 4.2, in order.
    fn parse(bytes: &[u8]) -> Result<Self, HeaderError> {
        let raw = RawHeader::read(bytes).ok_or(HeaderError::NotAVault)?;
        if raw.magic != MAGIC {
            return Err(HeaderError::NotAVault);
        }
        if raw.version != LAYOUT_VERSION {
            return Err(HeaderError::UnsupportedVersion(raw.version));
        }
        if raw.flags != FLAGS {
            return Err(HeaderError::UnsupportedFlags);
        }
        if raw.aead_id != AEAD_XCHACHA20_POLY1305 {
            return Err(HeaderError::UnsupportedCipher);
        }
        if raw.slot_count != SLOT_COUNT
            || raw.password_slot_head != (PASSWORD_SLOT, PASSWORD_BODY_LEN)
            || raw.recovery_slot_head != (RECOVERY_SLOT, RECOVERY_BODY_LEN)
        {
            return Err(HeaderError::UnsupportedSlots);
        }
        if raw.kdf_id != KDF_ARGON2ID {
            return Err(HeaderError::UnsupportedKdf);
        }
        let header = raw.header;
        header
            .password_slot
            .params
            .check_reader_bounds()
            .map_err(|_: KdfError| HeaderError::KdfParamsOutOfRange)?;
        let plaintext_len = usize::try_from(header.payload_length)
            .ok()
            .and_then(|len| len.checked_sub(TAG_LEN))
            .ok_or(HeaderError::InvalidPayloadLength)?;
        if !(PADDING_BLOCK..=MAX_PLAINTEXT_LEN).contains(&plaintext_len)
            || !plaintext_len.is_multiple_of(PADDING_BLOCK)
        {
            return Err(HeaderError::InvalidPayloadLength);
        }
        Ok(header)
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let password = &self.password_slot;
        let recovery = &self.recovery_slot;
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend(fixed_prefix(self.vault_id));
        out.push(SLOT_COUNT);
        out.push(PASSWORD_SLOT);
        out.extend(PASSWORD_BODY_LEN.to_le_bytes());
        out.extend(password_slot_params(password.params, &password.salt));
        out.extend(password.wrap_nonce);
        out.extend(password.wrapped_data_key);
        out.push(RECOVERY_SLOT);
        out.extend(RECOVERY_BODY_LEN.to_le_bytes());
        out.extend(recovery.wrap_nonce);
        out.extend(recovery.wrapped_data_key);
        out.extend(self.payload_nonce);
        out.extend(self.payload_length.to_le_bytes());
        out
    }
}

/// Every header field as it appears in the file, before any check.
struct RawHeader {
    magic: [u8; 8],
    version: u16,
    flags: u16,
    aead_id: u16,
    slot_count: u8,
    password_slot_head: (u8, u16),
    kdf_id: u16,
    recovery_slot_head: (u8, u16),
    header: Header,
}

impl RawHeader {
    /// Reads the fields at the offsets of version 1. For any other version the
    /// values are meaningless, which is why the version is checked first.
    fn read(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        let magic = reader.array()?;
        let version = reader.u16()?;
        let flags = reader.u16()?;
        let vault_id = VaultId(reader.array()?);
        let aead_id = reader.u16()?;
        let slot_count = reader.u8()?;
        let password_slot_head = (reader.u8()?, reader.u16()?);
        let kdf_id = reader.u16()?;
        let password_slot = PasswordSlot {
            params: KdfParams::from_file(reader.u32()?, reader.u32()?, reader.u32()?),
            salt: reader.array()?,
            wrap_nonce: reader.array()?,
            wrapped_data_key: reader.array()?,
        };
        let recovery_slot_head = (reader.u8()?, reader.u16()?);
        let recovery_slot = RecoverySlot {
            wrap_nonce: reader.array()?,
            wrapped_data_key: reader.array()?,
        };
        let header = Header {
            vault_id,
            password_slot,
            recovery_slot,
            payload_nonce: reader.array::<NONCE_LEN>()?,
            payload_length: reader.u32()?,
        };
        Some(Self {
            magic,
            version,
            flags,
            aead_id,
            slot_count,
            password_slot_head,
            kdf_id,
            recovery_slot_head,
            header,
        })
    }
}

/// Associated data of the password slot's wrap.
pub(crate) fn password_slot_aad(
    vault_id: VaultId,
    params: KdfParams,
    salt: &[u8; SALT_LEN],
) -> Vec<u8> {
    let mut aad = fixed_prefix(vault_id);
    aad.push(PASSWORD_SLOT);
    aad.extend(PASSWORD_BODY_LEN.to_le_bytes());
    aad.extend(password_slot_params(params, salt));
    aad
}

/// Associated data of the recovery slot's wrap.
pub(crate) fn recovery_slot_aad(vault_id: VaultId) -> Vec<u8> {
    let mut aad = fixed_prefix(vault_id);
    aad.push(RECOVERY_SLOT);
    aad.extend(RECOVERY_BODY_LEN.to_le_bytes());
    aad
}

/// Bytes 0 to 29 of the header.
fn fixed_prefix(vault_id: VaultId) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend(MAGIC);
    out.extend(LAYOUT_VERSION.to_le_bytes());
    out.extend(FLAGS.to_le_bytes());
    out.extend(vault_id.0);
    out.extend(AEAD_XCHACHA20_POLY1305.to_le_bytes());
    out
}

fn password_slot_params(params: KdfParams, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut out = KDF_ARGON2ID.to_le_bytes().to_vec();
    out.extend(params.memory_kib().to_le_bytes());
    out.extend(params.iterations().to_le_bytes());
    out.extend(params.lanes().to_le_bytes());
    out.extend(salt);
    out
}

#[cfg(test)]
mod tests {
    use super::{HEADER_LEN, VaultFile, password_slot_aad, recovery_slot_aad};
    use crate::common::{hex, load};

    #[test]
    fn a_parsed_header_encodes_to_the_same_bytes() {
        let file = hex(&load("vault-v1-entries.json")["file"]);
        let parsed = VaultFile::parse(&file).unwrap();
        assert_eq!(parsed.header.to_bytes(), file[..HEADER_LEN]);
    }

    #[test]
    fn slot_associated_data_is_the_prefix_and_the_slot_up_to_its_nonce() {
        let file = hex(&load("vault-v1-entries.json")["file"]);
        let header = VaultFile::parse(&file).unwrap().header;
        let slot = &header.password_slot;
        assert_eq!(
            password_slot_aad(header.vault_id, slot.params, &slot.salt),
            [&file[..30], &file[31..80]].concat()
        );
        assert_eq!(
            recovery_slot_aad(header.vault_id),
            [&file[..30], &file[152..155]].concat()
        );
    }
}
