// SPDX-License-Identifier: AGPL-3.0-only
//! Creating, opening and saving a vault (format specification, section 8).

use std::fmt;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::aead::{self, AeadError, Nonce, TAG_LEN};
use crate::entry::{Entry, EntryId};
use crate::header::{
    Header, HeaderError, PasswordSlot, RecoverySlot, VaultFile, VaultId, password_slot_aad,
    recovery_slot_aad,
};
use crate::kdf::{KdfError, KdfParams, MasterPassword, PasswordKek, SALT_LEN};
use crate::keys::DataKey;
use crate::payload::{self, MAX_ENTRIES};
use crate::random::{self, RandomError};
use crate::recovery::RecoveryKey;

/// Errors from opening a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum OpenError {
    /// The file is not a vault that this build can read. No key was tried.
    #[error(transparent)]
    Header(#[from] HeaderError),
    /// The key could not be derived, for example for lack of memory.
    #[error(transparent)]
    Kdf(#[from] KdfError),
    /// The password is wrong or the file was modified. There is no way to tell
    /// which, on purpose.
    #[error("wrong password or corrupted vault")]
    WrongPasswordOrCorrupted,
    /// The recovery key is wrong or the file was modified.
    #[error("wrong recovery key or corrupted vault")]
    WrongRecoveryKeyOrCorrupted,
}

/// Errors from creating, changing or saving a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VaultError {
    /// The key derivation parameters are not acceptable, or the key could not be
    /// derived.
    #[error(transparent)]
    Kdf(#[from] KdfError),
    /// The operating system provided no random bytes.
    #[error(transparent)]
    Random(#[from] RandomError),
    /// Two entries have the same identifier.
    #[error("the vault already has that entry")]
    DuplicateEntry,
    /// The vault already has 100 000 entries.
    #[error("a vault can have at most 100000 entries")]
    TooManyEntries,
    /// The contents do not fit in 64 MiB.
    #[error("the vault contents exceed 64 MiB")]
    TooLarge,
    /// The revision counter cannot grow any more.
    #[error("the vault was saved too many times")]
    RevisionExhausted,
}

impl From<AeadError> for VaultError {
    /// Encryption only fails for inputs far larger than a vault can be.
    fn from(_: AeadError) -> Self {
        Self::TooLarge
    }
}

/// An open vault.
///
/// It holds the data key and the decrypted entries, and wipes them when dropped,
/// so keep it open for as short as possible.
///
/// Every change happens in memory until [`Vault::save`] returns the new file and
/// the caller writes it.
pub struct Vault {
    id: VaultId,
    data_key: DataKey,
    password_slot: PasswordSlot,
    recovery_slot: RecoverySlot,
    revision: u64,
    entries: Vec<Entry>,
}

/// Every random value of a new vault except the recovery key.
struct CreationInputs {
    vault_id: VaultId,
    data_key: DataKey,
    salt: [u8; SALT_LEN],
    password_nonce: Nonce,
    recovery_nonce: Nonce,
}

impl Vault {
    /// Creates an empty vault and its recovery key.
    ///
    /// Show the recovery key to the user once, only after the first
    /// [`Vault::save`] is safely on disk.
    ///
    /// # Errors
    ///
    /// [`VaultError::Kdf`] if the parameters are too weak or need more memory
    /// than there is, and [`VaultError::Random`] if the operating system
    /// provides no random bytes.
    pub fn create(
        password: &MasterPassword,
        params: KdfParams,
    ) -> Result<(Self, RecoveryKey), VaultError> {
        params.check_writer_minimum()?;
        let recovery_key = RecoveryKey::generate()?;
        let inputs = CreationInputs {
            vault_id: VaultId(random::array()?),
            data_key: DataKey::generate()?,
            salt: random::array()?,
            password_nonce: random::array()?,
            recovery_nonce: random::array()?,
        };
        let vault = Self::create_with(password, params, &recovery_key, inputs)?;
        Ok((vault, recovery_key))
    }

    fn create_with(
        password: &MasterPassword,
        params: KdfParams,
        recovery_key: &RecoveryKey,
        inputs: CreationInputs,
    ) -> Result<Self, VaultError> {
        let CreationInputs {
            vault_id: id,
            data_key,
            salt,
            password_nonce,
            recovery_nonce,
        } = inputs;
        Ok(Self {
            password_slot: password_slot(&data_key, id, password, params, salt, password_nonce)?,
            recovery_slot: recovery_slot(&data_key, id, recovery_key, recovery_nonce)?,
            id,
            data_key,
            // The first save writes revision 1.
            revision: 0,
            entries: Vec::new(),
        })
    }

    /// Checks that this build can read the file, without any key. Call it before
    /// asking for a password, so that the user does not type one in vain.
    ///
    /// Success does not mean that the file is intact: only opening it does.
    ///
    /// # Errors
    ///
    /// [`HeaderError`] if the file would be rejected before trying a key.
    pub fn check_file(file: &[u8]) -> Result<(), HeaderError> {
        VaultFile::parse(file).map(|_| ())
    }

    /// Opens a vault file with the master password.
    ///
    /// # Errors
    ///
    /// [`OpenError::Header`] if the file is rejected before trying the password,
    /// [`OpenError::Kdf`] if there is not enough memory, and
    /// [`OpenError::WrongPasswordOrCorrupted`] for everything else.
    pub fn open_with_password(file: &[u8], password: &MasterPassword) -> Result<Self, OpenError> {
        let file = VaultFile::parse(file)?;
        let slot = &file.header.password_slot;
        let kek = PasswordKek::derive(password, &slot.salt, slot.params)?;
        let aad = password_slot_aad(file.header.vault_id, slot.params, &slot.salt);
        DataKey::unwrap(&slot.wrapped_data_key, kek.as_kek(), &slot.wrap_nonce, &aad)
            .ok()
            .and_then(|data_key| Self::decrypt(file, data_key))
            .ok_or(OpenError::WrongPasswordOrCorrupted)
    }

    /// Opens a vault file with the recovery key.
    ///
    /// # Errors
    ///
    /// [`OpenError::Header`] if the file is rejected before trying the key, and
    /// [`OpenError::WrongRecoveryKeyOrCorrupted`] for everything else.
    pub fn open_with_recovery_key(
        file: &[u8],
        recovery_key: &RecoveryKey,
    ) -> Result<Self, OpenError> {
        let file = VaultFile::parse(file)?;
        let slot = &file.header.recovery_slot;
        let aad = recovery_slot_aad(file.header.vault_id);
        let kek = recovery_key.as_kek();
        DataKey::unwrap(&slot.wrapped_data_key, kek, &slot.wrap_nonce, &aad)
            .ok()
            .and_then(|data_key| Self::decrypt(file, data_key))
            .ok_or(OpenError::WrongRecoveryKeyOrCorrupted)
    }

    /// Decrypts and decodes the payload. Returns nothing about why it failed.
    fn decrypt(file: VaultFile<'_>, data_key: DataKey) -> Option<Self> {
        let header = file.header;
        let mut plaintext = Zeroizing::new(file.ciphertext.to_vec());
        aead::open(
            data_key.expose(),
            &header.payload_nonce,
            file.header_bytes,
            &mut plaintext,
            file.tag,
        )
        .ok()?;
        let (revision, entries) = payload::decode(&plaintext).ok()?;
        Some(Self {
            id: header.vault_id,
            data_key,
            password_slot: header.password_slot,
            recovery_slot: header.recovery_slot,
            revision,
            entries,
        })
    }

    /// Encrypts the vault and returns the complete new file.
    ///
    /// Each call uses a new nonce and increases the revision by one. Write the
    /// result atomically: it replaces the whole previous file.
    ///
    /// # Errors
    ///
    /// [`VaultError`] if the contents break a limit of the format or the
    /// operating system provides no random bytes. The vault stays usable.
    #[must_use = "changes are lost unless the returned file is written"]
    pub fn save(&mut self) -> Result<Vec<u8>, VaultError> {
        self.save_with(random::array()?)
    }

    fn save_with(&mut self, payload_nonce: Nonce) -> Result<Vec<u8>, VaultError> {
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(VaultError::RevisionExhausted)?;
        let plaintext = payload::encode(revision, &self.entries)?;
        let file = self.encrypt(plaintext, payload_nonce)?;
        self.revision = revision;
        Ok(file)
    }

    fn encrypt(
        &self,
        mut plaintext: Zeroizing<Vec<u8>>,
        payload_nonce: Nonce,
    ) -> Result<Vec<u8>, VaultError> {
        let payload_length =
            u32::try_from(plaintext.len() + TAG_LEN).map_err(|_| VaultError::TooLarge)?;
        let mut file = Header {
            vault_id: self.id,
            password_slot: self.password_slot.clone(),
            recovery_slot: self.recovery_slot.clone(),
            payload_nonce,
            payload_length,
        }
        .to_bytes();
        let tag = aead::seal(
            self.data_key.expose(),
            &payload_nonce,
            &file,
            &mut plaintext,
        )?;
        file.extend_from_slice(&plaintext);
        file.extend_from_slice(&tag);
        Ok(file)
    }

    /// Replaces the master password. The recovery key keeps working.
    ///
    /// The old password still opens copies of the vault saved before this
    /// change, including backups.
    ///
    /// # Errors
    ///
    /// [`VaultError::Kdf`] or [`VaultError::Random`], as in [`Vault::create`].
    /// The old password stays in place in that case.
    pub fn change_password(
        &mut self,
        password: &MasterPassword,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        params.check_writer_minimum()?;
        self.change_password_with(password, params, random::array()?, random::array()?)
    }

    fn change_password_with(
        &mut self,
        password: &MasterPassword,
        params: KdfParams,
        salt: [u8; SALT_LEN],
        nonce: Nonce,
    ) -> Result<(), VaultError> {
        self.password_slot = password_slot(&self.data_key, self.id, password, params, salt, nonce)?;
        Ok(())
    }

    /// Replaces the recovery key and returns the new one. The master password
    /// keeps working, and the old recovery key stops opening files saved from
    /// now on.
    ///
    /// # Errors
    ///
    /// [`VaultError::Random`] if the operating system provides no random bytes.
    /// The old recovery key stays in place in that case.
    pub fn rotate_recovery_key(&mut self) -> Result<RecoveryKey, VaultError> {
        let recovery_key = RecoveryKey::generate()?;
        self.recovery_slot =
            recovery_slot(&self.data_key, self.id, &recovery_key, random::array()?)?;
        Ok(recovery_key)
    }

    /// The vault's identifier.
    #[must_use]
    pub const fn id(&self) -> VaultId {
        self.id
    }

    /// How many times the vault has been saved. A file with a lower revision
    /// than one seen before is an older copy.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Argon2id parameters that protect the current master password.
    #[must_use]
    pub const fn kdf_params(&self) -> KdfParams {
        self.password_slot.params
    }

    /// Every entry, in the order in which they were added.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entry with this identifier, if there is one.
    #[must_use]
    pub fn entry(&self, id: EntryId) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.id() == id)
    }

    /// The entry with this identifier, to change it.
    #[must_use]
    pub fn entry_mut(&mut self, id: EntryId) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|entry| entry.id() == id)
    }

    /// Adds an entry.
    ///
    /// # Errors
    ///
    /// [`VaultError::DuplicateEntry`] if the vault already has an entry with the
    /// same identifier, and [`VaultError::TooManyEntries`] if it is full.
    pub fn add_entry(&mut self, entry: Entry) -> Result<(), VaultError> {
        if self.entry(entry.id()).is_some() {
            return Err(VaultError::DuplicateEntry);
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(VaultError::TooManyEntries);
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Removes an entry and returns it. Dropping it wipes its values.
    pub fn remove_entry(&mut self, id: EntryId) -> Option<Entry> {
        let index = self.entries.iter().position(|entry| entry.id() == id)?;
        Some(self.entries.remove(index))
    }
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("id", &self.id)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

fn password_slot(
    data_key: &DataKey,
    vault_id: VaultId,
    password: &MasterPassword,
    params: KdfParams,
    salt: [u8; SALT_LEN],
    wrap_nonce: Nonce,
) -> Result<PasswordSlot, VaultError> {
    let kek = PasswordKek::derive(password, &salt, params)?;
    let aad = password_slot_aad(vault_id, params, &salt);
    Ok(PasswordSlot {
        params,
        salt,
        wrap_nonce,
        wrapped_data_key: data_key.wrap(kek.as_kek(), &wrap_nonce, &aad)?,
    })
}

fn recovery_slot(
    data_key: &DataKey,
    vault_id: VaultId,
    recovery_key: &RecoveryKey,
    wrap_nonce: Nonce,
) -> Result<RecoverySlot, VaultError> {
    let aad = recovery_slot_aad(vault_id);
    Ok(RecoverySlot {
        wrap_nonce,
        wrapped_data_key: data_key.wrap(recovery_key.as_kek(), &wrap_nonce, &aad)?,
    })
}

#[cfg(test)]
mod tests {
    //! The committed vectors were produced by an independent implementation
    //! (`tests/vectors/generate.py`), so matching them byte for byte checks this
    //! writer against the specification and not against itself.

    use super::{CreationInputs, OpenError, Vault, VaultError};
    use crate::common::{hex, load, number, text};
    use crate::entry::{Entry, EntryId, EntryKind, Visibility};
    use crate::header::{HEADER_LEN, VaultId};
    use crate::kdf::{KdfError, KdfParams, MasterPassword};
    use crate::keys::DataKey;
    use crate::payload;
    use crate::recovery::RecoveryKey;
    use serde_json::Value;

    fn bytes<const N: usize>(value: &Value) -> [u8; N] {
        hex(value).try_into().unwrap()
    }

    fn params(vector: &Value) -> KdfParams {
        let cost = |name: &str| u32::try_from(number(&vector[name])).unwrap();
        KdfParams::from_file(cost("m_cost"), cost("t_cost"), cost("p_cost"))
    }

    fn password(vector: &Value) -> MasterPassword {
        MasterPassword::new(text(&vector["password"]))
    }

    fn recovery_key(vector: &Value) -> RecoveryKey {
        RecoveryKey::from_text(text(&vector["recovery_key"])).unwrap()
    }

    fn create(vector: &Value) -> Vault {
        let inputs = CreationInputs {
            vault_id: VaultId(bytes(&vector["vault_id"])),
            data_key: DataKey::from_bytes(bytes(&vector["data_key"])),
            salt: bytes(&vector["salt"]),
            password_nonce: bytes(&vector["password_wrap_nonce"]),
            recovery_nonce: bytes(&vector["recovery_wrap_nonce"]),
        };
        Vault::create_with(
            &password(vector),
            params(vector),
            &recovery_key(vector),
            inputs,
        )
        .unwrap()
    }

    fn kind(name: &str) -> EntryKind {
        match name {
            "login" => EntryKind::Login,
            "ssh_key" => EntryKind::SshKey,
            "rdp" => EntryKind::Rdp,
            "hypervisor_console" => EntryKind::HypervisorConsole,
            "secure_note" => EntryKind::SecureNote,
            other => panic!("unknown kind {other}"),
        }
    }

    fn entry(vector: &Value) -> Entry {
        let time = |name: &str| vector[name].as_i64().unwrap();
        let created = time("created");
        let mut entry =
            Entry::new(kind(text(&vector["kind"])), text(&vector["name"]), created).unwrap();
        entry.id = EntryId(bytes(&vector["id"]));
        for field in vector["fields"].as_array().unwrap() {
            let visibility = if field["secret"].as_bool().unwrap() {
                Visibility::Secret
            } else {
                Visibility::Visible
            };
            let value = hex(&field["value"]);
            entry
                .set_field(text(&field["name"]), visibility, &value, time("modified"))
                .unwrap();
        }
        entry.modified = time("modified");
        entry
    }

    #[test]
    fn writes_the_empty_vault_vector() {
        let vector = load("vault-v1-empty.json");
        let mut vault = create(&vector);
        let file = vault.save_with(bytes(&vector["payload_nonce"])).unwrap();
        assert_eq!(file, hex(&vector["file"]));
        assert_eq!(vault.revision(), 1);
    }

    #[test]
    fn writes_the_vault_with_entries_vector() {
        let vector = load("vault-v1-entries.json");
        let mut vault = create(&vector);
        for vector in vector["entries"].as_array().unwrap() {
            vault.add_entry(entry(vector)).unwrap();
        }
        let file = vault.save_with(bytes(&vector["payload_nonce"])).unwrap();
        assert_eq!(file, hex(&vector["file"]));
    }

    #[test]
    fn writes_the_changed_password_vector() {
        let empty = load("vault-v1-empty.json");
        let vector = load("vault-v1-password-changed.json");
        let mut vault = Vault::open_with_password(&hex(&empty["file"]), &password(&empty)).unwrap();
        vault
            .change_password_with(
                &password(&vector),
                params(&vector),
                bytes(&vector["salt"]),
                bytes(&vector["password_wrap_nonce"]),
            )
            .unwrap();
        let file = vault.save_with(bytes(&vector["payload_nonce"])).unwrap();
        assert_eq!(file, hex(&vector["file"]));
        // Slot 1 is kept byte for byte.
        assert_eq!(file[152..227], hex(&empty["file"])[152..227]);
    }

    #[test]
    fn a_correctly_encrypted_but_malformed_payload_is_rejected() {
        let vector = load("vault-v1-empty.json");
        let vault = create(&vector);
        let encrypt = |damage: fn(&mut Vec<u8>)| {
            let mut plaintext = payload::encode(1, &[]).unwrap();
            damage(&mut plaintext);
            vault.encrypt(plaintext, [9; 24]).unwrap()
        };
        assert!(Vault::open_with_password(&encrypt(|_| ()), &password(&vector)).is_ok());

        // Every rule is covered in `payload`. This checks that the violation
        // reaches the user as the same error as a wrong key.
        let malformed = encrypt(|plaintext| plaintext[4095] = 1);
        assert_eq!(
            Vault::open_with_password(&malformed, &password(&vector)).err(),
            Some(OpenError::WrongPasswordOrCorrupted)
        );
        assert_eq!(
            Vault::open_with_recovery_key(&malformed, &recovery_key(&vector)).err(),
            Some(OpenError::WrongRecoveryKeyOrCorrupted)
        );
    }

    #[test]
    fn key_slots_are_bound_to_their_vault() {
        let vector = load("vault-v1-empty.json");
        let vault = create(&vector);
        let mut other = create(&vector);
        other.id = VaultId([0xEE; 16]);
        let file = other.save_with([9; 24]).unwrap();
        assert!(Vault::open_with_recovery_key(&file, &recovery_key(&vector)).is_err());
        assert!(Vault::open_with_password(&file, &password(&vector)).is_err());
        assert_ne!(vault.id(), other.id());
    }

    #[test]
    fn weak_parameters_from_an_old_file_cannot_be_reused_for_writing() {
        let vector = load("vault-v1-empty.json");
        let mut vault = create(&vector);
        let weak = vault.kdf_params();
        assert_eq!(
            vault.change_password(&password(&vector), weak),
            Err(VaultError::Kdf(KdfError::TooWeak))
        );
        assert_eq!(
            Vault::create(&password(&vector), weak).err(),
            Some(VaultError::Kdf(KdfError::TooWeak))
        );
    }

    #[test]
    fn a_failed_save_changes_nothing() {
        let mut vault = create(&load("vault-v1-empty.json"));
        vault.revision = u64::MAX;
        assert_eq!(vault.save(), Err(VaultError::RevisionExhausted));
        assert_eq!(vault.revision(), u64::MAX);
    }

    #[test]
    fn the_header_is_255_bytes() {
        let mut vault = create(&load("vault-v1-empty.json"));
        assert_eq!(vault.save().unwrap().len(), HEADER_LEN + 4096 + 16);
    }
}
