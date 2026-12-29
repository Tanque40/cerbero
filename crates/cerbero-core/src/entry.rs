// SPDX-License-Identifier: AGPL-3.0-only
//! Vault entries (format specification, section 4.3).

use secrecy::{ExposeSecret, SecretBox, SecretSlice};
use std::fmt;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::random::{self, RandomError};

pub(crate) const ENTRY_ID_LEN: usize = 16;
const MAX_NAME_LEN: usize = 1024;
const MAX_FIELDS: usize = 256;
const MAX_FIELD_NAME_LEN: usize = 64;
const MAX_VALUE_LEN: usize = 1024 * 1024;

/// Errors from building or changing an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EntryError {
    /// The entry name is empty or longer than 1024 bytes.
    #[error("the entry name must have between 1 and 1024 bytes")]
    InvalidName,
    /// The field name is empty, too long, or uses other characters.
    #[error("a field name must have 1 to 64 characters from a-z, 0-9 and _")]
    InvalidFieldName,
    /// The entry already has 256 fields.
    #[error("an entry can have at most 256 fields")]
    TooManyFields,
    /// The value is larger than 1 MiB.
    #[error("a field value can have at most 1 MiB")]
    ValueTooLarge,
    /// No random identifier could be generated.
    #[error(transparent)]
    Random(#[from] RandomError),
}

/// Random identifier of an entry, unique within its vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId(pub(crate) [u8; ENTRY_ID_LEN]);

impl EntryId {
    /// The identifier's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ENTRY_ID_LEN] {
        &self.0
    }
}

/// What an entry is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// User name and password.
    Login,
    /// SSH key pair.
    SshKey,
    /// Remote Desktop credentials.
    Rdp,
    /// Hypervisor console credentials, such as Nutanix or vCenter.
    HypervisorConsole,
    /// Free text.
    SecureNote,
}

impl EntryKind {
    pub(crate) const fn to_id(self) -> u16 {
        match self {
            Self::Login => 1,
            Self::SshKey => 2,
            Self::Rdp => 3,
            Self::HypervisorConsole => 4,
            Self::SecureNote => 5,
        }
    }

    pub(crate) const fn from_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(Self::Login),
            2 => Some(Self::SshKey),
            3 => Some(Self::Rdp),
            4 => Some(Self::HypervisorConsole),
            5 => Some(Self::SecureNote),
            _ => None,
        }
    }
}

/// Whether a field may be displayed without the user asking to reveal it.
///
/// This only guides the user interface. Every field is encrypted the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Visibility {
    /// Can be displayed, such as a user name.
    Visible,
    /// Hidden until the user asks for it, such as a password.
    Secret,
}

/// One named value of an entry. The value is wiped from memory when dropped.
pub struct Field {
    pub(crate) name: String,
    pub(crate) visibility: Visibility,
    pub(crate) value: SecretSlice<u8>,
}

impl Field {
    pub(crate) fn new(
        name: &str,
        visibility: Visibility,
        value: &[u8],
    ) -> Result<Self, EntryError> {
        let valid_name = (1..=MAX_FIELD_NAME_LEN).contains(&name.len())
            && name
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));
        if !valid_name {
            return Err(EntryError::InvalidFieldName);
        }
        if value.len() > MAX_VALUE_LEN {
            return Err(EntryError::ValueTooLarge);
        }
        Ok(Self {
            name: name.to_owned(),
            visibility,
            value: SecretBox::new(Box::from(value)),
        })
    }

    /// The field's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the value may be displayed without asking.
    #[must_use]
    pub const fn visibility(&self) -> Visibility {
        self.visibility
    }

    /// The value. Copies made from it are not wiped automatically.
    #[must_use]
    pub fn expose_value(&self) -> &[u8] {
        self.value.expose_secret()
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Field([REDACTED])")
    }
}

/// One credential or note in the vault.
///
/// Times are seconds since the Unix epoch, in UTC. The caller provides them,
/// because this crate does not read the clock.
pub struct Entry {
    pub(crate) id: EntryId,
    pub(crate) kind: EntryKind,
    pub(crate) created: i64,
    pub(crate) modified: i64,
    pub(crate) name: Zeroizing<String>,
    pub(crate) fields: Vec<Field>,
}

impl Entry {
    /// Creates an entry without fields and with a new random identifier.
    ///
    /// # Errors
    ///
    /// [`EntryError::InvalidName`] if the name is empty or too long, and
    /// [`EntryError::Random`] if the operating system provides no random bytes.
    pub fn new(kind: EntryKind, name: &str, now: i64) -> Result<Self, EntryError> {
        Ok(Self {
            id: EntryId(random::array()?),
            kind,
            created: now,
            modified: now,
            name: checked_name(name)?,
            fields: Vec::new(),
        })
    }

    /// Checks the rules that hold for a whole entry, for one read from a file.
    pub(crate) fn from_parts(
        id: EntryId,
        kind: EntryKind,
        (created, modified): (i64, i64),
        name: &str,
    ) -> Option<Self> {
        (modified >= created).then_some(())?;
        Some(Self {
            id,
            kind,
            created,
            modified,
            name: checked_name(name).ok()?,
            fields: Vec::new(),
        })
    }

    /// Appends a field with a name that the entry does not have yet.
    pub(crate) fn push_field(&mut self, field: Field) -> Result<(), EntryError> {
        if self.fields.len() >= MAX_FIELDS {
            return Err(EntryError::TooManyFields);
        }
        self.fields.push(field);
        Ok(())
    }

    /// The entry's identifier.
    #[must_use]
    pub const fn id(&self) -> EntryId {
        self.id
    }

    /// What the entry is for.
    #[must_use]
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// When the entry was created.
    #[must_use]
    pub const fn created(&self) -> i64 {
        self.created
    }

    /// When the entry last changed. Never earlier than [`Entry::created`].
    #[must_use]
    pub const fn modified(&self) -> i64 {
        self.modified
    }

    /// The entry's name, shown in listings.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The fields, in the order in which they were added.
    #[must_use]
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// The field called `name`, if there is one.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// Changes the entry's name.
    ///
    /// # Errors
    ///
    /// [`EntryError::InvalidName`] if the name is empty or too long.
    pub fn rename(&mut self, name: &str, now: i64) -> Result<(), EntryError> {
        self.name = checked_name(name)?;
        self.touch(now);
        Ok(())
    }

    /// Adds a field, or replaces the one with the same name. A replaced value is
    /// wiped from memory.
    ///
    /// # Errors
    ///
    /// [`EntryError`] if the name or the value break the format's limits, or the
    /// entry has too many fields. The entry is unchanged in that case.
    pub fn set_field(
        &mut self,
        name: &str,
        visibility: Visibility,
        value: &[u8],
        now: i64,
    ) -> Result<(), EntryError> {
        let field = Field::new(name, visibility, value)?;
        if let Some(existing) = self.fields.iter_mut().find(|field| field.name == name) {
            *existing = field;
        } else {
            self.push_field(field)?;
        }
        self.touch(now);
        Ok(())
    }

    /// Removes the field called `name` and returns whether it existed.
    pub fn remove_field(&mut self, name: &str, now: i64) -> bool {
        let before = self.fields.len();
        self.fields.retain(|field| field.name != name);
        let removed = self.fields.len() < before;
        if removed {
            self.touch(now);
        }
        removed
    }

    /// The format requires `modified >= created`, so a clock that went back must
    /// not produce an entry that cannot be read again.
    fn touch(&mut self, now: i64) {
        self.modified = now.max(self.created);
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn checked_name(name: &str) -> Result<Zeroizing<String>, EntryError> {
    if (1..=MAX_NAME_LEN).contains(&name.len()) {
        Ok(Zeroizing::new(name.to_owned()))
    } else {
        Err(EntryError::InvalidName)
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, EntryError, EntryKind, Visibility};

    fn entry() -> Entry {
        Entry::new(EntryKind::Login, "synthetic", 1_000).unwrap()
    }

    #[test]
    fn limits_are_enforced_when_the_entry_is_built() {
        let new = |name: &str| Entry::new(EntryKind::Login, name, 0).map(|_| ());
        assert_eq!(new(""), Err(EntryError::InvalidName));
        assert_eq!(new(&"a".repeat(1025)), Err(EntryError::InvalidName));
        assert_eq!(new(&"a".repeat(1024)), Ok(()));

        let mut entry = entry();
        for name in ["", "Upper", "with space", "ñ", &"a".repeat(65)] {
            assert_eq!(
                entry.set_field(name, Visibility::Visible, b"", 1_000),
                Err(EntryError::InvalidFieldName)
            );
        }
        assert_eq!(
            entry.set_field("big", Visibility::Visible, &vec![0; 1_048_577], 1_000),
            Err(EntryError::ValueTooLarge)
        );
        assert!(entry.fields().is_empty());

        for index in 0..256 {
            entry
                .set_field(&format!("f{index}"), Visibility::Visible, b"", 1_000)
                .unwrap();
        }
        assert_eq!(
            entry.set_field("one_more", Visibility::Visible, b"", 1_000),
            Err(EntryError::TooManyFields)
        );
        // Replacing an existing field still works at the limit.
        entry
            .set_field("f0", Visibility::Secret, b"new", 1_000)
            .unwrap();
        assert_eq!(entry.field("f0").unwrap().expose_value(), b"new");
        assert_eq!(entry.fields().len(), 256);
    }

    #[test]
    fn modified_never_precedes_created() {
        let mut entry = entry();
        entry.rename("renamed", 2_000).unwrap();
        assert_eq!(entry.modified(), 2_000);
        entry
            .set_field("host", Visibility::Visible, b"a", 500)
            .unwrap();
        assert_eq!((entry.created(), entry.modified()), (1_000, 1_000));
        assert!(entry.remove_field("host", 3_000));
        assert_eq!(entry.modified(), 3_000);
        assert!(!entry.remove_field("host", 4_000));
        assert_eq!(entry.modified(), 3_000);
    }

    #[test]
    fn debug_reveals_neither_names_nor_values() {
        let mut entry = entry();
        entry
            .set_field("password", Visibility::Secret, b"hunter2", 1_000)
            .unwrap();
        let shown = format!("{entry:?} {:?}", entry.fields());
        assert!(!shown.contains("synthetic") && !shown.contains("hunter2"));
        // The bytes as Debug would print them.
        assert!(!shown.contains("104, 117"));
    }
}
