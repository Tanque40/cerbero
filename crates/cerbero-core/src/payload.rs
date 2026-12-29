// SPDX-License-Identifier: AGPL-3.0-only
//! Plaintext of the payload: revision, entries and padding (format
//! specification, section 4.3).

use std::collections::BTreeSet;
use zeroize::Zeroizing;

use crate::bytes::Reader;
use crate::entry::{ENTRY_ID_LEN, Entry, EntryId, EntryKind, Field, Visibility};
use crate::vault::VaultError;

pub(crate) const PADDING_BLOCK: usize = 4096;
pub(crate) const MAX_PLAINTEXT_LEN: usize = 64 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 100_000;

const FIELD_FLAG_SECRET: u8 = 1;
const PREAMBLE_LEN: usize = 8 + 4;
const ENTRY_FIXED_LEN: usize = ENTRY_ID_LEN + 2 + 8 + 8 + 2 + 2;
const FIELD_FIXED_LEN: usize = 1 + 1 + 4;

/// The plaintext breaks a rule of the format. It carries no detail because it
/// must look the same as a failed decryption to the user.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MalformedPayload;

/// Encodes the plaintext, padded and ready to encrypt in place.
pub(crate) fn encode(revision: u64, entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if entries.len() > MAX_ENTRIES {
        return Err(VaultError::TooManyEntries);
    }
    let mut ids = BTreeSet::new();
    if !entries.iter().all(|entry| ids.insert(entry.id)) {
        return Err(VaultError::DuplicateEntry);
    }

    let content_len = PREAMBLE_LEN + entries.iter().map(entry_len).sum::<usize>();
    let padded_len = content_len.next_multiple_of(PADDING_BLOCK);
    if padded_len > MAX_PLAINTEXT_LEN {
        return Err(VaultError::TooLarge);
    }

    // The exact size is reserved up front: growing would move the buffer and
    // leave an unwiped copy of the secrets behind.
    let mut out = Zeroizing::new(Vec::with_capacity(padded_len));
    out.extend(revision.to_le_bytes());
    out.extend(length::<4>(entries.len())?);
    for entry in entries {
        encode_entry(&mut out, entry)?;
    }
    out.resize(padded_len, 0);
    Ok(out)
}

fn encode_entry(out: &mut Vec<u8>, entry: &Entry) -> Result<(), VaultError> {
    out.extend(entry.id.0);
    out.extend(entry.kind.to_id().to_le_bytes());
    out.extend(entry.created.to_le_bytes());
    out.extend(entry.modified.to_le_bytes());
    out.extend(length::<2>(entry.name.len())?);
    out.extend(entry.name.as_bytes());
    out.extend(length::<2>(entry.fields.len())?);
    for field in &entry.fields {
        out.extend(length::<1>(field.name.len())?);
        out.extend(field.name.as_bytes());
        out.push(match field.visibility {
            Visibility::Visible => 0,
            Visibility::Secret => FIELD_FLAG_SECRET,
        });
        out.extend(length::<4>(field.expose_value().len())?);
        out.extend(field.expose_value());
    }
    Ok(())
}

/// A length as an `N`-byte little-endian integer. [`Entry`] already enforces
/// limits that fit, so the error is unreachable; it exists so that a mistake
/// there can never truncate a length silently.
fn length<const N: usize>(len: usize) -> Result<[u8; N], VaultError> {
    let bytes = (len as u64).to_le_bytes();
    match bytes.split_first_chunk::<N>() {
        Some((low, high)) if high.iter().all(|byte| *byte == 0) => Ok(*low),
        _ => Err(VaultError::TooLarge),
    }
}

fn entry_len(entry: &Entry) -> usize {
    let fields: usize = entry
        .fields
        .iter()
        .map(|field| FIELD_FIXED_LEN + field.name.len() + field.expose_value().len())
        .sum();
    ENTRY_FIXED_LEN + entry.name.len() + fields
}

/// Decodes a padded plaintext into its revision and entries.
pub(crate) fn decode(plaintext: &[u8]) -> Result<(u64, Vec<Entry>), MalformedPayload> {
    try_decode(plaintext).ok_or(MalformedPayload)
}

fn try_decode(plaintext: &[u8]) -> Option<(u64, Vec<Entry>)> {
    let mut reader = Reader::new(plaintext);
    let revision = reader.u64()?;
    let entry_count = usize::try_from(reader.u32()?).ok()?;
    if revision == 0 || entry_count > MAX_ENTRIES {
        return None;
    }

    // Do not reserve `entry_count`: it may claim more than the bytes can hold.
    let mut entries = Vec::new();
    let mut ids = BTreeSet::new();
    for _ in 0..entry_count {
        let entry = decode_entry(&mut reader)?;
        if !ids.insert(entry.id) {
            return None;
        }
        entries.push(entry);
    }

    let padding = reader.rest();
    let valid_padding = padding.len() < PADDING_BLOCK && padding.iter().all(|byte| *byte == 0);
    valid_padding.then_some((revision, entries))
}

fn decode_entry(reader: &mut Reader<'_>) -> Option<Entry> {
    let id = EntryId(reader.array()?);
    let kind = EntryKind::from_id(reader.u16()?)?;
    let times = (reader.i64()?, reader.i64()?);
    let name_len = usize::from(reader.u16()?);
    let name = str::from_utf8(reader.take(name_len)?).ok()?;
    let mut entry = Entry::from_parts(id, kind, times, name)?;

    let field_count = reader.u16()?;
    let mut names = BTreeSet::new();
    for _ in 0..field_count {
        let name_len = usize::from(reader.u8()?);
        let name = str::from_utf8(reader.take(name_len)?).ok()?;
        let visibility = match reader.u8()? {
            0 => Visibility::Visible,
            FIELD_FLAG_SECRET => Visibility::Secret,
            _ => return None,
        };
        let value_len = usize::try_from(reader.u32()?).ok()?;
        let value = reader.take(value_len)?;
        if !names.insert(name) {
            return None;
        }
        entry
            .push_field(Field::new(name, visibility, value).ok()?)
            .ok()?;
    }
    Some(entry)
}

#[cfg(test)]
mod tests {
    use super::{MAX_PLAINTEXT_LEN, MalformedPayload, PADDING_BLOCK, decode, encode, length};
    use crate::common::{hex, load};
    use crate::entry::{Entry, EntryKind, Visibility};
    use crate::vault::VaultError;

    /// Offsets inside the only entry of [`sample`].
    const ENTRY: usize = 12;
    const KIND: usize = ENTRY + 16;
    const CREATED: usize = KIND + 2;
    const MODIFIED: usize = CREATED + 8;
    const NAME_LEN: usize = MODIFIED + 8;
    const NAME: usize = NAME_LEN + 2;
    const FIELD_COUNT: usize = NAME + 4;
    const FIELD_A: usize = FIELD_COUNT + 2;
    const FIELD_B: usize = FIELD_A + 8;
    const END: usize = FIELD_B + 8;

    fn sample_entry() -> Entry {
        let mut entry = Entry::new(EntryKind::Login, "name", 100).unwrap();
        entry
            .set_field("a", Visibility::Visible, b"x", 100)
            .unwrap();
        entry.set_field("b", Visibility::Secret, b"y", 100).unwrap();
        entry
    }

    fn sample() -> Vec<u8> {
        encode(1, &[sample_entry()]).unwrap().to_vec()
    }

    #[test]
    fn matches_the_plaintext_vector() {
        let expected = hex(&load("vault-v1-entries.json")["plaintext"]);
        let (revision, entries) = decode(&expected).unwrap();
        assert_eq!(entries.len(), 5);
        assert_eq!(*encode(revision, &entries).unwrap(), expected);
    }

    #[test]
    fn rejects_every_rule_violation() {
        type Damage = fn(&mut Vec<u8>);
        let cases: [(&str, Damage); 21] = [
            ("revision zero", |p| p[0] = 0),
            ("too many entries", |p| {
                p[8..12].copy_from_slice(&100_001_u32.to_le_bytes());
            }),
            ("missing entry", |p| p[8] = 2),
            ("uncounted entry", |p| p[8] = 0),
            ("kind zero", |p| p[KIND] = 0),
            ("unknown kind", |p| p[KIND] = 6),
            ("modified before created", |p| p[MODIFIED] = 99),
            ("empty name", |p| p[NAME_LEN] = 0),
            ("name past the end", |p| p[NAME_LEN + 1] = 0xFF),
            ("name is not UTF-8", |p| p[NAME] = 0xFF),
            ("too many fields", |p| p[FIELD_COUNT + 1] = 0xFF),
            ("missing field", |p| p[FIELD_COUNT] = 3),
            ("empty field name", |p| p[FIELD_A] = 0),
            ("invalid field name", |p| p[FIELD_A + 1] = b'A'),
            ("unknown field flag", |p| p[FIELD_A + 2] = 2),
            ("value past the end", |p| p[FIELD_B + 5] = 0xFF),
            ("duplicate field name", |p| p[FIELD_B + 1] = b'a'),
            ("non-zero padding", |p| p[END] = 1),
            ("non-zero last byte", |p| p[PADDING_BLOCK - 1] = 1),
            ("padding of a whole block", |p| {
                p.resize(2 * PADDING_BLOCK, 0);
            }),
            ("empty plaintext", Vec::clear),
        ];
        assert!(decode(&sample()).is_ok());
        for (name, damage) in cases {
            let mut plaintext = sample();
            damage(&mut plaintext);
            assert_eq!(decode(&plaintext).err(), Some(MalformedPayload), "{name}");
        }
    }

    #[test]
    fn rejects_duplicate_entry_ids_when_reading_and_writing() {
        let mut twin = sample_entry();
        let entry = sample_entry();
        let mut plaintext = encode(1, &[entry, sample_entry()]).unwrap().to_vec();
        plaintext.copy_within(ENTRY..KIND, END);
        assert_eq!(decode(&plaintext).err(), Some(MalformedPayload));

        let entry = sample_entry();
        twin.id = entry.id;
        assert_eq!(
            encode(1, &[entry, twin]).err(),
            Some(VaultError::DuplicateEntry)
        );
    }

    #[test]
    fn rejects_every_truncation_of_the_content() {
        let plaintext = sample();
        for len in 0..END {
            assert!(decode(&plaintext[..len]).is_err(), "{len}");
        }
    }

    #[test]
    fn the_buffer_is_sized_exactly_and_never_moves() {
        for value_len in [0, 1, 4000, 4096, 100_000] {
            let mut entry = sample_entry();
            entry
                .set_field("value", Visibility::Secret, &vec![7; value_len], 100)
                .unwrap();
            let content = super::PREAMBLE_LEN + super::entry_len(&entry);
            let out = encode(1, &[entry]).unwrap();
            assert_eq!(out.len(), content.next_multiple_of(PADDING_BLOCK));
            assert_eq!(out.capacity(), out.len());
            assert_eq!(out[content - 1], if value_len == 0 { 0 } else { 7 });
        }
    }

    #[test]
    fn a_vault_over_64_mib_is_refused() {
        let mib = vec![0; 1024 * 1024];
        let entries: Vec<_> = (0..MAX_PLAINTEXT_LEN / mib.len())
            .map(|_| {
                let mut entry = sample_entry();
                entry
                    .set_field("big", Visibility::Secret, &mib, 100)
                    .unwrap();
                entry
            })
            .collect();
        assert!(encode(1, &entries[1..]).is_ok());
        assert_eq!(encode(1, &entries).err(), Some(VaultError::TooLarge));
    }

    #[test]
    fn a_length_is_never_truncated() {
        assert_eq!(length::<1>(255), Ok([255]));
        assert_eq!(length::<1>(256), Err(VaultError::TooLarge));
        assert_eq!(length::<2>(65_536), Err(VaultError::TooLarge));
    }
}
