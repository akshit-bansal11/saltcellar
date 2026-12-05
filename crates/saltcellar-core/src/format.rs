//! The vault file, `vault.saltcellar`, byte by byte. All integers little-endian.
//!
//! ```text
//! offset  size  field
//!      0     8  magic "SALTCELR"
//!      8     2  format version (1)
//!     10     4  Argon2id memory, KiB
//!     14     4  Argon2id passes
//!     18     4  Argon2id lanes
//!     22     1  slot count n (1 or 2)
//!     23  89·n  slots: kind (1 password, 2 recovery) | salt 16 | nonce 24 |
//!               data key sealed with XChaCha20-Poly1305: 32 + tag 16
//!      …    24  body nonce
//!      …     4  body length L
//!      …     L  body: the entries, sealed under the data key
//! ```
//!
//! Each slot's associated data is the 22-byte fixed header, its kind and its
//! salt, so lowering a cost or swapping a salt makes the slot fail to open.
//! The body's associated data is every byte before the body nonce: the whole
//! header and every slot. Any edit anywhere fails authentication; nothing
//! ever opens weakened. There is no older version to fall back to: any
//! version other than 1 is refused before a key is derived.

use crate::{
    Error, Result,
    crypto::{KEY_LEN, KdfParams, NONCE_LEN, SALT_LEN, TAG_LEN},
    error::corrupt,
};

pub const MAGIC: &[u8; 8] = b"SALTCELR";
pub const VERSION: u16 = 1;
const FIXED_LEN: usize = 22;
pub const WRAPPED_LEN: usize = KEY_LEN + TAG_LEN;
const SLOT_LEN: usize = 1 + SALT_LEN + NONCE_LEN + WRAPPED_LEN;
/// Far beyond any real vault (each value is capped at 64 KiB). A bigger file
/// is not a vault, and is never read into memory.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Password = 1,
    Recovery = 2,
}

/// The data key, sealed under one key that may open the vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub kind: SlotKind,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub wrapped: [u8; WRAPPED_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultFile {
    pub kdf: KdfParams,
    pub slots: Vec<Slot>,
    pub body_nonce: [u8; NONCE_LEN],
    pub body: Vec<u8>,
}

fn fixed_header(kdf: KdfParams) -> [u8; FIXED_LEN] {
    let mut out = [0u8; FIXED_LEN];
    out[..8].copy_from_slice(MAGIC);
    out[8..10].copy_from_slice(&VERSION.to_le_bytes());
    out[10..14].copy_from_slice(&kdf.m_kib.to_le_bytes());
    out[14..18].copy_from_slice(&kdf.t.to_le_bytes());
    out[18..22].copy_from_slice(&kdf.p.to_le_bytes());
    out
}

/// Associated data for a slot: the fixed header, its kind and its salt.
pub fn slot_aad(kdf: KdfParams, kind: SlotKind, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut aad = fixed_header(kdf).to_vec();
    aad.push(kind as u8);
    aad.extend_from_slice(salt);
    aad
}

impl VaultFile {
    pub fn slot(&self, kind: SlotKind) -> Option<&Slot> {
        self.slots.iter().find(|slot| slot.kind == kind)
    }

    /// Every byte before the body nonce, which is also the body's associated data.
    pub fn prefix(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_LEN + 1 + SLOT_LEN * self.slots.len());
        out.extend_from_slice(&fixed_header(self.kdf));
        // At most two slots, enforced by every constructor and by `parse`.
        out.push(self.slots.len() as u8);
        for slot in &self.slots {
            out.push(slot.kind as u8);
            out.extend_from_slice(&slot.salt);
            out.extend_from_slice(&slot.nonce);
            out.extend_from_slice(&slot.wrapped);
        }
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.prefix();
        out.extend_from_slice(&self.body_nonce);
        // The body is bounded by the 64 MiB cap, so it fits in a u32.
        out.extend_from_slice(&(self.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// Reads a vault file. Never panics: every length is checked first, and
    /// this is the target the fuzzer drives.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        if r.take(8)? != MAGIC {
            return Err(corrupt("This file is not a Saltcellar vault."));
        }
        let version = u16::from_le_bytes(r.array()?);
        if version != VERSION {
            return Err(Error::Corrupt(format!(
                "This vault is format version {version}; this build reads only version {VERSION}."
            )));
        }
        let kdf = KdfParams {
            m_kib: u32::from_le_bytes(r.array()?),
            t: u32::from_le_bytes(r.array()?),
            p: u32::from_le_bytes(r.array()?),
        };
        kdf.check()?;
        let count = r.array::<1>()?[0];
        if !(1..=2).contains(&count) {
            return Err(corrupt("The vault file has a damaged key table."));
        }
        let mut slots = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let kind = match r.array::<1>()?[0] {
                1 => SlotKind::Password,
                2 => SlotKind::Recovery,
                _ => return Err(corrupt("The vault file has a damaged key table.")),
            };
            if slots.iter().any(|slot: &Slot| slot.kind == kind) {
                return Err(corrupt("The vault file has a damaged key table."));
            }
            slots.push(Slot {
                kind,
                salt: r.array()?,
                nonce: r.array()?,
                wrapped: r.array()?,
            });
        }
        if !slots.iter().any(|slot| slot.kind == SlotKind::Password) {
            return Err(corrupt("The vault file has no password slot."));
        }
        let body_nonce = r.array()?;
        let len = u32::from_le_bytes(r.array()?) as usize;
        let body = r.take(len)?.to_vec();
        if !r.0.is_empty() || body.len() < TAG_LEN {
            return Err(corrupt("The vault file is damaged."));
        }
        Ok(Self {
            kdf,
            slots,
            body_nonce,
            body,
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(corrupt("The vault file is cut short."));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| corrupt("The vault file is cut short."))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn sample() -> VaultFile {
        VaultFile {
            kdf: KdfParams::DEFAULT,
            slots: vec![
                Slot {
                    kind: SlotKind::Password,
                    salt: [1; SALT_LEN],
                    nonce: [2; NONCE_LEN],
                    wrapped: [3; WRAPPED_LEN],
                },
                Slot {
                    kind: SlotKind::Recovery,
                    salt: [4; SALT_LEN],
                    nonce: [5; NONCE_LEN],
                    wrapped: [6; WRAPPED_LEN],
                },
            ],
            body_nonce: [7; NONCE_LEN],
            body: vec![8; 40],
        }
    }

    #[test]
    fn encode_then_parse_is_identity() {
        let file = sample();

        assert_eq!(VaultFile::parse(&file.encode()).unwrap(), file);
    }

    #[test]
    fn layout_matches_the_documented_offsets() {
        let bytes = sample().encode();

        assert_eq!(&bytes[..8], MAGIC);
        assert_eq!(bytes[22], 2);
        assert_eq!(bytes.len(), 23 + 2 * 89 + 24 + 4 + 40);
    }

    #[test]
    fn other_magic_or_version_is_refused() {
        let mut bytes = sample().encode();
        bytes[0] = b'X';
        assert!(VaultFile::parse(&bytes).is_err());

        for version in [0u16, 2, 3, u16::MAX] {
            let mut bytes = sample().encode();
            bytes[8..10].copy_from_slice(&version.to_le_bytes());
            assert!(matches!(VaultFile::parse(&bytes), Err(Error::Corrupt(_))));
        }
    }

    #[test]
    fn weakened_kdf_settings_are_refused_before_derivation() {
        let mut bytes = sample().encode();
        bytes[10..14].copy_from_slice(&(19u32 * 1024).to_le_bytes());

        assert!(matches!(VaultFile::parse(&bytes), Err(Error::Corrupt(_))));
    }

    #[test]
    fn slot_tables_without_a_password_slot_or_with_duplicates_are_refused() {
        let mut no_password = sample();
        no_password.slots.remove(0);
        let mut twice = sample();
        twice.slots[1].kind = SlotKind::Password;

        assert!(VaultFile::parse(&no_password.encode()).is_err());
        assert!(VaultFile::parse(&twice.encode()).is_err());
    }

    #[test]
    fn trailing_or_missing_bytes_are_refused() {
        let mut long = sample().encode();
        long.push(0);
        let short = &sample().encode()[..100];

        assert!(VaultFile::parse(&long).is_err());
        assert!(VaultFile::parse(short).is_err());
    }

    #[test]
    fn slot_aad_changes_with_cost_kind_and_salt() {
        let base = slot_aad(KdfParams::DEFAULT, SlotKind::Password, &[1; SALT_LEN]);
        let cheaper = KdfParams {
            t: 2,
            ..KdfParams::DEFAULT
        };

        assert_ne!(base, slot_aad(cheaper, SlotKind::Password, &[1; SALT_LEN]));
        assert_ne!(
            base,
            slot_aad(KdfParams::DEFAULT, SlotKind::Recovery, &[1; SALT_LEN])
        );
        assert_ne!(
            base,
            slot_aad(KdfParams::DEFAULT, SlotKind::Password, &[2; SALT_LEN])
        );
    }

    proptest! {
        #[test]
        fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = VaultFile::parse(&bytes);
        }

        #[test]
        fn parse_never_panics_on_a_mutated_valid_file(index in any::<usize>(), byte in any::<u8>()) {
            let mut bytes = sample().encode();
            let index = index % bytes.len();
            bytes[index] = byte;
            let _ = VaultFile::parse(&bytes);
        }
    }
}
