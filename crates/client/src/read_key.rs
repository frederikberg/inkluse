//! The read key (`inkluse-read-key-1`, spec/format.md §11.1).

use inkluse_core::directory::VerifiedDirectory;
use inkluse_core::keys::{OwnerAnchor, ReaderKey};
use inkluse_core::proto;
use inkluse_core::record::Pin;
use inkluse_core::text::{TextKind, decode};

use crate::error::{Error, Result};

pub struct ReadKey {
    pub owner_anchor: OwnerAnchor,
    /// The vault's base URL; empty for a folder vault.
    pub vault: String,
    pub keys: Vec<ReaderKey>,
    /// The directory pin at issue: the reader's floor.
    pub floor: Option<Pin>,
    pub issued_at_ms: i64,
}

impl ReadKey {
    pub fn from_text(text: &str) -> Result<Self> {
        let payload = decode(TextKind::ReadKey, text.trim())?;
        let b: proto::ReadKey =
            inkluse_core::decode_canonical(&payload, "read key is not canonical protobuf")?;
        let owner_anchor =
            b.owner_anchor.as_ref().try_into().map_err(|_| {
                Error::Format(inkluse_core::Error::Malformed("read key owner anchor"))
            })?;
        let keys = b
            .keys
            .iter()
            .map(|k| {
                let key = zeroize::Zeroizing::new(
                    <[u8; 64]>::try_from(k.reader_key.as_ref()).map_err(|_| {
                        Error::Format(inkluse_core::Error::Malformed("read key generation key"))
                    })?,
                );
                Ok(ReaderKey::from_bytes(k.generation, *key)?)
            })
            .collect::<Result<Vec<_>>>();
        for k in b.keys {
            inkluse_core::wipe(k.reader_key);
        }
        let keys = keys?;
        let floor = b
            .floor
            .as_ref()
            .map(|p| Pin::from_proto(Some(p)))
            .transpose()?;
        Ok(ReadKey {
            owner_anchor,
            vault: b.vault,
            keys,
            floor,
            issued_at_ms: b.issued_at_ms,
        })
    }

    /// Whether this read key holds the key of `directory`'s active
    /// generation: a read key issued before a rotation does not
    /// ([`Error::NoKeyForGeneration`]).
    pub fn check_current(&self, directory: &VerifiedDirectory) -> Result<()> {
        let active = directory.active_generation();
        if self.keys.iter().any(|k| k.generation() == active) {
            Ok(())
        } else {
            Err(Error::NoKeyForGeneration { generation: active })
        }
    }
}
