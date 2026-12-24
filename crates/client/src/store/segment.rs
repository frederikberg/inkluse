//! Segment frames (spec/api/folder-vault.md, Segments), shared by the
//! folder vault and the writer's outbox.

use inkluse_core::record::{HEADER_LEN, TOMBSTONE_LEN, Tombstone};

use super::Served;
use crate::error::{Error, Result};

const RECORD: u8 = 1;
const TOMBSTONE: u8 = 2;

pub(crate) fn encode(item: &Served, out: &mut Vec<u8>) {
    let (kind, data): (u8, &[u8]) = match item {
        Served::Record(r) => (RECORD, r),
        Served::Tombstone(t) => {
            out.push(TOMBSTONE);
            out.extend_from_slice(&(TOMBSTONE_LEN as u32).to_be_bytes());
            out.extend_from_slice(&t.to_bytes());
            return;
        }
    };
    out.push(kind);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// The frames of a segment file. A frame cut short at the end is an append
/// in progress and ignored; its offset is returned as the length that counts.
pub(crate) fn decode(bytes: &[u8], what: &str) -> Result<(Vec<Served>, usize)> {
    let mut items = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        if bytes.len() - at < 5 {
            break;
        }
        let kind = bytes[at];
        let len = u32::from_be_bytes(bytes[at + 1..at + 5].try_into().expect("4 bytes")) as usize;
        if kind != RECORD && kind != TOMBSTONE {
            return Err(Error::Protocol(format!(
                "{what}: unknown frame type {kind}"
            )));
        }
        let Some(data) = bytes.get(at + 5..at + 5 + len) else {
            break;
        };
        items.push(match kind {
            RECORD => Served::Record(data.to_vec()),
            _ => {
                if len != TOMBSTONE_LEN {
                    return Err(Error::Protocol(format!(
                        "{what}: tombstone frame of {len} bytes"
                    )));
                }
                Served::Tombstone(Tombstone::from_parts(
                    &data[..HEADER_LEN],
                    &data[HEADER_LEN..],
                )?)
            }
        });
        at += 5 + len;
    }
    Ok((items, at))
}
