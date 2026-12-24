//! Record header, layouts, record hash and tombstone, clear records
//! (spec/format.md §4.1–§4.3, §6).

use crate::keys::{DeviceId, KeySet, TenantId};
use crate::pad::{MAX_PADDED, padded_len};
use crate::primitives::Label;
use crate::proto;
use crate::sig::{self, ED25519_LEN, Signer, TRIPLE_LEN};
use crate::{Error, decode_canonical, h2};

pub const HEADER_LEN: usize = 84;
pub const TOMBSTONE_LEN: usize = HEADER_LEN + 128;
pub const MAX_SEQ: u32 = 4095;
pub const MAX_MSG: usize = 64 * 1024;
/// Record bytes per epoch, `2^26` (§4.4).
pub const MAX_EPOCH_BYTES: u64 = 64 * 1024 * 1024;
/// Bytes an entry adds beyond its padded plaintext: header and two tags.
pub const ENTRY_OVERHEAD: usize = HEADER_LEN + 32;
const MAGIC: &[u8; 4] = b"IKL1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Open = 0,
    Entry = 1,
    Mark = 2,
    Seal = 3,
}

impl Kind {
    fn from_u8(v: u8) -> Result<Self, Error> {
        Ok(match v {
            0 => Kind::Open,
            1 => Kind::Entry,
            2 => Kind::Mark,
            3 => Kind::Seal,
            _ => return Err(Error::Malformed("unknown record kind")),
        })
    }

    pub fn is_clear(self) -> bool {
        self != Kind::Entry
    }

    pub fn is_checkpoint(self) -> bool {
        matches!(self, Kind::Mark | Kind::Seal)
    }

    fn signature_len(self) -> usize {
        if self == Kind::Seal {
            TRIPLE_LEN
        } else {
            ED25519_LEN
        }
    }
}

/// A record position inside one device's stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    pub generation: u32,
    pub epoch: u32,
    pub seq: u32,
}

/// The 84-byte record header (§4.1). Suite and flags are always 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub tenant: TenantId,
    pub device: DeviceId,
    pub generation: u32,
    pub epoch: u32,
    pub seq: u32,
    pub salt: [u8; 32],
}

impl Header {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(MAGIC);
        b[4] = self.kind as u8;
        // b[5] suite 0, b[6..8] flags 0
        b[8..24].copy_from_slice(&self.tenant);
        b[24..40].copy_from_slice(&self.device);
        b[40..44].copy_from_slice(&self.generation.to_be_bytes());
        b[44..48].copy_from_slice(&self.epoch.to_be_bytes());
        b[48..52].copy_from_slice(&self.seq.to_be_bytes());
        b[52..84].copy_from_slice(&self.salt);
        b
    }

    /// Parses the first 84 bytes and applies every header rule except the
    /// stream's tenant, which only the caller knows.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        let b: &[u8; HEADER_LEN] = b
            .get(..HEADER_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(Error::Malformed("record shorter than its header"))?;
        if &b[0..4] != MAGIC {
            return Err(Error::Malformed("bad magic"));
        }
        let kind = Kind::from_u8(b[4])?;
        if b[5] != 0 {
            return Err(Error::Malformed("unknown suite"));
        }
        if b[6..8] != [0, 0] {
            return Err(Error::Malformed("unknown flags"));
        }
        let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().expect("4 bytes"));
        let h = Header {
            kind,
            tenant: b[8..24].try_into().expect("16 bytes"),
            device: b[24..40].try_into().expect("16 bytes"),
            generation: u32_at(40),
            epoch: u32_at(44),
            seq: u32_at(48),
            salt: b[52..84].try_into().expect("32 bytes"),
        };
        if h.generation == 0 {
            return Err(Error::Malformed("generation 0"));
        }
        if h.seq > MAX_SEQ {
            return Err(Error::Malformed("seq above 4095"));
        }
        if kind.is_clear() && h.salt != [0u8; 32] {
            return Err(Error::Malformed("non-zero salt on a clear record"));
        }
        if (kind == Kind::Open) != (h.seq == 0) {
            return Err(Error::Malformed("an open is exactly the record at seq 0"));
        }
        Ok(h)
    }

    pub fn position(&self) -> Position {
        Position {
            generation: self.generation,
            epoch: self.epoch,
            seq: self.seq,
        }
    }
}

/// `rh = H2(Label("record", header, H2(body)))` from its two parts.
pub fn record_hash(header: &[u8; HEADER_LEN], body_hash: &[u8; 128]) -> [u8; 128] {
    h2(Label::new("record")
        .field(header)
        .field(body_hash)
        .as_bytes())
}

/// `rh` of a full record.
pub fn rh(record: &[u8]) -> Result<[u8; 128], Error> {
    let header: &[u8; HEADER_LEN] = record
        .get(..HEADER_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Malformed("record shorter than its header"))?;
    Ok(record_hash(header, &h2(&record[HEADER_LEN..])))
}

/// `tombstone = header ‖ H2(body)`, 212 bytes; stands in for a redacted entry.
/// Built only through [`Tombstone::of`] and [`Tombstone::from_parts`], so its
/// header always parses and is an entry's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tombstone {
    header: [u8; HEADER_LEN],
    body_hash: [u8; 128],
}

impl Tombstone {
    pub fn of(record: &[u8]) -> Result<Self, Error> {
        let parsed = Record::parse(record)?;
        if parsed.header.kind != Kind::Entry {
            return Err(Error::Rule("only entries can be tombstones"));
        }
        Ok(Tombstone {
            header: record[..HEADER_LEN].try_into().expect("84 bytes"),
            body_hash: h2(&record[HEADER_LEN..]),
        })
    }

    pub fn from_parts(header: &[u8], body_hash: &[u8]) -> Result<Self, Error> {
        let h = Header::parse(header)?;
        if header.len() != HEADER_LEN {
            return Err(Error::Malformed("tombstone header is not 84 bytes"));
        }
        if h.kind != Kind::Entry {
            return Err(Error::Rule("only entries can be tombstones"));
        }
        Ok(Tombstone {
            header: header.try_into().expect("84 bytes"),
            body_hash: body_hash
                .try_into()
                .map_err(|_| Error::Malformed("tombstone body hash is not 128 bytes"))?,
        })
    }

    pub fn to_bytes(&self) -> [u8; TOMBSTONE_LEN] {
        let mut b = [0u8; TOMBSTONE_LEN];
        b[..HEADER_LEN].copy_from_slice(&self.header);
        b[HEADER_LEN..].copy_from_slice(&self.body_hash);
        b
    }

    pub fn rh(&self) -> [u8; 128] {
        record_hash(&self.header, &self.body_hash)
    }

    pub fn header(&self) -> &[u8; HEADER_LEN] {
        &self.header
    }

    pub fn body_hash(&self) -> &[u8; 128] {
        &self.body_hash
    }

    pub fn parsed_header(&self) -> Header {
        Header::parse(&self.header).expect("checked at construction")
    }
}

/// A record split by its layout (§4.2). Clear messages are kept as received.
#[derive(Clone, Debug)]
pub struct Record<'a> {
    pub header: Header,
    pub header_bytes: &'a [u8; HEADER_LEN],
    pub body: Body<'a>,
}

#[derive(Clone, Debug)]
pub enum Body<'a> {
    Entry { ciphertext: &'a [u8] },
    Clear { msg: &'a [u8], signatures: &'a [u8] },
}

impl<'a> Record<'a> {
    pub fn parse(record: &'a [u8]) -> Result<Self, Error> {
        let header = Header::parse(record)?;
        let header_bytes: &[u8; HEADER_LEN] = record[..HEADER_LEN].try_into().expect("84 bytes");
        let rest = &record[HEADER_LEN..];
        let body = if header.kind == Kind::Entry {
            let p_len = rest
                .len()
                .checked_sub(32)
                .ok_or(Error::Malformed("entry shorter than its tags"))?;
            if p_len > MAX_PADDED || padded_len(p_len as u64) != p_len as u64 {
                return Err(Error::Malformed("entry ciphertext is not a padded length"));
            }
            Body::Entry { ciphertext: rest }
        } else {
            let len_bytes: [u8; 4] = rest
                .get(..4)
                .and_then(|s| s.try_into().ok())
                .ok_or(Error::Malformed("clear record without a message length"))?;
            let len = u32::from_be_bytes(len_bytes) as usize;
            if len > MAX_MSG {
                return Err(Error::Malformed("clear message above 64 KiB"));
            }
            let want = 4 + len + header.kind.signature_len();
            if rest.len() != want {
                return Err(Error::Malformed(
                    "clear record length does not match its layout",
                ));
            }
            Body::Clear {
                msg: &rest[4..4 + len],
                signatures: &rest[4 + len..],
            }
        };
        Ok(Record {
            header,
            header_bytes,
            body,
        })
    }

    /// The clear message decoded as `Open`.
    pub fn open_msg(&self) -> Result<OpenMsg, Error> {
        match (&self.body, self.header.kind) {
            (Body::Clear { msg, .. }, Kind::Open) => OpenMsg::decode(msg),
            _ => Err(Error::Rule("not an open")),
        }
    }

    /// The clear message decoded as `Checkpoint`.
    pub fn checkpoint_msg(&self) -> Result<CheckpointMsg, Error> {
        match (&self.body, self.header.kind.is_checkpoint()) {
            (Body::Clear { msg, .. }, true) => CheckpointMsg::decode(msg),
            _ => Err(Error::Rule("not a checkpoint")),
        }
    }

    /// Verifies a clear record's signatures under the device's keys: Ed25519
    /// for open and mark, all three for a seal; `ed25519_only` checks only
    /// the Ed25519 part of a seal (what the vault checks, §10.2).
    pub fn verify_signatures(&self, keys: &KeySet, ed25519_only: bool) -> Result<(), Error> {
        let Body::Clear { msg, signatures } = &self.body else {
            return Err(Error::Rule("entries carry no signature"));
        };
        let m = signature_input(self.header_bytes, msg);
        if self.header.kind == Kind::Seal && !ed25519_only {
            sig::verify_triple(keys, m.as_bytes(), signatures)
        } else {
            sig::verify_ed25519(&keys.ed25519, m.as_bytes(), &signatures[..ED25519_LEN])
        }
    }
}

/// `m = Label("record-sig", header, msg)`.
pub fn signature_input(header: &[u8; HEADER_LEN], msg: &[u8]) -> Label {
    Label::new("record-sig").field(header).field(msg)
}

/// `header ‖ u32(len(msg)) ‖ msg ‖ signatures`, signed by the device.
pub fn build_clear(
    header: &Header,
    msg: &[u8],
    signer: &Signer,
    deterministic: bool,
) -> Result<Vec<u8>, Error> {
    if !header.kind.is_clear() {
        return Err(Error::Rule("not a clear kind"));
    }
    if msg.len() > MAX_MSG {
        return Err(Error::Malformed("clear message above 64 KiB"));
    }
    if header.salt != [0u8; 32] {
        return Err(Error::Malformed("non-zero salt on a clear record"));
    }
    let hb = header.to_bytes();
    let m = signature_input(&hb, msg);
    let signatures = match header.kind {
        Kind::Seal if deterministic => signer.sign_triple_deterministic(m.as_bytes()),
        Kind::Seal => signer.sign_triple(m.as_bytes()),
        _ => signer.sign_ed25519(m.as_bytes()).to_vec(),
    };
    let mut out = Vec::with_capacity(HEADER_LEN + 4 + msg.len() + signatures.len());
    out.extend_from_slice(&hb);
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out.extend_from_slice(&signatures);
    Ok(out)
}

/// A directory pin with its hash checked for length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pin {
    pub version: u64,
    pub body_hash: [u8; 128],
}

impl Pin {
    pub fn from_proto(p: Option<&proto::DirectoryPin>) -> Result<Self, Error> {
        let p = p.ok_or(Error::Malformed("missing directory pin"))?;
        Ok(Pin {
            version: p.version,
            body_hash: hash128(&p.body_hash, "directory pin hash is not 128 bytes")?,
        })
    }

    pub fn to_proto(&self) -> proto::DirectoryPin {
        proto::DirectoryPin {
            version: self.version,
            body_hash: self.body_hash.to_vec().into(),
        }
    }
}

pub(crate) fn hash128(b: &[u8], what: &'static str) -> Result<[u8; 128], Error> {
    b.try_into().map_err(|_| Error::Malformed(what))
}

/// The fields of an `Open` the format's rules use.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenMsg {
    pub wall_time_ms: i64,
    pub directory: Pin,
    pub u_prev: [u8; 128],
    pub raw: proto::Open,
}

impl OpenMsg {
    pub fn decode(msg: &[u8]) -> Result<Self, Error> {
        let raw: proto::Open = decode_canonical(msg, "open message is not canonical protobuf")?;
        Ok(OpenMsg {
            wall_time_ms: raw.wall_time_ms,
            directory: Pin::from_proto(raw.directory.as_ref())?,
            u_prev: hash128(&raw.u_prev, "open u_prev is not 128 bytes")?,
            raw,
        })
    }
}

/// The fields of a `Checkpoint` the format's rules use.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckpointMsg {
    pub wall_time_ms: i64,
    pub directory: Pin,
    pub t_prev: [u8; 128],
    pub u_prev: [u8; 128],
    pub is_final: bool,
    pub raw: proto::Checkpoint,
}

impl CheckpointMsg {
    pub fn decode(msg: &[u8]) -> Result<Self, Error> {
        let raw: proto::Checkpoint =
            decode_canonical(msg, "checkpoint message is not canonical protobuf")?;
        Ok(CheckpointMsg {
            wall_time_ms: raw.wall_time_ms,
            directory: Pin::from_proto(raw.directory.as_ref())?,
            t_prev: hash128(&raw.t_prev, "checkpoint t_prev is not 128 bytes")?,
            u_prev: hash128(&raw.u_prev, "checkpoint u_prev is not 128 bytes")?,
            is_final: raw.r#final,
            raw,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(kind: Kind, seq: u32) -> Header {
        Header {
            kind,
            tenant: [1; 16],
            device: [2; 16],
            generation: 1,
            epoch: 0,
            seq,
            salt: [0; 32],
        }
    }

    #[test]
    fn header_round_trip_and_refusals() {
        let h = header(Kind::Mark, 7);
        let b = h.to_bytes();
        assert_eq!(Header::parse(&b).unwrap(), h);
        for (i, v) in [(0, b'J'), (4, 4), (5, 1), (6, 1), (7, 1)] {
            let mut bad = b;
            bad[i] = v;
            assert!(Header::parse(&bad).is_err(), "byte {i}");
        }
        let mut bad = b;
        bad[60] = 1; // salt on a clear record
        assert!(Header::parse(&bad).is_err());
        let mut bad = header(Kind::Entry, 4096).to_bytes();
        assert!(Header::parse(&bad).is_err());
        bad = header(Kind::Entry, 0).to_bytes();
        assert!(Header::parse(&bad).is_err(), "seq 0 is the open");
        bad = header(Kind::Open, 1).to_bytes();
        assert!(Header::parse(&bad).is_err(), "an open only at seq 0");
        let mut g0 = header(Kind::Open, 0);
        g0.generation = 0;
        assert!(Header::parse(&g0.to_bytes()).is_err());
    }

    #[test]
    fn tombstone_rh_equals_record_rh() {
        let mut rec = header(Kind::Entry, 1).to_bytes().to_vec();
        rec.extend_from_slice(&[9u8; 256 + 32]);
        let t = Tombstone::of(&rec).unwrap();
        assert_eq!(t.rh(), rh(&rec).unwrap());
        assert_eq!(t.to_bytes().len(), 212);
        let back = Tombstone::from_parts(&t.header, &t.body_hash).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn entry_length_must_be_padded() {
        let mut rec = header(Kind::Entry, 1).to_bytes().to_vec();
        rec.extend_from_slice(&[9u8; 300 + 32]);
        assert!(Record::parse(&rec).is_err());
    }
}
