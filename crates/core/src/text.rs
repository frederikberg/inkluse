//! Text forms, strict base64url and hex (spec/format.md §1, §11).

use zeroize::Zeroizing;

use crate::Error;
use crate::primitives::{Label, h2t};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding (RFC 4648 §5).
pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let v = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..chunk.len() + 1 {
            out.push(B64[(v >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// Strict base64url: no padding, nothing outside the alphabet, zero unused
/// bits, so each byte string has exactly one text.
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, Error> {
    let bad = Error::Malformed("not canonical base64url");
    if s.len() % 4 == 1 {
        return Err(bad);
    }
    // Both buffers may hold a secret's bits; they are wiped on every path.
    let mut vals = Zeroizing::new(Vec::with_capacity(s.len()));
    for c in s.bytes() {
        vals.push(B64.iter().position(|&a| a == c).ok_or(bad.clone())? as u32);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 3 / 4));
    for chunk in vals.chunks(4) {
        let mut v = 0u32;
        for (i, x) in chunk.iter().enumerate() {
            v |= x << (18 - 6 * i);
        }
        let n = chunk.len() - 1; // bytes in this chunk
        let unused = v & ((1 << (24 - 8 * n)) - 1);
        if unused != 0 {
            return Err(bad);
        }
        for i in 0..n {
            out.push((v >> (16 - 8 * i)) as u8);
        }
    }
    Ok(std::mem::take(&mut *out))
}

/// Lowercase hex.
pub fn hex_encode(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 15) as usize] as char);
    }
    out
}

/// Lowercase hex only; uppercase is refused.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, Error> {
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::Malformed("not lowercase hex")),
    };
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err(Error::Malformed("odd hex length"));
    }
    b.chunks(2)
        .map(|p| Ok(nib(p[0])? << 4 | nib(p[1])?))
        .collect()
}

/// The objects that have a text form, with their prefix and payload length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextKind {
    ArchiveKey,
    ReadKey,
    SignalBackupKey,
    OwnerAnchor,
}

impl TextKind {
    pub fn prefix(self) -> &'static str {
        match self {
            TextKind::ArchiveKey => "inkluse-archive-key-1",
            TextKind::ReadKey => "inkluse-read-key-1",
            TextKind::SignalBackupKey => "inkluse-signal-backup-key-1",
            TextKind::OwnerAnchor => "inkluse-anchor-1",
        }
    }

    /// The fixed payload length, if the kind has one.
    pub fn payload_len(self) -> Option<usize> {
        match self {
            TextKind::ArchiveKey | TextKind::OwnerAnchor => Some(64),
            TextKind::SignalBackupKey => Some(32),
            TextKind::ReadKey => None,
        }
    }
}

fn check(prefix: &str, payload: &[u8]) -> [u8; 4] {
    h2t(Label::new("text-check")
        .field(prefix.as_bytes())
        .field(payload)
        .as_bytes())
}

/// `<prefix>.<base64url(payload)>.<base64url(check)>`.
pub fn encode(kind: TextKind, payload: &[u8]) -> Result<String, Error> {
    if kind.payload_len().is_some_and(|n| n != payload.len()) {
        return Err(Error::Malformed("payload of the wrong length"));
    }
    let prefix = kind.prefix();
    Ok(format!(
        "{prefix}.{}.{}",
        b64url_encode(payload),
        b64url_encode(&check(prefix, payload))
    ))
}

/// Decodes the text form of `kind`: refuses a wrong prefix, a wrong check and
/// a payload of the wrong length. The payload may be a secret (archive key,
/// read key, Signal key) and is wiped when dropped.
pub fn decode(kind: TextKind, s: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut parts = s.split('.');
    let (Some(prefix), Some(payload), Some(chk), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Malformed("text form is not prefix.payload.check"));
    };
    if prefix != kind.prefix() {
        return Err(Error::Malformed("wrong text form prefix"));
    }
    let payload = Zeroizing::new(b64url_decode(payload)?);
    if b64url_decode(chk)? != check(prefix, &payload) {
        return Err(Error::Malformed("wrong text form check"));
    }
    if kind.payload_len().is_some_and(|n| n != payload.len()) {
        return Err(Error::Malformed("payload of the wrong length"));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_round_trip_and_strictness() {
        for n in 0..10 {
            let d: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(b64url_decode(&b64url_encode(&d)).unwrap(), d);
        }
        assert_eq!(b64url_encode(b"\xfb\xff"), "-_8");
        assert!(b64url_decode("-_8=").is_err(), "padding");
        assert!(b64url_decode("-_9").is_err(), "unused bits");
        assert!(b64url_decode("+/8").is_err(), "standard alphabet");
        assert!(b64url_decode("A").is_err());
    }

    #[test]
    fn hex_is_lowercase_only() {
        assert_eq!(hex_decode("00ff").unwrap(), [0, 255]);
        assert!(hex_decode("00FF").is_err());
        assert_eq!(hex_encode(&[0xab]), "ab");
    }

    #[test]
    fn text_forms() {
        let t = encode(TextKind::OwnerAnchor, &[7; 64]).unwrap();
        assert_eq!(*decode(TextKind::OwnerAnchor, &t).unwrap(), [7; 64]);
        assert!(decode(TextKind::ArchiveKey, &t).is_err());
        let mut chars: Vec<char> = t.chars().collect();
        let i = chars.len() - 1;
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        assert!(decode(TextKind::OwnerAnchor, &chars.iter().collect::<String>()).is_err());
        assert!(encode(TextKind::SignalBackupKey, &[0; 64]).is_err());
    }
}
