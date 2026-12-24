//! The little of protobuf's wire format this crate reads itself: varints,
//! length prefixes, and the fields of the small messages around `main`.

use std::io::{self, Read};

/// A varint at the start of `b`, and its length. `None` when `b` ends first
/// or it runs past ten bytes.
pub(crate) fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &byte) in b.iter().enumerate().take(10) {
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// The next length prefix of a varint-delimited stream: `Ok(None)` at a
/// clean end, `Err(InvalidData)` for an end inside the varint or a varint
/// past ten bytes.
pub(crate) fn read_len(r: &mut impl Read) -> io::Result<Option<u64>> {
    let mut v = 0u64;
    for i in 0..10 {
        let mut byte = [0u8];
        if r.read(&mut byte)? == 0 {
            return if i == 0 {
                Ok(None)
            } else {
                Err(io::ErrorKind::InvalidData.into())
            };
        }
        v |= u64::from(byte[0] & 0x7f) << (7 * i);
        if byte[0] & 0x80 == 0 {
            return Ok(Some(v));
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// One field's value, as far as this crate reads it.
pub(crate) enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Other,
}

/// The fields of one message: `(number, value)`. `None` when the bytes break
/// a wire rule.
pub(crate) fn fields(mut b: &[u8]) -> Option<Vec<(u64, Value<'_>)>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (tag, n) = varint(b)?;
        b = &b[n..];
        let number = tag >> 3;
        if number == 0 {
            return None;
        }
        let value = match tag & 7 {
            0 => {
                let (v, n) = varint(b)?;
                b = &b[n..];
                Value::Varint(v)
            }
            1 => {
                b = b.get(8..)?;
                Value::Other
            }
            2 => {
                let (len, n) = varint(b)?;
                let end = n.checked_add(usize::try_from(len).ok()?)?;
                let v = b.get(n..end)?;
                b = &b[end..];
                Value::Bytes(v)
            }
            5 => {
                b = b.get(4..)?;
                Value::Other
            }
            _ => return None,
        };
        out.push((number, value));
    }
    Some(out)
}
