//! Protobuf wire format at the byte level: splitting a message into fields
//! without a schema, and the encoders the walker needs to rebuild one.

use std::fmt;

pub const VARINT: u8 = 0;
pub const FIXED64: u8 = 1;
pub const LEN: u8 = 2;
pub const FIXED32: u8 = 5;

/// Why bytes are not a protobuf message the walker accepts
/// (spec/field-table.md, The walker).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Wire types 3 and 4 (groups).
    Group,
    /// Wire types 6 and 7.
    BadWireType(u8),
    /// A varint longer than 10 bytes, or one that overflows 64 bits.
    VarintTooLong,
    /// A length or fixed-width value running past its enclosing message.
    Truncated,
    /// Field number 0.
    FieldZero,
    /// A field number above 2^29 - 1.
    FieldNumberTooLarge,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Group => f.write_str("group wire type"),
            WireError::BadWireType(w) => write!(f, "wire type {w}"),
            WireError::VarintTooLong => f.write_str("varint longer than 10 bytes"),
            WireError::Truncated => f.write_str("length runs past its enclosing message"),
            WireError::FieldZero => f.write_str("field number 0"),
            WireError::FieldNumberTooLarge => f.write_str("field number too large"),
        }
    }
}

/// One field as it occurs in a message.
#[derive(Debug, Clone, Copy)]
pub struct Field<'a> {
    pub number: u32,
    pub wire: u8,
    /// The tag bytes exactly as received.
    pub tag: &'a [u8],
    /// The whole field: tag, length prefix if any, content.
    pub whole: &'a [u8],
    pub value: Value<'a>,
}

#[derive(Debug, Clone, Copy)]
pub enum Value<'a> {
    Varint(u64),
    Fixed64(&'a [u8]),
    Len(&'a [u8]),
    Fixed32(&'a [u8]),
}

/// Reads a varint at the start of `b`: its value and its length in bytes.
pub fn read_varint(b: &[u8]) -> Result<(u64, usize), WireError> {
    let mut value: u64 = 0;
    for i in 0..10 {
        let byte = *b.get(i).ok_or(WireError::Truncated)?;
        let bits = u64::from(byte & 0x7f);
        if i == 9 && bits > 1 {
            return Err(WireError::VarintTooLong);
        }
        value |= bits << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(WireError::VarintTooLong)
}

/// Splits one message's bytes into its fields, in order.
pub fn parse(bytes: &[u8]) -> Result<Vec<Field<'_>>, WireError> {
    let mut fields = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        let (key, n) = read_varint(&bytes[at..])?;
        at += n;
        let tag = &bytes[start..at];
        let wire = (key & 7) as u8;
        let number = key >> 3;
        if number == 0 {
            return Err(WireError::FieldZero);
        }
        if number > (1 << 29) - 1 {
            return Err(WireError::FieldNumberTooLarge);
        }
        let value = match wire {
            VARINT => {
                let (v, n) = read_varint(&bytes[at..])?;
                at += n;
                Value::Varint(v)
            }
            FIXED64 => Value::Fixed64(take(bytes, &mut at, 8)?),
            LEN => {
                let (len, n) = read_varint(&bytes[at..])?;
                at += n;
                let len = usize::try_from(len).map_err(|_| WireError::Truncated)?;
                Value::Len(take(bytes, &mut at, len)?)
            }
            FIXED32 => Value::Fixed32(take(bytes, &mut at, 4)?),
            3 | 4 => return Err(WireError::Group),
            w => return Err(WireError::BadWireType(w)),
        };
        fields.push(Field {
            number: number as u32,
            wire,
            tag,
            whole: &bytes[start..at],
            value,
        });
    }
    Ok(fields)
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], WireError> {
    let end = at.checked_add(n).ok_or(WireError::Truncated)?;
    let out = bytes.get(*at..end).ok_or(WireError::Truncated)?;
    *at = end;
    Ok(out)
}

/// Reads a packed list of varints.
pub fn parse_packed_varints(mut b: &[u8]) -> Result<Vec<u64>, WireError> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (v, n) = read_varint(b)?;
        out.push(v);
        b = &b[n..];
    }
    Ok(out)
}

pub fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn put_tag(out: &mut Vec<u8>, number: u32, wire: u8) {
    put_varint(out, (u64::from(number) << 3) | u64::from(wire));
}

/// A length-delimited field with a minimal tag and length.
pub fn put_len(out: &mut Vec<u8>, number: u32, content: &[u8]) {
    put_tag(out, number, LEN);
    put_varint(out, content.len() as u64);
    out.extend_from_slice(content);
}

/// A field re-encoded with its own wire type, minimal tag and varints.
pub fn put_field(out: &mut Vec<u8>, number: u32, value: &Value<'_>) {
    match value {
        Value::Varint(v) => {
            put_tag(out, number, VARINT);
            put_varint(out, *v);
        }
        Value::Fixed64(b) => {
            put_tag(out, number, FIXED64);
            out.extend_from_slice(b);
        }
        Value::Fixed32(b) => {
            put_tag(out, number, FIXED32);
            out.extend_from_slice(b);
        }
        Value::Len(b) => put_len(out, number, b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_limits() {
        assert_eq!(read_varint(&[0x00]), Ok((0, 1)));
        assert_eq!(read_varint(&[0x80, 0x01]), Ok((128, 2)));
        let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(read_varint(&max), Ok((u64::MAX, 10)));
        let overflow = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert_eq!(read_varint(&overflow), Err(WireError::VarintTooLong));
        let eleven = [0x80; 11];
        assert_eq!(read_varint(&eleven), Err(WireError::VarintTooLong));
        assert_eq!(read_varint(&[0x80]), Err(WireError::Truncated));
    }

    #[test]
    fn refuses_what_the_table_refuses() {
        assert_eq!(parse(&[0x0b]).unwrap_err(), WireError::Group); // field 1, start group
        assert_eq!(parse(&[0x0c]).unwrap_err(), WireError::Group); // field 1, end group
        assert_eq!(parse(&[0x0e]).unwrap_err(), WireError::BadWireType(6));
        assert_eq!(parse(&[0x0f]).unwrap_err(), WireError::BadWireType(7));
        assert_eq!(parse(&[0x00, 0x01]).unwrap_err(), WireError::FieldZero);
        assert_eq!(
            parse(&[0x0a, 0x05, 1, 2]).unwrap_err(),
            WireError::Truncated
        );
        assert_eq!(parse(&[0x0d, 1, 2, 3]).unwrap_err(), WireError::Truncated);
        assert_eq!(
            parse(&[0x09, 1, 2, 3, 4, 5, 6, 7]).unwrap_err(),
            WireError::Truncated
        );
        // a length that does not fit in usize arithmetic
        let huge = [
            0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ];
        assert_eq!(parse(&huge).unwrap_err(), WireError::Truncated);
    }

    #[test]
    fn keeps_exact_bytes() {
        // field 1 varint 1 with a non-minimal tag and value
        let b = [0x88, 0x00, 0x81, 0x00, 0x12, 0x01, 0x41];
        let f = parse(&b).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].tag, &[0x88, 0x00]);
        assert_eq!(f[0].whole, &b[..4]);
        assert!(matches!(f[0].value, Value::Varint(1)));
        assert!(matches!(f[1].value, Value::Len(&[0x41])));
    }
}
