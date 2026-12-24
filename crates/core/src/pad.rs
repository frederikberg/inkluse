//! Length padding (spec/format.md §2.5) and the length-prefixed plaintext of
//! entries and redaction notes (§5.1, §8).

use crate::Error;

/// The padded length of `l` bytes. Every length the format pads is bounded
/// first (an entry by `2^24`, a blob by `2^40`).
///
/// # Panics
///
/// If the padded length does not fit in a `u64` (`l` above `2^64 − 2^57`).
pub fn padded_len(l: u64) -> u64 {
    match l {
        0..=256 => 256,
        257..=1024 => 1024,
        1025..=4096 => 4096,
        _ => padme(l),
    }
}

fn padme(l: u64) -> u64 {
    let e = 63 - u64::from(l.leading_zeros());
    let s = (63 - u64::from(e.leading_zeros())) + 1;
    let mask = (1u64 << (e - s)) - 1;
    l.checked_add(mask).expect("padded length fits in a u64") & !mask
}

/// The largest padded plaintext of an entry, `2^24` bytes.
pub const MAX_PADDED: usize = 1 << 24;

/// `p = u32(len(m)) ‖ m ‖ zero bytes`, `len(p) = padded_len(4 + len(m))`.
pub fn frame(m: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u32::try_from(m.len()).map_err(|_| Error::Malformed("plaintext too long"))?;
    let total = usize::try_from(padded_len(4 + u64::from(len)))
        .map_err(|_| Error::Malformed("plaintext too long"))?;
    if total > MAX_PADDED {
        return Err(Error::Malformed("padded plaintext above 16 MiB"));
    }
    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(m);
    p.resize(total, 0);
    Ok(p)
}

/// Reverses [`frame`]: the length must be the padded length of the prefix and
/// every padding byte zero.
pub fn unframe(p: &[u8]) -> Result<&[u8], Error> {
    if p.len() < 4 {
        return Err(Error::Malformed("padded plaintext shorter than its prefix"));
    }
    let len = u32::from_be_bytes(p[..4].try_into().expect("4 bytes")) as usize;
    if len > p.len() - 4 {
        return Err(Error::Malformed("length prefix beyond the plaintext"));
    }
    if padded_len(4 + len as u64) != p.len() as u64 {
        return Err(Error::Malformed("plaintext not padded to its bucket"));
    }
    let (m, padding) = p[4..].split_at(len);
    if padding.iter().any(|&b| b != 0) {
        return Err(Error::Malformed("non-zero padding"));
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_examples() {
        assert_eq!(padded_len(0), 256);
        assert_eq!(padded_len(256), 256);
        assert_eq!(padded_len(257), 1024);
        assert_eq!(padded_len(300), 1024);
        assert_eq!(padded_len(4096), 4096);
        assert_eq!(padded_len(4097), 4352);
        assert_eq!(padded_len(5000), 5120);
        assert_eq!(padded_len(1 << 20), 1 << 20);
        assert_eq!(padded_len((1 << 20) + 1), 1_081_344);
    }

    #[test]
    fn padme_never_shrinks_and_is_idempotent() {
        let mut l = 4097u64;
        while l < 1 << 34 {
            let p = padded_len(l);
            assert!(p >= l);
            assert_eq!(padded_len(p), p, "{l}");
            l = l * 3 / 2 + 7;
        }
    }

    #[test]
    fn frame_round_trip_and_refusals() {
        let p = frame(b"hello").unwrap();
        assert_eq!(p.len(), 256);
        assert_eq!(unframe(&p).unwrap(), b"hello");
        let mut bad = p.clone();
        bad[200] = 1;
        assert!(unframe(&bad).is_err());
        let mut bad = p.clone();
        bad[3] = 253; // a prefix whose bucket is 1024, not 256
        assert!(unframe(&bad).is_err());
        let mut long = p.clone();
        long.resize(1024, 0);
        assert!(unframe(&long).is_err(), "padded beyond its bucket");
        assert!(frame(&vec![0u8; MAX_PADDED]).is_err());
    }
}
