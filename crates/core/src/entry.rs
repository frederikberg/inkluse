//! Sealing and opening entries (spec/format.md §5).

use crate::chain::EpochKey;
use crate::pad::{frame, unframe};
use crate::primitives::{
    Key, Label, LayerKeys, kdf2, open_layers, os_random, prf2, prf2_key, seal_layers, to_array,
};
use crate::record::{Body, HEADER_LEN, Header, Kind, Record};
use crate::{Error, h2};
use zeroize::Zeroizing;

/// `salt = KDF2(PRF2(K, Label("salt-key"), 64), ikm = r ‖ bound ‖ H2(p), Label("salt"), 32)`,
/// where `bound` is the zero-salt header of an entry or the associated data of
/// a redaction note.
pub(crate) fn derive_salt(k: &Key, r: &[u8; 32], bound: &[u8], p: &[u8]) -> [u8; 32] {
    let sk = prf2_key(k, &Label::new("salt-key"));
    // r and H2(p) never leave this function.
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + bound.len() + 128));
    ikm.extend_from_slice(r);
    ikm.extend_from_slice(bound);
    ikm.extend_from_slice(&h2(p));
    to_array(kdf2(&sk, &ikm, &Label::new("salt"), 32))
}

/// `k_a ‖ n_a ‖ k_b ‖ n_b = PRF2(K, Label("rec", salt), 88)`.
pub(crate) fn record_keys(k: &Key, salt: &[u8; 32]) -> LayerKeys {
    LayerKeys::from_derived(prf2(k, &Label::new("rec").field(salt), 88))
}

/// Seals `entry` (an encoded `Entry`) at `seq` of the key's epoch, with `r`
/// from the operating system.
pub fn seal_entry(ek: &EpochKey, seq: u32, entry: &[u8]) -> Result<Vec<u8>, Error> {
    seal_entry_with(ek, seq, entry, &os_random())
}

/// [`seal_entry`] with an explicit `r`, for test vectors.
pub fn seal_entry_with(
    ek: &EpochKey,
    seq: u32,
    entry: &[u8],
    r: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let mut header = Header {
        kind: Kind::Entry,
        tenant: ek.tenant,
        device: ek.device,
        generation: ek.generation,
        epoch: ek.epoch,
        seq,
        salt: [0; 32],
    };
    // Validates seq; the zero salt is header0.
    let header0 = header.to_bytes();
    Header::parse(&header0)?;
    let p = Zeroizing::new(frame(entry)?);
    header.salt = derive_salt(&ek.key, r, &header0, &p);
    let hb = header.to_bytes();
    let keys = record_keys(&ek.key, &header.salt);
    let mut out = Vec::with_capacity(HEADER_LEN + p.len() + 32);
    out.extend_from_slice(&hb);
    out.extend_from_slice(&seal_layers(&keys, &hb, &p));
    Ok(out)
}

/// Opens an entry and returns the encoded `Entry`. The record's position must
/// be the key's.
pub fn open_entry(ek: &EpochKey, record: &[u8]) -> Result<Vec<u8>, Error> {
    let rec = Record::parse(record)?;
    let h = rec.header;
    if h.kind != Kind::Entry {
        return Err(Error::Rule("not an entry"));
    }
    if (h.tenant, h.device, h.generation, h.epoch)
        != (ek.tenant, ek.device, ek.generation, ek.epoch)
    {
        return Err(Error::Rule("entry is not in this key's epoch"));
    }
    let Body::Entry { ciphertext } = rec.body else {
        unreachable!("kind entry has an entry body")
    };
    let keys = record_keys(&ek.key, &h.salt);
    let p = Zeroizing::new(open_layers(&keys, rec.header_bytes, ciphertext)?);
    Ok(unframe(&p)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainKey;
    use crate::primitives::weaken::{self, Weaken};

    fn ek() -> EpochKey {
        ChainKey::start(Key::from_bytes([7; 64])).epoch_key(&[1; 16], &[2; 16], 1)
    }

    #[test]
    fn round_trip() {
        let k = ek();
        let rec = seal_entry(&k, 1, b"an entry").unwrap();
        assert_eq!(rec.len(), 256 + 116);
        assert_eq!(open_entry(&k, &rec).unwrap(), b"an entry");
    }

    /// Every single flipped bit anywhere in a sealed entry makes it fail to
    /// open (or fail to parse).
    fn every_flip_fails(k: &EpochKey, rec: &[u8]) {
        for i in 0..rec.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = rec.to_vec();
                bad[i] ^= bit;
                assert!(
                    open_entry(k, &bad).is_err(),
                    "byte {i} bit {bit:#x} accepted"
                );
            }
        }
        assert!(open_entry(k, &rec[..rec.len() - 1]).is_err());
        let mut longer = rec.to_vec();
        longer.push(0);
        assert!(open_entry(k, &longer).is_err());
    }

    #[test]
    fn any_flipped_byte_fails() {
        let k = ek();
        every_flip_fails(&k, &seal_entry(&k, 3, b"payload").unwrap());
    }

    #[test]
    fn one_cipher_as_identity_still_protects() {
        let plain = b"a long recognisable plaintext that must not show up in the record";
        for w in [
            Weaken {
                chacha_identity: true,
                ..Default::default()
            },
            Weaken {
                aes_identity: true,
                ..Default::default()
            },
        ] {
            weaken::with(w, || {
                let k = ek();
                let rec = seal_entry(&k, 3, plain).unwrap();
                assert!(
                    !rec.windows(16).any(|w| plain.windows(16).any(|p| p == w)),
                    "plaintext visible with one layer removed"
                );
                assert_eq!(open_entry(&k, &rec).unwrap(), plain);
                every_flip_fails(&k, &rec);
            });
        }
    }

    #[test]
    fn one_hmac_constant_still_protects() {
        for w in [
            Weaken {
                hmac_sha512_constant: true,
                ..Default::default()
            },
            Weaken {
                hmac_sha3_512_constant: true,
                ..Default::default()
            },
        ] {
            weaken::with(w, || {
                let k = ek();
                let other =
                    ChainKey::start(Key::from_bytes([8; 64])).epoch_key(&[1; 16], &[2; 16], 1);
                let r = [5u8; 32];
                let a = seal_entry_with(&k, 3, b"payload", &r).unwrap();
                let b = seal_entry_with(&other, 3, b"payload", &r).unwrap();
                // Keys still depend on the epoch key: other key, other salt and ciphertext,
                // and neither key opens the other's record.
                assert_ne!(a[52..84], b[52..84]);
                assert_ne!(a[84..], b[84..]);
                assert!(open_entry(&other, &a).is_err());
                assert!(open_entry(&k, &b).is_err());
                every_flip_fails(&k, &a);
            });
        }
    }

    #[test]
    fn duplicated_memory_reuses_no_key() {
        // Two clones of one epoch key write at one position with the same r:
        // equal plaintexts give the identical record, different ones different
        // salts and therefore different keys and nonces.
        let k = ek();
        let clone = k.clone();
        let r = [1u8; 32];
        let a = seal_entry_with(&k, 5, b"first", &r).unwrap();
        let b = seal_entry_with(&clone, 5, b"second", &r).unwrap();
        let same = seal_entry_with(&clone, 5, b"first", &r).unwrap();
        assert_eq!(a, same);
        let (ha, hb) = (Header::parse(&a).unwrap(), Header::parse(&b).unwrap());
        assert_ne!(ha.salt, hb.salt);
        // Other positions with the same r and plaintext differ too.
        let c = seal_entry_with(&clone, 6, b"first", &r).unwrap();
        assert_ne!(ha.salt, Header::parse(&c).unwrap().salt);
    }

    #[test]
    fn position_mismatch_is_refused() {
        let k = ek();
        let rec = seal_entry(&k, 1, b"x").unwrap();
        let other_epoch =
            ChainKey::at(Key::from_bytes([7; 64]), 1).epoch_key(&[1; 16], &[2; 16], 1);
        assert!(open_entry(&other_epoch, &rec).is_err());
    }
}
