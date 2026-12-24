//! Ed25519, SLH-DSA and the triple signature (spec/format.md §2.6, §3.3, §3.5).

use std::sync::{Arc, OnceLock};

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fips205::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use fips205::{slh_dsa_sha2_192s as sha2s, slh_dsa_shake_192s as shakes};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::keys::KeySet;
use crate::primitives::os_random;

pub const ED25519_LEN: usize = 64;
pub const SLH_LEN: usize = 16_224;
pub const TRIPLE_LEN: usize = ED25519_LEN + 2 * SLH_LEN;
const _: () = assert!(sha2s::SIG_LEN == SLH_LEN && shakes::SIG_LEN == SLH_LEN);
const _: () = assert!(sha2s::SK_LEN == shakes::SK_LEN && sha2s::PK_LEN == shakes::PK_LEN);

/// Length of the secret form of a [`Signer`]: Ed25519 seed ‖ two SLH-DSA
/// private keys (FIPS 205 `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`).
pub const SIGNER_SECRET_LEN: usize = 32 + 2 * sha2s::SK_LEN;

/// One signer's three private keys: the owner's (derived) or a device's
/// (generated).
///
/// A signer read from its secret form holds the two SLH-DSA private keys as
/// bytes: making them checks each against its public root, which recomputes
/// the top tree of the key (seconds on a phone), so it happens once, on the
/// first triple signature or [`Signer::check`], and clones share the result.
/// Ed25519 signatures and [`Signer::key_set`] never need it.
#[derive(Clone)]
pub struct Signer {
    ed: SigningKey,
    slh: Arc<Slh>,
}

struct Slh {
    /// The SHA2 key's FIPS 205 bytes, then the SHAKE key's.
    secret: Zeroizing<[u8; 2 * sha2s::SK_LEN]>,
    /// `None` when a key does not match its public root.
    keys: OnceLock<Option<(sha2s::PrivateKey, shakes::PrivateKey)>>,
}

impl Slh {
    fn keys(&self) -> Option<&(sha2s::PrivateKey, shakes::PrivateKey)> {
        self.keys
            .get_or_init(|| {
                let (a, b) = self.secret.split_at(sha2s::SK_LEN);
                let sha2 = sha2s::PrivateKey::try_from_bytes(a.try_into().expect("SK_LEN"));
                let shake = shakes::PrivateKey::try_from_bytes(b.try_into().expect("SK_LEN"));
                sha2.ok().zip(shake.ok())
            })
            .as_ref()
    }

    /// `PK.seed ‖ PK.root` of the key at `offset`: the last half of its
    /// secret form.
    fn public(&self, offset: usize) -> [u8; sha2s::PK_LEN] {
        self.secret[offset + sha2s::SK_LEN - sha2s::PK_LEN..offset + sha2s::SK_LEN]
            .try_into()
            .expect("PK_LEN")
    }
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer(..)")
    }
}

impl Signer {
    /// Keys from seeds: the 32-byte RFC 8032 private key, and per SLH-DSA
    /// scheme `[SK.seed, SK.prf, PK.seed]` to FIPS 205 Algorithm 18.
    pub fn from_seeds(ed_seed: &[u8; 32], sha2: &[[u8; 24]; 3], shake: &[[u8; 24]; 3]) -> Self {
        let (_, sha2) = sha2s::KG::keygen_from_seed(&sha2[0], &sha2[1], &sha2[2]);
        let (_, shake) = shakes::KG::keygen_from_seed(&shake[0], &shake[1], &shake[2]);
        let mut secret = Zeroizing::new([0u8; 2 * sha2s::SK_LEN]);
        let (a, b) = secret.split_at_mut(sha2s::SK_LEN);
        a.copy_from_slice(Zeroizing::new(sha2.clone().into_bytes()).as_slice());
        b.copy_from_slice(Zeroizing::new(shake.clone().into_bytes()).as_slice());
        Signer {
            ed: SigningKey::from_bytes(ed_seed),
            slh: Arc::new(Slh {
                secret,
                keys: OnceLock::from(Some((sha2, shake))),
            }),
        }
    }

    /// A device's keys, from the operating system (§3.5).
    pub fn generate() -> Self {
        let mut ed: [u8; 32] = os_random();
        let mut sha2: [[u8; 24]; 3] = [os_random(), os_random(), os_random()];
        let mut shake: [[u8; 24]; 3] = [os_random(), os_random(), os_random()];
        let s = Self::from_seeds(&ed, &sha2, &shake);
        ed.zeroize();
        sha2.zeroize();
        shake.zeroize();
        s
    }

    /// The secret form a device keeps in its state directory.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SIGNER_SECRET_LEN));
        out.extend_from_slice(&self.ed.to_bytes());
        out.extend_from_slice(self.slh.secret.as_slice());
        out
    }

    /// Reads the secret form. The SLH-DSA keys are checked against their
    /// public roots when first used; [`Signer::check`] does it at once.
    pub fn from_secret_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() != SIGNER_SECRET_LEN {
            return Err(Error::Malformed("signer secret: wrong length"));
        }
        let ed: Zeroizing<[u8; 32]> = Zeroizing::new(b[..32].try_into().expect("32 bytes"));
        let mut secret = Zeroizing::new([0u8; 2 * sha2s::SK_LEN]);
        secret.copy_from_slice(&b[32..]);
        Ok(Signer {
            ed: SigningKey::from_bytes(&ed),
            slh: Arc::new(Slh {
                secret,
                keys: OnceLock::new(),
            }),
        })
    }

    /// Makes the SLH-DSA keys if no signature has, and refuses a secret
    /// whose private halves do not match their public roots. A triple
    /// signature with such a secret panics; a caller that cannot rule out a
    /// damaged secret calls this first, on any thread.
    pub fn check(&self) -> Result<(), Error> {
        self.slh.keys().map(|_| ()).ok_or(Error::Malformed(
            "signer secret: an SLH-DSA key does not match its public root",
        ))
    }

    pub fn key_set(&self) -> KeySet {
        KeySet {
            ed25519: self.ed.verifying_key().to_bytes(),
            slh_dsa_sha2_192s: self.slh.public(0),
            slh_dsa_shake_192s: self.slh.public(sha2s::SK_LEN),
        }
    }

    pub fn sign_ed25519(&self, msg: &[u8]) -> [u8; ED25519_LEN] {
        use ed25519_dalek::Signer as _;
        self.ed.sign(msg).to_bytes()
    }

    /// `sig_ed25519 ‖ sig_slh_sha2 ‖ sig_slh_shake`, SLH-DSA hedged with
    /// operating-system randomness.
    pub fn sign_triple(&self, msg: &[u8]) -> Vec<u8> {
        self.triple(msg, true)
    }

    /// The deterministic variant (`opt_rand = PK.seed`), for test vectors.
    pub fn sign_triple_deterministic(&self, msg: &[u8]) -> Vec<u8> {
        self.triple(msg, false)
    }

    fn triple(&self, msg: &[u8], hedged: bool) -> Vec<u8> {
        let (sha2, shake) = self
            .slh
            .keys()
            .expect("a signer secret whose SLH-DSA keys do not match their public roots");
        let mut out = Vec::with_capacity(TRIPLE_LEN);
        out.extend_from_slice(&self.sign_ed25519(msg));
        out.extend_from_slice(
            &sha2
                .try_sign(msg, &[], hedged)
                .expect("SLH-DSA signing with an empty context"),
        );
        out.extend_from_slice(
            &shake
                .try_sign(msg, &[], hedged)
                .expect("SLH-DSA signing with an empty context"),
        );
        out
    }
}

/// Whether a 32-byte string is the canonical encoding of a curve point.
fn canonical_point(bytes: &[u8; 32]) -> bool {
    CompressedEdwardsY(*bytes)
        .decompress()
        .is_some_and(|p| p.compress().to_bytes() == *bytes)
}

/// Ed25519 per RFC 8032 with the strict checks of §2.6: canonical `S`, `R`
/// and `A`, neither `A` nor `R` of small order.
pub fn verify_ed25519(pk: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let sig: &[u8; 64] = sig
        .try_into()
        .map_err(|_| Error::BadSignature("Ed25519 signature is not 64 bytes"))?;
    let r: &[u8; 32] = sig[..32].try_into().expect("32 bytes");
    if !canonical_point(pk) || !canonical_point(r) {
        return Err(Error::BadSignature("non-canonical Ed25519 point"));
    }
    let vk =
        VerifyingKey::from_bytes(pk).map_err(|_| Error::BadSignature("invalid Ed25519 key"))?;
    if vk.is_weak() {
        return Err(Error::BadSignature("small-order Ed25519 key"));
    }
    // verify_strict refuses S ≥ L and a small-order R.
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
        .map_err(|_| Error::BadSignature("Ed25519 signature does not verify"))
}

pub fn verify_slh_sha2(pk: &[u8; 48], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let sig: &[u8; SLH_LEN] = sig
        .try_into()
        .map_err(|_| Error::BadSignature("SLH-DSA signature length"))?;
    let pk = sha2s::PublicKey::try_from_bytes(*pk)
        .map_err(|_| Error::BadSignature("invalid SLH-DSA-SHA2 key"))?;
    pk.verify(msg, sig, &[])
        .then_some(())
        .ok_or(Error::BadSignature(
            "SLH-DSA-SHA2-192s signature does not verify",
        ))
}

pub fn verify_slh_shake(pk: &[u8; 48], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let sig: &[u8; SLH_LEN] = sig
        .try_into()
        .map_err(|_| Error::BadSignature("SLH-DSA signature length"))?;
    let pk = shakes::PublicKey::try_from_bytes(*pk)
        .map_err(|_| Error::BadSignature("invalid SLH-DSA-SHAKE key"))?;
    pk.verify(msg, sig, &[])
        .then_some(())
        .ok_or(Error::BadSignature(
            "SLH-DSA-SHAKE-192s signature does not verify",
        ))
}

/// A triple signature is valid only if all three verify.
pub fn verify_triple(keys: &KeySet, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    if sig.len() != TRIPLE_LEN {
        return Err(Error::BadSignature("triple signature is not 32 512 bytes"));
    }
    verify_ed25519(&keys.ed25519, msg, &sig[..ED25519_LEN])?;
    verify_slh_sha2(
        &keys.slh_dsa_sha2_192s,
        msg,
        &sig[ED25519_LEN..ED25519_LEN + SLH_LEN],
    )?;
    verify_slh_shake(&keys.slh_dsa_shake_192s, msg, &sig[ED25519_LEN + SLH_LEN..])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn secret_form_round_trips() {
        let s = Signer::from_seeds(
            &[1; 32],
            &[[2; 24], [3; 24], [4; 24]],
            &[[5; 24], [6; 24], [7; 24]],
        );
        let back = Signer::from_secret_bytes(&s.to_secret_bytes()).unwrap();
        assert_eq!(back.key_set(), s.key_set());
        let (pk, _) = sha2s::KG::keygen_from_seed(&[2; 24], &[3; 24], &[4; 24]);
        assert_eq!(s.key_set().slh_dsa_sha2_192s, pk.into_bytes());
        let (pk, _) = shakes::KG::keygen_from_seed(&[5; 24], &[6; 24], &[7; 24]);
        assert_eq!(s.key_set().slh_dsa_shake_192s, pk.into_bytes());
        // The keys are made on the first triple signature, and sign as the
        // originals do.
        let clone = back.clone();
        let sig = back.sign_triple(b"m");
        verify_triple(&s.key_set(), b"m", &sig).unwrap();
        assert!(clone.slh.keys.get().is_some(), "clones share the keys");
    }

    #[test]
    fn a_secret_whose_private_half_is_damaged_is_refused_by_check() {
        let s = Signer::from_seeds(&[1; 32], &[[2; 24]; 3], &[[3; 24]; 3]);
        for at in [32, 32 + sha2s::SK_LEN] {
            let mut b = s.to_secret_bytes();
            b[at] ^= 1;
            let damaged = Signer::from_secret_bytes(&b).unwrap();
            assert_eq!(damaged.key_set(), s.key_set());
            assert!(damaged.check().is_err(), "SK.seed byte at {at}");
        }
        assert!(
            Signer::from_secret_bytes(&s.to_secret_bytes())
                .unwrap()
                .check()
                .is_ok()
        );
    }

    #[test]
    fn non_canonical_s_is_refused() {
        let s = Signer::from_seeds(&[1; 32], &[[2; 24]; 3], &[[3; 24]; 3]);
        let pk = s.key_set().ed25519;
        let mut sig = s.sign_ed25519(b"m");
        verify_ed25519(&pk, b"m", &sig).unwrap();
        // S + L still satisfies the group equation; only the range check refuses it.
        add_l(&mut sig[32..]);
        assert!(verify_ed25519(&pk, b"m", &sig).is_err());
    }

    /// Adds the group order L to a little-endian 32-byte scalar.
    pub(crate) fn add_l(s: &mut [u8]) {
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(s[i]) + u16::from(L[i]) + carry;
            s[i] = v as u8;
            carry = v >> 8;
        }
    }

    #[test]
    fn small_order_key_and_r_are_refused() {
        // A = identity, R = identity, S = 0 satisfies [S]B = R + [k]A for any message.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1;
        assert!(verify_ed25519(&identity, b"anything", &sig).is_err());
    }
}
