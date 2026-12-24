//! Hashes, labels, the two-family key derivation and the layered AEAD
//! (spec/format.md §2).

use aes_gcm::Aes256Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use hmac::{Hmac, Mac, SimpleHmac};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

/// `H2(x) = SHA-512(x) ‖ SHA3-512(x)`.
pub fn h2(x: &[u8]) -> [u8; 128] {
    let mut out = [0u8; 128];
    out[..64].copy_from_slice(&sha512(x));
    out[64..].copy_from_slice(&sha3_512(x));
    out
}

fn sha512(x: &[u8]) -> [u8; 64] {
    #[cfg(test)]
    if weaken::get().sha512_constant {
        return [0; 64];
    }
    Sha512::digest(x).into()
}

fn sha3_512(x: &[u8]) -> [u8; 64] {
    #[cfg(test)]
    if weaken::get().sha3_512_constant {
        return [0; 64];
    }
    Sha3_512::digest(x).into()
}

/// `H2t(x, N) = SHA-512(x)[0:N/2] ‖ SHA3-512(x)[0:N/2]`.
pub fn h2t<const N: usize>(x: &[u8]) -> [u8; N] {
    const { assert!(N % 2 == 0 && N > 0 && N <= 128) };
    let mut out = [0u8; N];
    out[..N / 2].copy_from_slice(&sha512(x)[..N / 2]);
    out[N / 2..].copy_from_slice(&sha3_512(x)[..N / 2]);
    out
}

/// `Label(name, f1, …, fk)`: the one encoding of every derivation, hash and
/// signature input (§2.2).
#[derive(Clone, Debug)]
pub struct Label {
    name: &'static str,
    bytes: Vec<u8>,
}

impl Label {
    pub fn new(name: &'static str) -> Self {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(b"inkluse/1/");
        push_field(&mut bytes, name.as_bytes());
        Label { name, bytes }
    }

    pub fn field(mut self, f: &[u8]) -> Self {
        push_field(&mut self.bytes, f);
        self
    }

    pub fn u8(self, v: u8) -> Self {
        self.field(&[v])
    }

    pub fn u32(self, v: u32) -> Self {
        self.field(&v.to_be_bytes())
    }

    pub fn u64(self, v: u64) -> Self {
        self.field(&v.to_be_bytes())
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn push_field(out: &mut Vec<u8>, f: &[u8]) {
    let len = u32::try_from(f.len()).expect("label field longer than 4 GiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(f);
}

/// The output length §12 registers for a derivation label; each name has one.
fn registered_len(name: &str) -> Option<usize> {
    Some(match name {
        "authority" | "owner-sign" | "reader" | "writer" | "next" | "epoch" | "salt-key"
        | "redaction-note" | "local-seal" => 64,
        "owner-ed25519" | "local" | "salt" => 32,
        "owner-slh" => 24,
        "rec" | "chunk" => 88,
        _ => return None,
    })
}

/// A 64-byte symmetric key, `K1 = K[0:32]`, `K2 = K[32:64]` (§2.3).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Key(pub(crate) [u8; 64]);

impl Key {
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Key(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

pub(crate) fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    #[cfg(test)]
    if weaken::get().hmac_sha512_constant {
        return [0x5a; 64];
    }
    let mut mac =
        <Hmac<Sha512> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub(crate) fn hmac_sha3_512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    #[cfg(test)]
    if weaken::get().hmac_sha3_512_constant {
        return [0xa5; 64];
    }
    // sha3's hashers are not eager-hash cores, so HMAC-SHA3 uses the generic form.
    let mut mac =
        <SimpleHmac<Sha3_512> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// HKDF-Expand (RFC 5869 §2.3) over a 64-byte HMAC.
fn hkdf_expand(hmac: fn(&[u8], &[u8]) -> [u8; 64], prk: &[u8], info: &[u8], n: usize) -> Vec<u8> {
    assert!(n <= 255 * 64);
    let mut out = Vec::with_capacity(n);
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < n {
        let mut msg = Vec::with_capacity(t.len() + info.len() + 1);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(info);
        msg.push(i);
        t = hmac(prk, &msg).to_vec();
        msg.zeroize();
        let take = (n - out.len()).min(64);
        out.extend_from_slice(&t[..take]);
        i += 1;
    }
    t.zeroize();
    out
}

/// `KDF2(K, ikm, info, n)`; `n` must be the length §12 registers for the label.
pub fn kdf2(k: &Key, ikm: &[u8], info: &Label, n: usize) -> Vec<u8> {
    assert_eq!(
        registered_len(info.name()),
        Some(n),
        "label {} is not registered for {n} bytes",
        info.name()
    );
    let mut prk1 = hmac_sha512(&k.0[..32], ikm);
    let mut prk2 = hmac_sha3_512(&k.0[32..], ikm);
    let mut out = hkdf_expand(hmac_sha512, &prk1, info.as_bytes(), n);
    let mut other = hkdf_expand(hmac_sha3_512, &prk2, info.as_bytes(), n);
    for (o, b) in out.iter_mut().zip(&other) {
        *o ^= b;
    }
    prk1.zeroize();
    prk2.zeroize();
    other.zeroize();
    out
}

/// `PRF2(K, info, n) = KDF2(K, "", info, n)`.
pub fn prf2(k: &Key, info: &Label, n: usize) -> Vec<u8> {
    kdf2(k, &[], info, n)
}

pub(crate) fn prf2_key(k: &Key, info: &Label) -> Key {
    Key(to_array(prf2(k, info, 64)))
}

pub(crate) fn to_array<const N: usize>(mut v: Vec<u8>) -> [u8; N] {
    let out: [u8; N] = v.as_slice().try_into().expect("derivation length");
    v.zeroize();
    out
}

/// Keys and nonces of the two AEAD layers: `k_a ‖ n_a ‖ k_b ‖ n_b`, 88 bytes.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct LayerKeys(pub(crate) [u8; 88]);

impl LayerKeys {
    pub(crate) fn from_derived(v: Vec<u8>) -> Self {
        LayerKeys(to_array(v))
    }

    fn k_a(&self) -> &[u8] {
        &self.0[0..32]
    }
    fn n_a(&self) -> &[u8] {
        &self.0[32..44]
    }
    fn k_b(&self) -> &[u8] {
        &self.0[44..76]
    }
    fn n_b(&self) -> &[u8] {
        &self.0[76..88]
    }
}

/// `AES-256-GCM.Seal(k_b, n_b, aad, ChaCha20-Poly1305.Seal(k_a, n_a, aad, p))`.
pub(crate) fn seal_layers(keys: &LayerKeys, aad: &[u8], p: &[u8]) -> Vec<u8> {
    let inner = chacha_seal(keys, aad, p);
    aes_seal(keys, aad, &inner)
}

/// Removes AES-256-GCM, then ChaCha20-Poly1305.
pub(crate) fn open_layers(keys: &LayerKeys, aad: &[u8], c: &[u8]) -> Result<Vec<u8>, Error> {
    let inner = aes_open(keys, aad, c)?;
    chacha_open(keys, aad, &inner)
}

fn chacha_seal(keys: &LayerKeys, aad: &[u8], p: &[u8]) -> Vec<u8> {
    #[cfg(test)]
    if weaken::get().chacha_identity {
        return identity_seal(p);
    }
    ChaCha20Poly1305::new_from_slice(keys.k_a())
        .expect("32-byte key")
        .encrypt(
            keys.n_a().try_into().expect("12-byte nonce"),
            Payload { msg: p, aad },
        )
        .expect("ChaCha20-Poly1305 takes this length")
}

fn chacha_open(keys: &LayerKeys, aad: &[u8], c: &[u8]) -> Result<Vec<u8>, Error> {
    #[cfg(test)]
    if weaken::get().chacha_identity {
        return identity_open(c);
    }
    ChaCha20Poly1305::new_from_slice(keys.k_a())
        .expect("32-byte key")
        .decrypt(
            keys.n_a().try_into().expect("12-byte nonce"),
            Payload { msg: c, aad },
        )
        .map_err(|_| Error::Unreadable)
}

fn aes_seal(keys: &LayerKeys, aad: &[u8], p: &[u8]) -> Vec<u8> {
    #[cfg(test)]
    if weaken::get().aes_identity {
        return identity_seal(p);
    }
    Aes256Gcm::new_from_slice(keys.k_b())
        .expect("32-byte key")
        .encrypt(
            keys.n_b().try_into().expect("12-byte nonce"),
            Payload { msg: p, aad },
        )
        .expect("AES-256-GCM takes this length")
}

fn aes_open(keys: &LayerKeys, aad: &[u8], c: &[u8]) -> Result<Vec<u8>, Error> {
    #[cfg(test)]
    if weaken::get().aes_identity {
        return identity_open(c);
    }
    Aes256Gcm::new_from_slice(keys.k_b())
        .expect("32-byte key")
        .decrypt(
            keys.n_b().try_into().expect("12-byte nonce"),
            Payload { msg: c, aad },
        )
        .map_err(|_| Error::Unreadable)
}

/// The identity "cipher" of a weakened test build: no key, no secrecy, a
/// fixed all-zero tag.
#[cfg(test)]
fn identity_seal(p: &[u8]) -> Vec<u8> {
    let mut out = p.to_vec();
    out.extend_from_slice(&[0u8; 16]);
    out
}

#[cfg(test)]
fn identity_open(c: &[u8]) -> Result<Vec<u8>, Error> {
    match c.len().checked_sub(16) {
        Some(n) if c[n..] == [0u8; 16] => Ok(c[..n].to_vec()),
        _ => Err(Error::Unreadable),
    }
}

/// Fills a buffer from the operating system's generator (§2.4).
pub fn os_random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("the operating system's random generator failed");
    out
}

/// Test builds only: replace one primitive by a broken one, per thread, to
/// show that the other layer still protects.
#[cfg(test)]
pub(crate) mod weaken {
    use std::cell::Cell;

    #[derive(Clone, Copy, Default)]
    pub struct Weaken {
        pub chacha_identity: bool,
        pub aes_identity: bool,
        pub hmac_sha512_constant: bool,
        pub hmac_sha3_512_constant: bool,
        pub sha512_constant: bool,
        pub sha3_512_constant: bool,
    }

    thread_local! {
        static WEAKEN: Cell<Weaken> = Cell::new(Weaken::default());
    }

    pub fn get() -> Weaken {
        WEAKEN.with(Cell::get)
    }

    /// Runs `f` with `w` in force on this thread.
    pub fn with<T>(w: Weaken, f: impl FnOnce() -> T) -> T {
        let before = WEAKEN.with(|c| c.replace(w));
        let out = f();
        WEAKEN.with(|c| c.set(before));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_encoding() {
        let l = Label::new("reader").u32(1);
        let mut want = b"inkluse/1/".to_vec();
        want.extend_from_slice(&[0, 0, 0, 6]);
        want.extend_from_slice(b"reader");
        want.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 1]);
        assert_eq!(l.as_bytes(), want);
    }

    #[test]
    fn h2t_halves_come_from_both_families() {
        let full = h2(b"abc");
        let short: [u8; 16] = h2t(b"abc");
        assert_eq!(&short[..8], &full[..8]);
        assert_eq!(&short[8..], &full[64..72]);
    }

    #[test]
    fn h2_rests_on_either_family() {
        for w in [
            weaken::Weaken {
                sha512_constant: true,
                ..Default::default()
            },
            weaken::Weaken {
                sha3_512_constant: true,
                ..Default::default()
            },
        ] {
            weaken::with(w, || {
                assert_ne!(h2(b"record one"), h2(b"record two"));
                assert_ne!(h2t::<16>(b"device one"), h2t::<16>(b"device two"));
                assert_ne!(h2t::<4>(b"text one"), h2t::<4>(b"text two"));
            });
        }
    }

    #[test]
    fn hkdf_expand_matches_the_hkdf_crate() {
        let prk = [7u8; 64];
        for n in [1, 32, 64, 65, 88, 200] {
            let mut want = vec![0u8; n];
            hkdf::Hkdf::<Sha512>::from_prk(&prk)
                .unwrap()
                .expand(b"info", &mut want)
                .unwrap();
            assert_eq!(hkdf_expand(hmac_sha512, &prk, b"info", n), want);
            let mut want3 = vec![0u8; n];
            hkdf::SimpleHkdf::<Sha3_512>::from_prk(&prk)
                .unwrap()
                .expand(b"info", &mut want3)
                .unwrap();
            assert_eq!(hkdf_expand(hmac_sha3_512, &prk, b"info", n), want3);
        }
    }

    #[test]
    #[should_panic(expected = "not registered")]
    fn a_label_has_one_length() {
        prf2(&Key([0; 64]), &Label::new("salt"), 64);
    }

    #[test]
    fn kdf2_rests_on_either_hmac() {
        let k1 = Key([1; 64]);
        let mut k2 = Key([1; 64]);
        k2.0[40] ^= 1; // differs only in K2
        let mut k3 = Key([1; 64]);
        k3.0[3] ^= 1; // differs only in K1
        let l = Label::new("next");
        let w = weaken::Weaken {
            hmac_sha512_constant: true,
            ..Default::default()
        };
        // With HMAC-SHA-512 constant, K2 alone still separates outputs.
        weaken::with(w, || {
            assert_ne!(prf2(&k1, &l, 64), prf2(&k2, &l, 64));
            assert_ne!(prf2(&k1, &l, 64), prf2(&k1, &Label::new("authority"), 64));
        });
        let w = weaken::Weaken {
            hmac_sha3_512_constant: true,
            ..Default::default()
        };
        weaken::with(w, || {
            assert_ne!(prf2(&k1, &l, 64), prf2(&k3, &l, 64));
            assert_ne!(prf2(&k1, &l, 64), prf2(&k1, &Label::new("authority"), 64));
        });
        // Healthy: both halves matter.
        assert_ne!(prf2(&k1, &l, 64), prf2(&k2, &l, 64));
        assert_ne!(prf2(&k1, &l, 64), prf2(&k3, &l, 64));
    }
}
