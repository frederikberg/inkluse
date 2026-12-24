//! The archive key, the derivation tree, key sets and the identifiers that follow
//! from them (spec/format.md §3).

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::primitives::{Key, Label, h2t, os_random, prf2, prf2_key, to_array};
use crate::proto;
use crate::sig::Signer;
use crate::{Error, h2};

pub type TenantId = [u8; 16];
pub type DeviceId = [u8; 16];
pub type OwnerAnchor = [u8; 64];

/// The archive key `K` (§3.1), the root of the derivation tree.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ArchiveKey(Key);

impl ArchiveKey {
    pub fn from_bytes(k: [u8; 64]) -> Self {
        ArchiveKey(Key(k))
    }

    /// A fresh archive key from the operating system.
    pub fn generate() -> Self {
        ArchiveKey(Key(os_random()))
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        self.0.as_bytes()
    }

    /// `AK = PRF2(K, Label("authority"), 64)`.
    pub fn authority(&self) -> Authority {
        Authority(prf2_key(&self.0, &Label::new("authority")))
    }

    /// `RK[g] = PRF2(K, Label("reader", u32(g)), 64)`, `g ≥ 1`.
    pub fn reader_key(&self, generation: u32) -> Result<ReaderKey, Error> {
        if generation == 0 {
            return Err(Error::Rule("generations start at 1"));
        }
        Ok(ReaderKey {
            generation,
            key: prf2_key(&self.0, &Label::new("reader").u32(generation)),
        })
    }
}

/// `AK`: everything the owner signs follows from it.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Authority(Key);

impl Authority {
    /// The owner's three signing keys (§3.2, §3.3).
    pub fn owner_signer(&self) -> Signer {
        let os = prf2_key(&self.0, &Label::new("owner-sign"));
        let mut ed_seed: [u8; 32] = to_array(prf2(&os, &Label::new("owner-ed25519"), 32));
        let seeds = |scheme: &[u8]| -> [[u8; 24]; 3] {
            [b"sk-seed".as_slice(), b"sk-prf", b"pk-seed"].map(|part| {
                to_array(prf2(
                    &os,
                    &Label::new("owner-slh").field(scheme).field(part),
                    24,
                ))
            })
        };
        let (mut sha2, mut shake) = (seeds(b"sha2-192s"), seeds(b"shake-192s"));
        let signer = Signer::from_seeds(&ed_seed, &sha2, &shake);
        ed_seed.zeroize();
        sha2.zeroize();
        shake.zeroize();
        signer
    }
}

/// `RK[g]`, the key a read key carries for one generation.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ReaderKey {
    generation: u32,
    key: Key,
}

impl std::fmt::Debug for ReaderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReaderKey(g={}, ..)", self.generation)
    }
}

impl ReaderKey {
    pub fn from_bytes(generation: u32, key: [u8; 64]) -> Result<Self, Error> {
        if generation == 0 {
            return Err(Error::Rule("generations start at 1"));
        }
        Ok(ReaderKey {
            generation,
            key: Key(key),
        })
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        self.key.as_bytes()
    }

    /// `W[d,g] = PRF2(RK[g], Label("writer", d), 64)`: the device's chain key
    /// `C[0]` in this generation.
    pub fn writer_key(&self, device: &DeviceId) -> Key {
        prf2_key(&self.key, &Label::new("writer").field(device))
    }

    /// `LC = PRF2(RK[g], Label("local", install_salt), 32)`, the replica's
    /// SQLCipher key, wiped when dropped.
    pub fn local_key(&self, install_salt: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(to_array(prf2(
            &self.key,
            &Label::new("local").field(install_salt),
            32,
        )))
    }

    pub(crate) fn key(&self) -> &Key {
        &self.key
    }
}

/// Three public keys of one signer (§2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySet {
    pub ed25519: [u8; 32],
    pub slh_dsa_sha2_192s: [u8; 48],
    pub slh_dsa_shake_192s: [u8; 48],
}

impl KeySet {
    /// Appends the three keys as label fields.
    pub fn to_label(&self, l: Label) -> Label {
        l.field(&self.ed25519)
            .field(&self.slh_dsa_sha2_192s)
            .field(&self.slh_dsa_shake_192s)
    }

    pub fn to_proto(&self) -> proto::KeySet {
        proto::KeySet {
            ed25519: self.ed25519.to_vec().into(),
            slh_dsa_sha2_192s: self.slh_dsa_sha2_192s.to_vec().into(),
            slh_dsa_shake_192s: self.slh_dsa_shake_192s.to_vec().into(),
        }
    }

    pub fn from_proto(p: &proto::KeySet) -> Result<Self, Error> {
        let bad = |_| Error::Malformed("key set: wrong key length");
        Ok(KeySet {
            ed25519: p.ed25519.as_ref().try_into().map_err(bad)?,
            slh_dsa_sha2_192s: p.slh_dsa_sha2_192s.as_ref().try_into().map_err(bad)?,
            slh_dsa_shake_192s: p.slh_dsa_shake_192s.as_ref().try_into().map_err(bad)?,
        })
    }

    /// `OA = H2t(Label("owner", owner key set), 64)`, for an owner key set.
    pub fn owner_anchor(&self) -> OwnerAnchor {
        h2t(self.to_label(Label::new("owner")).as_bytes())
    }

    /// `H2t(Label("device", device key set), 16)`, for a device key set.
    pub fn device_id(&self) -> DeviceId {
        h2t(self.to_label(Label::new("device")).as_bytes())
    }
}

/// `tenant id = OA[0:8] ‖ OA[32:40]`.
pub fn tenant_id(oa: &OwnerAnchor) -> TenantId {
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&oa[..8]);
    t[8..].copy_from_slice(&oa[32..40]);
    t
}

/// `u_{-1} = H2(Label("genesis", tenant, device))` (§4.5).
pub fn genesis(tenant: &TenantId, device: &DeviceId) -> [u8; 128] {
    h2(Label::new("genesis").field(tenant).field(device).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_id_is_h2t16_of_the_owner_label() {
        let ks = KeySet {
            ed25519: [1; 32],
            slh_dsa_sha2_192s: [2; 48],
            slh_dsa_shake_192s: [3; 48],
        };
        let direct: [u8; 16] = h2t(ks.to_label(Label::new("owner")).as_bytes());
        assert_eq!(tenant_id(&ks.owner_anchor()), direct);
    }

    #[test]
    fn generation_zero_is_refused() {
        let k = ArchiveKey::from_bytes([1; 64]);
        assert!(k.reader_key(0).is_err());
        assert!(ReaderKey::from_bytes(0, [0; 64]).is_err());
    }

    #[test]
    fn generated_archive_keys_differ() {
        assert_ne!(
            ArchiveKey::generate().as_bytes(),
            ArchiveKey::generate().as_bytes()
        );
    }
}
