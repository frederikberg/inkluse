use std::fmt;

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;

const BACKUP_KEY_INFO: &[u8] = b"20240801_SIGNAL_BACKUP_KEY";
const METADATA_KEY_INFO: &[u8] = b"20241011_SIGNAL_LOCAL_BACKUP_METADATA_KEY";
const MESSAGE_KEY_INFO: &[u8] = b"20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:";
const RECOVERY_KEY_LEN: usize = 64;

/// Signal's backup key: 32 bytes, derived from the recovery key Signal shows
/// its user. Every key of the folder is derived from it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BackupKey([u8; 32]);

impl fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupKey(..)")
    }
}

impl BackupKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        BackupKey(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The backup key behind a recovery key as Signal shows it: 64 letters
    /// and digits, in any case, with any whitespace between them, `=` standing
    /// for `0` and `#` for `O`.
    pub fn from_recovery_key(text: &str) -> Result<Self, Error> {
        let mut pool = zeroize::Zeroizing::new(Vec::with_capacity(RECOVERY_KEY_LEN));
        for c in text.chars().filter(|c| !c.is_whitespace()) {
            let c = match c {
                '=' => '0',
                '#' => 'o',
                c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
                _ => return Err(Error::RecoveryKeyCharacter),
            };
            pool.push(c as u8);
        }
        if pool.len() != RECOVERY_KEY_LEN {
            return Err(Error::RecoveryKeyLength(pool.len()));
        }
        Ok(BackupKey(hkdf(&pool, &[BACKUP_KEY_INFO])))
    }

    /// The key of the backup id in a snapshot's `metadata`.
    pub(crate) fn metadata_key(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(hkdf(&self.0, &[METADATA_KEY_INFO]))
    }

    /// The keys of a `main` file with this backup id.
    pub(crate) fn main_keys(&self, backup_id: &[u8; 16]) -> MainKeys {
        let mut both: [u8; 64] = hkdf(&self.0, &[MESSAGE_KEY_INFO, backup_id]);
        let mut keys = MainKeys {
            hmac: [0; 32],
            aes: [0; 32],
        };
        keys.hmac.copy_from_slice(&both[..32]);
        keys.aes.copy_from_slice(&both[32..]);
        both.zeroize();
        keys
    }
}

/// The MAC key and the AES key of one `main` file.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct MainKeys {
    pub hmac: [u8; 32],
    pub aes: [u8; 32],
}

/// An attachment's file name in the folder: the hex of
/// SHA-256(plaintext hash ‖ local key).
pub fn local_media_name(plaintext_hash: &[u8; 32], local_key: &[u8; 64]) -> String {
    let mut h = Sha256::new();
    h.update(plaintext_hash);
    h.update(local_key);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// HKDF-SHA-256 without salt.
fn hkdf<const N: usize>(ikm: &[u8], info: &[&[u8]]) -> [u8; N] {
    let mut out = [0u8; N];
    Hkdf::<Sha256>::new(None, ikm)
        .expand_multi_info(info, &mut out)
        .expect("N is far below 255 hash lengths");
    out
}
