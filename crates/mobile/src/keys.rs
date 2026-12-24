//! Keys: pure, no I/O.

use inkluse_client::owner::{self, Owner};
use inkluse_core::sig::Signer;
use inkluse_core::text::hex_encode;
use inkluse_signal_backup::BackupKey;
use zeroize::Zeroizing;

use crate::MobileError;

/// What a valid archive key names.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ArchiveKeyInfo {
    /// The archive's owner anchor, lowercase hex.
    pub anchor: String,
}

/// A device's signing keys, made before anything is signed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DeviceKeys {
    /// The secret every key of the device derives from; the app stores it.
    pub device_secret: Vec<u8>,
    /// Lowercase hex.
    pub device_id: String,
}

/// The owner of an archive key's text; the error says what is wrong with it.
pub(crate) fn owner(archive_key: &str) -> Result<Owner, MobileError> {
    Owner::from_text(archive_key).map_err(|e| MobileError::InvalidKey {
        detail: e.to_string(),
    })
}

/// A device's signer from its secret.
pub(crate) fn device(secret: &[u8]) -> Result<Signer, MobileError> {
    Signer::from_secret_bytes(secret).map_err(|e| MobileError::InvalidKey {
        detail: format!("device secret: {e}"),
    })
}

/// A new archive key in its text form.
#[uniffi::export]
pub fn new_archive_key() -> Result<String, MobileError> {
    Ok(owner::new_archive_key().to_string())
}

/// Checks an archive key's text, check value included, and names the archive
/// it belongs to. The error says what is wrong.
#[uniffi::export]
pub fn parse_archive_key(text: String) -> Result<ArchiveKeyInfo, MobileError> {
    let text = Zeroizing::new(text);
    Ok(ArchiveKeyInfo {
        anchor: hex_encode(&owner(&text)?.owner_anchor),
    })
}

/// Whether two texts are the same archive key: the paste-back check, in
/// constant time. A text that is not a key is not the same key.
#[uniffi::export]
pub fn same_archive_key(a: String, b: String) -> Result<bool, MobileError> {
    let (a, b) = (Zeroizing::new(a), Zeroizing::new(b));
    Ok(owner::same_archive_key(&a, &b))
}

/// Signal's backup key, derived from the recovery key Signal shows.
#[uniffi::export]
pub fn signal_backup_key(recovery_key_text: String) -> Result<Vec<u8>, MobileError> {
    let text = Zeroizing::new(recovery_key_text);
    let key = BackupKey::from_recovery_key(&text).map_err(|e| MobileError::InvalidRecoveryKey {
        detail: e.to_string(),
    })?;
    Ok(key.as_bytes().to_vec())
}

/// A new device: its secret and the id that secret yields.
#[uniffi::export]
pub fn new_device() -> Result<DeviceKeys, MobileError> {
    let signer = Signer::generate();
    Ok(DeviceKeys {
        device_secret: signer.to_secret_bytes().to_vec(),
        device_id: hex_encode(&signer.key_set().device_id()),
    })
}
