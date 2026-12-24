//! Agreement with Signal's own implementation, libsignal (a dev-dependency
//! only), in both directions: libsignal's encrypted test file read by this
//! reader, and a folder this crate's writer wrote read by libsignal.
//!
//! `tests/libsignal/*.binproto.encrypted` are copied unchanged from
//! libsignal's `rust/message-backup/tests/res/test-cases/valid-encrypted/` at
//! the commit `crates/model/libsignal/README.md` names, Copyright Signal
//! Messenger, LLC, AGPL-3.0-only. libsignal encrypts them with the account
//! entropy pool `m` × 64 and the ACI `11` × 16; `new-account` also with a
//! forward-secrecy token.

use std::fs;
use std::path::{Path, PathBuf};

use futures::executor::block_on;
use inkluse_signal_backup::write::{self, Writer};
use inkluse_signal_backup::{BackupKey, Error, Folder, Limits, Opened, PathSource};
use libsignal_account_keys::{AccountEntropyPool, BackupKey as SignalBackupKey};
use libsignal_core::Aci;
use libsignal_message_backup::backup::Purpose;
use libsignal_message_backup::frame::{FileReaderFactory, FramesReader, VerifyHmac};
use libsignal_message_backup::key::MessageBackupKey;
use libsignal_message_backup::parse::VarintDelimitedReader;

const POOL: &str = "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm";
const ACI: [u8; 16] = [0x11; 16];
const LIMITS: Limits = Limits {
    frame_bytes: 16 << 20,
    decompressed_bytes: 1 << 34,
};
const NAME: &str = "signal-backup-2026-12-20-03-31-07";

fn cases() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/libsignal")
}

fn signal_key() -> SignalBackupKey {
    SignalBackupKey::derive_from_account_entropy_pool(&POOL.parse::<AccountEntropyPool>().unwrap())
}

/// Every message of a `main` file as libsignal's frame reader yields it,
/// its MAC checked at both ends.
fn libsignal_messages(main: &Path, key: &MessageBackupKey) -> Vec<Vec<u8>> {
    block_on(async {
        let reader = FramesReader::new(key, FileReaderFactory { path: main })
            .await
            .unwrap();
        let mut frames = VarintDelimitedReader::new(reader);
        let mut out = Vec::new();
        while let Some(m) = frames.read_next().await.unwrap() {
            out.push(m.to_vec());
        }
        frames.into_inner().verify_hmac().await.unwrap();
        out
    })
}

/// A `metadata` file encrypted with Signal's own AES-CTR and key derivation.
fn signal_metadata(key: &SignalBackupKey, id: &[u8; 16]) -> Vec<u8> {
    let iv = [0x5a; 12];
    let mut enc = *id;
    signal_crypto::Aes256Ctr32::from_key(&key.derive_local_backup_metadata_key(), &iv, 0)
        .unwrap()
        .process(&mut enc);
    let mut inner = vec![0x0a, 12];
    inner.extend_from_slice(&iv);
    inner.extend_from_slice(&[0x12, 16]);
    inner.extend_from_slice(&enc);
    let mut out = vec![0x08, 0x01, 0x12, inner.len() as u8];
    out.extend_from_slice(&inner);
    out
}

#[test]
fn libsignals_encrypted_test_file_reads_with_this_reader_frame_for_frame() {
    let signal = signal_key();
    let key = BackupKey::from_recovery_key(POOL).unwrap();
    assert_eq!(
        key.as_bytes(),
        &signal.0,
        "backup key from the recovery key"
    );
    let id = signal.derive_backup_id(&Aci::from_uuid_bytes(ACI)).0;
    assert_eq!(write::backup_id(&key, &ACI), id, "backup id");

    let src = tempfile::tempdir().unwrap();
    let dir = src.path().join("SignalBackups").join(NAME);
    fs::create_dir_all(&dir).unwrap();
    let file = cases().join("legacy-account.binproto.encrypted");
    fs::copy(&file, dir.join("main")).unwrap();
    fs::write(dir.join("metadata"), signal_metadata(&signal, &id)).unwrap();
    fs::write(dir.join("files"), b"").unwrap();

    let folder = Folder::locate(PathSource::new(src.path()), LIMITS).unwrap();
    let Opened::Ready(mut s) = folder.open(NAME, &key).unwrap() else {
        panic!("not ready");
    };
    assert_eq!(s.backup_id(), &id);
    let mut ours = vec![s.backup_info().to_vec()];
    ours.extend(s.frames().unwrap().map(Result::unwrap));

    let theirs = libsignal_messages(
        &file,
        &MessageBackupKey::derive(
            &signal,
            &signal.derive_backup_id(&Aci::from_uuid_bytes(ACI)),
            None,
        ),
    );
    assert!(theirs.len() > 2, "the test file holds frames");
    assert_eq!(ours, theirs);
}

#[test]
fn libsignals_forward_secrecy_file_is_refused_by_name() {
    let signal = signal_key();
    let key = BackupKey::from_recovery_key(POOL).unwrap();
    let id = signal.derive_backup_id(&Aci::from_uuid_bytes(ACI)).0;
    let src = tempfile::tempdir().unwrap();
    let dir = src.path().join("SignalBackups").join(NAME);
    fs::create_dir_all(&dir).unwrap();
    fs::copy(
        cases().join("new-account.binproto.encrypted"),
        dir.join("main"),
    )
    .unwrap();
    fs::write(dir.join("metadata"), signal_metadata(&signal, &id)).unwrap();
    fs::write(dir.join("files"), b"").unwrap();
    let folder = Folder::locate(PathSource::new(src.path()), LIMITS).unwrap();
    assert_eq!(folder.open(NAME, &key).err(), Some(Error::ForwardSecrecy));
}

/// libsignal's canonical backup: a valid, unencrypted backup covering its
/// whole schema, split into its messages.
fn canonical_messages() -> Vec<Vec<u8>> {
    let bytes = fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../model/libsignal/canonical-backup.binproto"),
    )
    .unwrap();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let (mut len, mut shift) = (0usize, 0);
        loop {
            let b = bytes[at];
            at += 1;
            len |= usize::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        out.push(bytes[at..at + len].to_vec());
        at += len;
    }
    out
}

#[test]
fn what_the_writer_wrote_libsignal_reads_and_validates() {
    let signal = signal_key();
    let key = BackupKey::from_recovery_key(POOL).unwrap();
    let id = signal.derive_backup_id(&Aci::from_uuid_bytes(ACI)).0;
    let messages = canonical_messages();
    assert!(messages.len() > 10);

    let out = tempfile::tempdir().unwrap();
    let w = Writer::new(out.path(), key.clone(), id, [3; 32]).unwrap();
    let dir = w.snapshot(NAME, &messages, Some(&[])).unwrap();
    let main = dir.join("main");

    let mbk = MessageBackupKey::derive(
        &signal,
        &signal.derive_backup_id(&Aci::from_uuid_bytes(ACI)),
        None,
    );
    assert_eq!(libsignal_messages(&main, &mbk), messages);
    let read = block_on(async {
        libsignal_message_backup::BackupReader::new_encrypted_compressed(
            &mbk,
            FileReaderFactory { path: &main },
            Purpose::RemoteBackup,
        )
        .await
        .unwrap()
        .read_all()
        .await
    });
    read.result.expect("libsignal validates the backup");

    // And the metadata the writer wrote decrypts with Signal's AES-CTR.
    let meta = fs::read(dir.join("metadata")).unwrap();
    let (iv, enc) = (&meta[6..18], &meta[20..36]);
    let mut got = enc.to_vec();
    signal_crypto::Aes256Ctr32::from_key(&signal.derive_local_backup_metadata_key(), iv, 0)
        .unwrap()
        .process(&mut got);
    assert_eq!(got, id);
}

#[test]
fn anything_but_zeros_after_the_gzip_stream_is_refused() {
    use std::io::Write;

    use hmac::{Hmac, KeyInit, Mac};
    let signal = signal_key();
    let key = BackupKey::from_recovery_key(POOL).unwrap();
    let id = signal.derive_backup_id(&Aci::from_uuid_bytes(ACI)).0;
    let mbk = MessageBackupKey::derive(
        &signal,
        &signal.derive_backup_id(&Aci::from_uuid_bytes(ACI)),
        None,
    );
    let main = |after: &[u8]| {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        for m in [&b"\x08\x01"[..], b"frame"] {
            gz.write_all(&[m.len() as u8]).unwrap();
            gz.write_all(m).unwrap();
        }
        let mut plain = gz.finish().unwrap();
        plain.extend_from_slice(after);
        let iv = [0x42u8; 16];
        let mut out = iv.to_vec();
        out.extend(signal_crypto::aes_256_cbc_encrypt(&plain, &mbk.aes_key, &iv).unwrap());
        let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&mbk.hmac_key).unwrap();
        mac.update(&out);
        out.extend_from_slice(&mac.finalize().into_bytes());
        out
    };
    for (after, refused) in [
        (&[0u8; 300][..], None),
        (b"\0\0junk", Some(Error::Trailing)),
    ] {
        let src = tempfile::tempdir().unwrap();
        let dir = src.path().join("SignalBackups").join(NAME);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("main"), main(after)).unwrap();
        fs::write(dir.join("metadata"), signal_metadata(&signal, &id)).unwrap();
        fs::write(dir.join("files"), b"").unwrap();
        let folder = Folder::locate(PathSource::new(src.path()), LIMITS).unwrap();
        let Opened::Ready(mut s) = folder.open(NAME, &key).unwrap() else {
            panic!("not ready");
        };
        let got: Result<Vec<_>, _> = s.frames().unwrap().collect();
        assert_eq!(got.err(), refused);
    }
}
