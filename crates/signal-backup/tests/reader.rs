//! The reader against folders the writer half wrote: what opens, what is
//! refused and by which rule, and that no error carries what was read.

use std::fs;
use std::io::{self, Read};
use std::path::Path;

use inkluse_signal_backup::write::{AttachmentFile, Writer, backup_id};
use inkluse_signal_backup::{
    BackupKey, Error, Folder, Limits, Opened, Part, PathSource, Readiness, Snapshot,
    snapshot_time_ms,
};

const RECOVERY_KEY: &str = "a1b2c3d4e5f6g7h8i9j0klmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
const ACI: [u8; 16] = [0xa1; 16];
const SECRET_TEXT: &[u8] = b"planted secret text 0451";

fn key() -> BackupKey {
    BackupKey::from_recovery_key(RECOVERY_KEY).unwrap()
}

/// A `BackupInfo` with `version` 1 and `backupTimeMs`.
fn backup_info(time_ms: u64) -> Vec<u8> {
    let mut b = vec![0x08, 0x01, 0x10];
    let mut v = time_ms;
    while v >= 0x80 {
        b.push((v as u8) | 0x80);
        v >>= 7;
    }
    b.push(v as u8);
    b
}

fn frames(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| {
            let mut f = format!("frame {i} ").into_bytes();
            f.extend_from_slice(SECRET_TEXT);
            f.resize(20 + i % 300, b'x');
            f
        })
        .collect()
}

fn picture(k: u8, len: usize) -> AttachmentFile {
    AttachmentFile {
        plaintext: (0..len).map(|i| (i * 7 % 251) as u8 ^ k).collect(),
        local_key: [0x1c ^ k; 64],
    }
}

fn writer(parent: &Path) -> Writer {
    Writer::new(parent, key(), backup_id(&key(), &ACI), [7; 32]).unwrap()
}

/// A complete snapshot named for `time` with `n` frames and the pictures.
fn complete(w: &Writer, name: &str, time: u64, n: usize, pictures: &[AttachmentFile]) {
    let names: Vec<String> = pictures
        .iter()
        .map(|p| {
            w.attachment(p).unwrap();
            p.name()
        })
        .collect();
    let messages = std::iter::once(backup_info(time)).chain(frames(n));
    w.snapshot(name, messages, Some(&names)).unwrap();
}

fn ready<'f>(o: Opened<'f, PathSource>) -> Snapshot<'f, PathSource> {
    match o {
        Opened::Ready(s) => s,
        Opened::NotReady => panic!("not ready"),
    }
}

fn all_frames(s: &mut Snapshot<'_, PathSource>) -> Result<Vec<Vec<u8>>, Error> {
    s.frames()?.collect()
}

const LIMITS: Limits = Limits {
    frame_bytes: 16 << 20,
    decompressed_bytes: 1 << 34,
};
const NAME: &str = "signal-backup-2026-12-20-03-31-07";

#[test]
fn a_written_folder_reads_back_frame_for_frame_as_often_as_asked() {
    let dir = tempfile::tempdir().unwrap();
    let w = writer(dir.path());
    let pics = [
        picture(0, 5000),
        picture(1, 0),
        picture(2, 541),
        picture(3, 200_000),
    ];
    complete(&w, NAME, 1_797_737_467_000, 3000, &pics);

    let folder = Folder::locate(PathSource::new(dir.path()), LIMITS).unwrap();
    let list = folder.snapshots().unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].has_manifest && list[0].has_main && list[0].has_metadata);
    assert_eq!(list[0].named_at_ms, 1_797_737_467_000);
    let mut s = ready(folder.open(NAME, &key()).unwrap());
    assert_eq!(s.readiness(), Readiness::Complete);
    assert_eq!(s.metadata_version(), 1);
    assert_eq!(s.backup_id(), &backup_id(&key(), &ACI));
    assert_eq!(s.backup_info(), backup_info(1_797_737_467_000));
    assert_eq!(s.backup_time_ms(), 1_797_737_467_000);
    for _ in 0..3 {
        assert_eq!(all_frames(&mut s).unwrap(), frames(3000));
    }
    let names: Vec<String> = s.manifest().unwrap().unwrap().map(Result::unwrap).collect();
    assert_eq!(
        names,
        pics.iter().map(AttachmentFile::name).collect::<Vec<_>>()
    );
    for p in &pics {
        let mut got = Vec::new();
        folder
            .attachment(&p.plaintext_hash(), &p.local_key, p.plaintext.len() as u64)
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, p.plaintext);
    }
    // The folder itself is a source too.
    let inner = Folder::locate(PathSource::new(dir.path().join("SignalBackups")), LIMITS).unwrap();
    assert_eq!(inner.snapshots().unwrap(), list);
}

#[test]
fn the_newest_snapshot_is_the_one_its_own_backup_time_names() {
    let dir = tempfile::tempdir().unwrap();
    let w = writer(dir.path());
    complete(&w, "signal-backup-2026-12-20-03-31-07", 2_000, 5, &[]);
    // An older snapshot copied in under a later name.
    complete(&w, "signal-backup-2027-01-01-00-00-00", 1_000, 5, &[]);
    // Android writes into a `-tmp` folder and renames it when done.
    complete(&w, "signal-backup-2027-02-01-00-00-00-tmp", 3_000, 5, &[]);
    let folder = Folder::locate(PathSource::new(dir.path()), LIMITS).unwrap();
    let names: Vec<_> = folder
        .snapshots()
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(
        names,
        [
            "signal-backup-2027-01-01-00-00-00",
            "signal-backup-2026-12-20-03-31-07"
        ]
    );
    let newest = folder.newest(&key()).unwrap().unwrap();
    assert_eq!(newest.name(), "signal-backup-2026-12-20-03-31-07");
    assert_eq!(newest.backup_time_ms(), 2_000);
}

#[test]
fn a_snapshot_signal_is_still_writing_is_not_ready_or_waits_for_its_media() {
    let dir = tempfile::tempdir().unwrap();
    let w = writer(dir.path());
    // iOS: main and metadata first, attachments and the manifest at the end.
    let pending = "signal-backup-2026-12-21-03-31-07";
    w.snapshot(pending, [backup_info(5), b"text".to_vec()], None)
        .unwrap();
    let folder = Folder::locate(PathSource::new(dir.path()), LIMITS).unwrap();
    let mut s = ready(folder.open(pending, &key()).unwrap());
    assert_eq!(s.readiness(), Readiness::MediaPending);
    assert_eq!(all_frames(&mut s).unwrap(), [b"text".to_vec()]);
    assert!(s.manifest().unwrap().is_none());

    // Half-written main, no manifest: not ready, not an error.
    let main = dir.path().join("SignalBackups").join(pending).join("main");
    let bytes = fs::read(&main).unwrap();
    fs::write(&main, &bytes[..bytes.len() / 2]).unwrap();
    assert!(matches!(
        folder.open(pending, &key()).unwrap(),
        Opened::NotReady
    ));
    // No main yet.
    fs::remove_file(&main).unwrap();
    assert!(matches!(
        folder.open(pending, &key()).unwrap(),
        Opened::NotReady
    ));
    assert_eq!(
        folder.newest(&key()).unwrap().map(|s| s.name().to_owned()),
        None
    );

    // The same damage with the manifest present is an error.
    fs::write(&main, &bytes[..bytes.len() / 2]).unwrap();
    fs::write(main.with_file_name("files"), b"").unwrap();
    assert!(matches!(
        folder.open(pending, &key()),
        Err(Error::Mac(Part::Main))
    ));
}

/// Every error's text, checked for anything planted.
fn clean(e: &Error) -> String {
    let text = e.to_string();
    let planted = [
        "planted",
        "0451",
        RECOVERY_KEY,
        &RECOVERY_KEY[..8],
        "SignalBackups",
        "signal-backup-",
        "/",
    ];
    for p in planted {
        assert!(!text.contains(p), "{text:?} carries {p:?}");
    }
    let pic = picture(3, 9000).name();
    assert!(!text.contains(&pic[..8]), "{text:?} names the attachment");
    text
}

#[test]
fn damage_and_a_wrong_key_are_refused_by_rule_and_say_nothing_of_the_content() {
    let dir = tempfile::tempdir().unwrap();
    let w = writer(dir.path());
    let pic = picture(3, 9000);
    complete(&w, NAME, 1, 50, std::slice::from_ref(&pic));
    let root = dir.path().join("SignalBackups");
    let folder = Folder::locate(PathSource::new(dir.path()), LIMITS).unwrap();

    // Another backup key.
    let other = BackupKey::from_bytes([9; 32]);
    let e = folder.open(NAME, &other).err().unwrap();
    assert_eq!(e, Error::Mac(Part::Main));
    clean(&e);

    // One flipped byte anywhere in main.
    let main = root.join(NAME).join("main");
    let good = fs::read(&main).unwrap();
    for at in [0, 17, good.len() / 2, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        fs::write(&main, &bad).unwrap();
        let e = folder.open(NAME, &key()).err().unwrap();
        assert_eq!(e, Error::Mac(Part::Main), "byte {at}");
        clean(&e);
    }
    fs::write(&main, &good).unwrap();

    // Damaged metadata.
    let meta = root.join(NAME).join("metadata");
    let good_meta = fs::read(&meta).unwrap();
    fs::write(&meta, &good_meta[..good_meta.len() - 3]).unwrap();
    assert_eq!(
        clean(&folder.open(NAME, &key()).err().unwrap()),
        Error::Metadata.to_string()
    );
    let mut v2 = good_meta.clone();
    v2[1] = 2;
    fs::write(&meta, &v2).unwrap();
    assert_eq!(
        folder.open(NAME, &key()).err(),
        Some(Error::MetadataVersion(2))
    );
    fs::write(&meta, &good_meta).unwrap();

    // A flipped byte in the picture: refused before anything is decrypted.
    let path = root.join("files").join(&pic.name()[..2]).join(pic.name());
    let good_pic = fs::read(&path).unwrap();
    let mut bad = good_pic.clone();
    bad[100] ^= 1;
    fs::write(&path, &bad).unwrap();
    let hash = pic.plaintext_hash();
    let e = folder
        .attachment(&hash, &pic.local_key, 9000)
        .err()
        .unwrap();
    assert_eq!(e, Error::Mac(Part::Attachment));
    clean(&e);
    fs::write(&path, &good_pic).unwrap();

    // The right file, but the message names other content or a larger size.
    let read = |hash: &[u8; 32], size| -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let mut a = folder.attachment(hash, &pic.local_key, size)?;
        a.read_to_end(&mut out)
            .map_err(|e| Error::from_io(&e, Part::Attachment))?;
        Ok(out)
    };
    assert_eq!(read(&hash, 9000).unwrap(), pic.plaintext);
    assert_eq!(read(&hash, 8999).err(), Some(Error::Padding));
    assert_eq!(read(&hash, 9000 + 2000).err(), Some(Error::Size));
    // Another hash names another file name: not in the folder.
    assert_eq!(
        read(&[0; 32], 9000).err(),
        Some(Error::Missing(Part::Attachment))
    );
    // A file whose name and MAC fit but whose content does not hash to its
    // name's hash: written under the right name with other content.
    let mut twin = pic.clone();
    twin.plaintext[0] ^= 1;
    let twin_path = root.join("files").join(&pic.name()[..2]).join("twin");
    fs::rename(w.attachment(&twin).unwrap(), &twin_path).unwrap();
    fs::rename(&twin_path, &path).unwrap();
    let e = read(&hash, 9000).err().unwrap();
    assert_eq!(e, Error::Hash);
    clean(&e);

    // A recovery key of the wrong length, or with a stray character.
    let e = BackupKey::from_recovery_key(&RECOVERY_KEY[..60])
        .err()
        .unwrap();
    assert_eq!(e, Error::RecoveryKeyLength(60));
    clean(&e);
    let e = BackupKey::from_recovery_key(&format!("{}!", &RECOVERY_KEY[..63]))
        .err()
        .unwrap();
    assert_eq!(e, Error::RecoveryKeyCharacter);
    clean(&e);
}

#[test]
fn a_main_replaced_between_passes_ends_the_pass_that_reads_it() {
    let dir = tempfile::tempdir().unwrap();
    let w = writer(dir.path());
    complete(&w, NAME, 1, 2000, &[]);
    let folder = Folder::locate(PathSource::new(dir.path()), LIMITS).unwrap();
    let mut s = ready(folder.open(NAME, &key()).unwrap());
    let main = dir.path().join("SignalBackups").join(NAME).join("main");

    // Signal writes a new file under the name: the handle stays on the old one.
    let other = tempfile::tempdir().unwrap();
    let w2 = writer(other.path());
    complete(&w2, NAME, 2, 2001, &[]);
    let fresh = other.path().join("SignalBackups").join(NAME).join("main");
    fs::rename(&fresh, &main).unwrap();
    assert_eq!(all_frames(&mut s).unwrap(), frames(2000));

    // The same file changed in place: the pass ends on it.
    let mut s = ready(folder.open(NAME, &key()).unwrap());
    let mut bytes = fs::read(&main).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 1;
    fs::OpenOptions::new()
        .write(true)
        .open(&main)
        .and_then(|mut f| io::Write::write_all(&mut f, &bytes))
        .unwrap();
    // Wherever the flip lands (a frame, the gzip stream, its padding), the
    // pass does not end cleanly.
    assert!(all_frames(&mut s).is_err());

    // Only the trailing MAC rewritten in place: every frame decrypts, the
    // pass still fails at its end.
    bytes[at] ^= 1;
    fs::write(&main, &bytes).unwrap();
    let mut s = ready(folder.open(NAME, &key()).unwrap());
    let len = fs::metadata(&main).unwrap().len();
    let mut f = fs::OpenOptions::new().write(true).open(&main).unwrap();
    io::Seek::seek(&mut f, io::SeekFrom::Start(len - 32)).unwrap();
    io::Write::write_all(&mut f, &[0; 32]).unwrap();
    drop(f);
    let mut pass = s.frames().unwrap();
    assert_eq!(pass.by_ref().take(2001).filter(Result::is_ok).count(), 2001);
    assert_eq!(pass.next(), Some(Err(Error::Changed(Part::Main))));
}

#[test]
fn snapshot_names_are_exactly_signals() {
    assert_eq!(
        snapshot_time_ms("signal-backup-1970-01-01-00-00-00"),
        Some(0)
    );
    assert_eq!(
        snapshot_time_ms("signal-backup-2026-12-20-03-31-07"),
        Some(1_797_737_467_000)
    );
    assert_eq!(
        snapshot_time_ms("signal-backup-2024-02-29-23-59-59"),
        Some(1_709_251_199_000)
    );
    for bad in [
        "signal-backup-2026-12-20-03-31-07-tmp",
        "signal-backup-2026-12-20-03-31",
        "signal-backup-2025-02-29-00-00-00",
        "signal-backup-2026-13-01-00-00-00",
        "signal-backup-2026-12-20T03-31-07",
        "backup-2026-12-20-03-31-07",
    ] {
        assert_eq!(snapshot_time_ms(bad), None, "{bad}");
    }
}

#[test]
fn recovery_keys_read_as_signal_shows_them() {
    let shown: String = RECOVERY_KEY
        .to_uppercase()
        .replace('0', "=")
        .replace('O', "#")
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        BackupKey::from_recovery_key(&shown).unwrap().as_bytes(),
        key().as_bytes()
    );
    assert_eq!(
        BackupKey::from_recovery_key(&format!("\n{}\t", RECOVERY_KEY.to_uppercase()))
            .unwrap()
            .as_bytes(),
        key().as_bytes()
    );
}

#[test]
fn limits_hold_and_a_known_tag_spares_only_the_first_read() {
    let dir = tempfile::tempdir().unwrap();
    let w = writer(dir.path());
    complete(&w, NAME, 1, 400, &[]);
    let source = || PathSource::new(dir.path());
    let small = |frame_bytes, decompressed_bytes| {
        Folder::locate(
            source(),
            Limits {
                frame_bytes,
                decompressed_bytes,
            },
        )
        .unwrap()
    };
    let refused = |folder: &Folder<PathSource>| {
        let mut s = ready(folder.open(NAME, &key()).unwrap());
        all_frames(&mut s).err()
    };
    assert_eq!(refused(&small(100, 1 << 30)), Some(Error::Limit));
    assert_eq!(refused(&small(1 << 20, 10_000)), Some(Error::Limit));
    assert_eq!(refused(&small(1 << 20, 1 << 30)), None);

    let folder = Folder::locate(source(), LIMITS).unwrap();
    let tag = *ready(folder.open(NAME, &key()).unwrap()).tag();
    assert_eq!(folder.main_tag(NAME).unwrap(), tag);
    let mut s = ready(folder.open_known(NAME, &key(), Some(&tag)).unwrap());
    assert_eq!(all_frames(&mut s).unwrap(), frames(400));

    // Another file ending in the known tag: opening trusts the tag, the
    // first pass does not.
    let main = dir.path().join("SignalBackups").join(NAME).join("main");
    let other = tempfile::tempdir().unwrap();
    complete(&writer(other.path()), NAME, 2, 401, &[]);
    let mut forged = fs::read(other.path().join("SignalBackups").join(NAME).join("main")).unwrap();
    let n = forged.len();
    forged[n - 32..].copy_from_slice(&tag);
    fs::write(&main, &forged).unwrap();
    let mut s = ready(folder.open_known(NAME, &key(), Some(&tag)).unwrap());
    assert_eq!(all_frames(&mut s).err(), Some(Error::Changed(Part::Main)));
    assert_eq!(
        folder.open(NAME, &key()).err(),
        Some(Error::Mac(Part::Main))
    );
}
