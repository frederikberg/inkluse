# Signal's backup folder, as read

What Inkluse reads of the backup folder Signal writes on the phone, and the rules
[`crates/signal-backup`](../crates/signal-backup/) applies to it. Signal publishes no specification
of this folder; every fact below names the place in Signal's source it was read from, or says
**inferred** where it was not read there. Decoding the frames of `main` is the field table's
business ([`field-table.md`](field-table.md)), not this document's.

Sources, by the abbreviation used below:

- **iOS**: [Signal-iOS](https://github.com/signalapp/Signal-iOS) at commit
  `8bbac7867195482f5f91d51aa5f2d93d323adeda`. Paths under `SignalServiceKit/` unless they start
  with `Signal/`.
- **libsignal**: [libsignal](https://github.com/signalapp/libsignal) at tag `v0.110.0`, commit
  `8e12b1526f34313ca1d5a59dcea355e47caecde8`, the pin of the field table. Paths under `rust/`.
- **Android**: [Signal-Android](https://github.com/signalapp/Signal-Android); file and line as
  given, the commit they were read at not recorded.

`HKDF(ikm, info, n)` is HKDF-SHA-256 (RFC 5869) without salt, `n` bytes of output. `‖` is
concatenation.

## Keys

| Key | Derivation | Source |
|---|---|---|
| backup key `K` | `HKDF(AEP, "20240801_SIGNAL_BACKUP_KEY", 32)`, the AEP as its 64 ASCII bytes | libsignal `account-keys/src/backup.rs` `derive_from_account_entropy_pool` |
| metadata key | `HKDF(K, "20241011_SIGNAL_LOCAL_BACKUP_METADATA_KEY", 32)` | libsignal `account-keys/src/backup.rs` `derive_local_backup_metadata_key`; iOS `Protos/Backups/LocalBackup.proto` |
| `main` keys | `HKDF(K, "20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:" ‖ backupId, 64)`: bytes 0–31 the HMAC key, 32–63 the AES key | libsignal `message-backup/src/key.rs` `MessageBackupKey::derive` without a forward-secrecy token; iOS `Backups/Archiving/BackupPurpose.swift` (`localExport` and `local` pass none) |
| backup id | `HKDF(K, "20241024_SIGNAL_BACKUP_ID:" ‖ ACI, 16)`; the reader takes it from `metadata` instead, so the account is not an input | libsignal `account-keys/src/backup.rs` `derive_backup_id` |

The backup does not name its own account. The backup id stands for it: it is derived from the
backup key and the account, and it changes when the recovery key does.
| attachment key | `FilePointer.LocatorInfo.localKey`, 64 bytes: 0–31 the AES key, 32–63 the HMAC key | iOS `Cryptography/Cryptography.swift` `AttachmentKey` |

**The recovery key** Signal shows is the account entropy pool (AEP): 64 characters of `a`–`z` and
`0`–`9` (libsignal `account-keys/src/lib.rs` `AccountEntropyPool`). iOS displays it uppercased in
groups of four, with `=` for `0` and `#` for `O` (iOS `Signal/Backups/RecoveryKey/DisplayableAccountEntropyPool.swift`,
`AccountEntropyPoolTextView.swift`), and reads it back by dropping whitespace, mapping `=` and `#`
back and lowercasing (the same files and `Account/AccountEntropyPool.swift`). The reader does the
same: whitespace is dropped, `=` is `0`, `#` is `o`, letters are lowercased, and anything else, or a
count other than 64, is refused. How Signal-Android displays it: not read.

## Layout

```
SignalBackups/
    files/<first two characters of name>/<name>     every attachment, shared by snapshots
    signal-backup-<yyyy-MM-dd-HH-mm-ss>/            one snapshot
        metadata
        main
        files
```

- The folder names `SignalBackups`, `files`, `main`, `metadata` and the prefix `signal-backup-`;
  the date in `yyyy-MM-dd-HH-mm-ss`, UTC (iOS `Backups/LocalFileBackup/LocalFileBackupManager.swift`
  `FileStructure`). A person picks the folder that holds `SignalBackups`; the reader also accepts
  `SignalBackups` itself, recognised by a `files` folder or a snapshot in it (**inferred**).
- A snapshot is a folder named exactly `signal-backup-` and a valid date; anything after the date,
  such as Android's `-tmp` (below), makes it something else. Snapshot names are not authenticated.
- iOS keeps the newest two snapshots, by name, and deletes attachment files no kept snapshot's
  `files` lists (iOS `LocalFileBackupManager.swift`, `maxAllowedNumberOfBackups` and the pruning
  after it).

### When a snapshot is complete

- iOS copies `main`, writes `metadata`, then writes every queued attachment into `files/`, and the
  snapshot's own `files` manifest last; a cancelled run leaves a snapshot with `main` and
  `metadata` and no manifest (iOS `Backups/LocalFileBackup/LocalFileBackupExportJob.swift` `_run`,
  `LocalFileBackupManager.swift` `copyBackupToDisk`, `writeQueuedAttachmentsToDisk`).
- A cut-off iOS export resumes into the same snapshot folder: the job records the folder's name
  once `main` is copied (`ResumptionPoint.postBackupFileCopy(directoryName:)`) and the next attempt
  writes the attachments and the manifest there, so the manifest of a snapshot may appear runs
  after its `main` (iOS `LocalFileBackupExportJob.swift` `_run`).
- iOS writes each attachment file directly under its final name and skips a name that exists
  already, whatever its size, listing it in the manifest all the same
  (`LocalFileBackupManager.swift` `writeQueuedAttachmentsToDisk`, the `existingFiles` check). A
  file cut off mid-write by a killed export therefore stays truncated and is listed: the reader
  finds it damaged.
- Android writes `metadata`, then `main` while it writes attachments, then the manifest, all inside
  `signal-backup-<date>-tmp`, and renames the folder at the end (Android `LocalArchiver.kt` lines
  69–127, `ArchiveFileSystem.kt` lines 56, 283, 428).

So a snapshot is **complete** when its `files` exists. One without it is **media pending** when its
`metadata` reads and its `main` authenticates: its text is final, its attachments are not all
written. Otherwise it is **not ready**: a missing file or a MAC that does not match in a snapshot
without its manifest means Signal is still writing it, not that it is damaged. With the manifest
present, the same failures are errors.

The newest snapshot is the one whose authenticated `BackupInfo.backupTimeMs` is greatest, not the
one with the latest name: a name is not authenticated, and an old snapshot copied in under a later
name would otherwise win.

## `metadata`

```proto
message Metadata {
  message EncryptedBackupId {
    bytes iv = 1;           // 12 bytes
    bytes encryptedId = 2;  // AES-256-CTR(metadata key, iv ‖ 0x00000000, backup id)
  }
  uint32 version = 1;
  EncryptedBackupId backupId = 2;
}
```

From iOS `Protos/Backups/LocalBackup.proto`; written and read in iOS `LocalFileBackupManager.swift`
`buildMetadataProto` and `verifyVersionAndReadBackupId`. The counter block is the IV followed by a
32-bit counter starting at 0; the backup id is one block. Version 1 is the only one
(`localBackupVersion`); iOS refuses a greater version and so does the reader. The reader also
refuses an IV of another length than 12 bytes (as iOS does), a backup id of another length than 16
bytes, and a `metadata` file over 4096 bytes (**inferred** bounds; Signal's is a few dozen bytes).
Nothing in `metadata` authenticates the id: a wrong backup key yields another id and `main` fails
its MAC (the proto's own comment).

## `main`

```
main = IV (16) ‖ AES-256-CBC(AES key, IV, PKCS#7(gzip(frames) ‖ zero padding)) ‖ HMAC-SHA-256(HMAC key, IV ‖ ciphertext)
frames = varint(len(BackupInfo)) ‖ BackupInfo ‖ { varint(len(Frame)) ‖ Frame }
```

- The order of the layers: gzip, AES-256-CBC with PKCS #7 and a random IV written first, HMAC
  appended (iOS `Backups/Archiving/FileStreams/BackupArchiveProtoStreamProvider.swift`,
  `Util/StreamTransform/Output/EncryptingStreamTransform.swift`, `HmacStreamTransform.swift`).
- Zero bytes follow the gzip stream (iOS `Util/StreamTransform/GzipStreamTransform.swift`, the
  padding at the end of the stream; its size from libsignal `message-backup/src/padding.rs`,
  `padding_size`, at least 64 KiB in all). libsignal's reader reads past it into the MAC (libsignal
  `message-backup/src/frame.rs` `verify_hmac`). The reader reads one gzip member, then requires
  every byte after it to be zero.
- A backup on the device has no forward-secrecy header (iOS `BackupPurpose.swift`: `localExport`
  has no `metadataHeader`). A file starting with `SBACKUP\x01` (libsignal
  `message-backup/src/frame/forward_secrecy.rs` `MAGIC_NUMBER`) is a backup made for Signal's
  servers, whose key needs a token held by Signal's service: the reader refuses it by name.
- The messages are varint-length-delimited protobuf, a `BackupInfo` first, then `Frame`s (libsignal
  `message-backup/src/parse.rs`, `lib.rs`; the schema in libsignal
  `message-backup/src/proto/backup.proto`, vendored in [`crates/model/libsignal`](../crates/model/libsignal/)).
  `BackupInfo.backupTimeMs` is field 2.

**Authentication.** Opening a snapshot opens `main` once and keeps that handle for every later
read. It reads the whole file through the HMAC and compares with its last 32 bytes before using a
byte of it, as libsignal (`frame.rs` `FramesReader::new`) and iOS
(`BackupArchiveProtoStreamProvider.swift` `validateBackupHMAC`) do. Every later pass over the frames
recomputes the MAC as it decrypts and, at its end, requires both the computed MAC and the file's
last 32 bytes to equal the MAC recorded when it opened; a pass that ends otherwise is refused as a
whole. A pass counts only when it reached its end.

The MAC is also the snapshot's fingerprint: its last 32 bytes, read without reading the file. A
caller that authenticated a snapshot before may open it again by that tag; the reading of the whole
file on opening is then skipped, and the first pass is the authentication.

**Limits** (**inferred**), checked before anything is allocated for what they bound: a length
prefix of at most 10 bytes; a frame and the decompressed total of one pass at most what the
caller's configuration states. A length prefix that ends early or a frame that runs past the stream
is refused.

## `files`, the manifest

Varint-length-delimited `FilesFrame` messages, one per attachment file the snapshot uses:

```proto
message FilesFrame {
  oneof item {
    string mediaName = 1;
  }
}
```

From iOS `Protos/Backups/LocalBackup.proto`; written in `LocalFileBackupManager.swift`
`writeQueuedAttachmentsToDisk` (`prefixedWithVarintLength`), read when pruning. An entry without a
name is skipped, as iOS does. The manifest is not authenticated. The reader refuses an entry over
4096 bytes (**inferred**; a name is 64 characters).

## Attachment files

- Only attachments downloaded on the phone and holding a local key are exported (iOS
  `LocalFileBackupManager.swift`, the comment above the export queue). iOS keeps one local key per
  attachment row, 64 random bytes (iOS `Backups/LocalFileBackup/LocalFileBackupAttachmentMetadataStore.swift`
  line 46), Android one per plaintext hash (Android `AttachmentMetadataTable.kt` line 63). The same
  content under two keys is two files.
- The name: `hex(SHA-256(plaintextHash ‖ localKey))`, lowercase, no extension; the folder: its first
  two characters (iOS `Backups/LocalFileBackup/LocalFileBackupAttachmentNaming.swift`). Both inputs
  are in the frame that references the attachment (`FilePointer.LocatorInfo.plaintextHash`,
  `.localKey`), so the name is known before anything is opened. A new local key gives the same
  content a new name; what stays is `plaintextHash`, which the reader checks against the content.
- The file:

  ```
  file = IV (16) ‖ AES-256-CBC(AES key, IV, PKCS#7(content ‖ zero padding)) ‖ HMAC-SHA-256(HMAC key, IV ‖ ciphertext)
  ```

  re-encrypted with extra padding on export (iOS `LocalFileBackupManager.swift`, `reencryptFileHandle`
  with `applyExtraPadding: true`; the layout in iOS `Cryptography/Cryptography.swift`
  `_encryptAttachment`: zero bytes are added to the content before the PKCS #7 padding).
- The padded size is `floor(1.05^n)` for the smallest `n ≥ 129` with `floor(1.05^n)` at least the
  content's size (iOS `Attachments/PaddingBucket.swift`). The reader does not recompute it: it
  requires the bytes after the content to be zero, whatever their number.
- Signal's restore check, and the reader's: the MAC first, over the whole file; then the content
  decrypted, cut to `LocatorInfo.size` bytes, and its SHA-256 compared with
  `LocatorInfo.plaintextHash` (iOS `LocalFileBackupManager.swift` `_restoreLocalFileBackupAttachments`,
  `validateDownloadedContents` with `plaintextLength` and `.plaintextHash`). The reader opens the file
  once, checks the MAC, reads it again from the start through the same handle, and fails the read of
  the last content byte unless the content hashes right, the padding is zero and the MAC of this
  read equals the first one. A file the folder does not hold is reported as missing, apart from the
  other failures.

## Errors

An error names the rule that failed and which part of the folder it was about (`metadata`, `main`,
`files`, an attachment file). It carries no content, key, path or attachment name: errors end up in
diagnostics that people share.

## How agreement is checked

- libsignal's own encrypted test file (`legacy-account.binproto.encrypted`) read by the reader
  yields the same messages as libsignal's frame reader, with a `metadata` encrypted by libsignal's
  AES-CTR; libsignal's forward-secrecy file (`new-account.binproto.encrypted`) is refused.
- A `main` written by the writer half (`crates/signal-backup`, feature `writer`) from libsignal's
  canonical backup is read by libsignal's frame reader message for message and validated by its
  backup reader; the writer's `metadata` decrypts with libsignal's AES-CTR.
- Key derivations from a recovery key and the backup id agree with libsignal's.
- The `metadata` layout, the manifest, the attachment file format and the snapshot shapes are
  checked only against the writer half, which is built from the iOS source above; libsignal has no
  code for them.
