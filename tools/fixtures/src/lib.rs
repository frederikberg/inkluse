//! A deterministic synthetic archive: one tenant, two importer devices,
//! entries of every kind the entry schema has, blobs, a redaction, a
//! rotation to generation 2 and a revoked device, written through the
//! client's writer into a folder vault.
//!
//! Everything derives from a seed: archive key, device keys, entry
//! plaintexts, blob secrets and ids, owner signatures. The sealed bytes of
//! entries and seals differ between runs, because the format draws entry
//! salts and SLH-DSA randomness from the operating system.
//!
//! The `raw` bytes of observations are synthetic: shaped like a backup frame
//! where the field table names the numbers. Chat items carry a text
//! ([`message_text`]) that a replica projects and indexes; their chat and
//! author numbers are not in the observation's references.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use inkluse_client::store::Store;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::writer::{DeviceWriter, WriterConfig};
use inkluse_core::keys::{ArchiveKey, DeviceId, KeySet, OwnerAnchor, ReaderKey, tenant_id};
use inkluse_core::primitives::Key;
use inkluse_core::proto::{self, ImportResult};
use inkluse_core::record::{HEADER_LEN, Pin, Position, rh};
use inkluse_core::sig::Signer;
use inkluse_core::statement::{pin_of, seal_note, sign_statement};
use inkluse_core::text::{TextKind, encode, hex_encode};
use inkluse_core::writer::RunEnd;
use inkluse_core::{Label, h2};
use prost::Message;
use serde_json::json;

#[cfg(feature = "signal-folder")]
pub mod signal_folder;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// The software name every open of the fixture carries.
pub const SOFTWARE: &str = "inkluse-fixtures 0.1.0";
/// 2026-12-01T00:00:00Z: the fixture's clock starts here.
pub const T0_MS: i64 = 1_796_083_200_000;
/// Fixture time between two entries.
pub const STEP_MS: i64 = 2 * 60 * 1000;

pub struct Params {
    pub seed: [u8; 32],
    /// Entries of the main device; the revoked device writes a tenth of it.
    pub entries: usize,
    /// Blobs among them (every one a media entry).
    pub blobs: usize,
}

impl Params {
    /// The archive the end-to-end checks use.
    pub fn standard() -> Self {
        Params {
            seed: *b"inkluse synthetic archive seed 1",
            entries: 3000,
            blobs: 12,
        }
    }
}

/// What was generated, for tests to compare against.
pub struct Fixture {
    /// The folder vault (pass as `--vault <dir>`).
    pub archive: PathBuf,
    pub owner_anchor: OwnerAnchor,
    pub read_key: String,
    pub anchor_text: String,
    /// Directory version 1: the read key's floor.
    pub floor: Pin,
    pub main_device: DeviceId,
    pub revoked_device: DeviceId,
    /// The revoked device's last valid seal.
    pub revoked_at: Position,
    /// Entries a reader verifies, by device, redacted ones included.
    pub main_entries: usize,
    pub revoked_entries_counting: usize,
    pub revoked_entries_after_seal: usize,
    /// `(device, position)` of every redacted entry.
    pub redacted: Vec<(DeviceId, Position)>,
    pub redacted_blob: [u8; 16],
    pub blob_ids: Vec<[u8; 16]>,
    /// The whole description, also written as `fixture.json`.
    pub manifest: serde_json::Value,
}

fn derive<const N: usize>(seed: &[u8; 32], what: &str) -> [u8; N] {
    let h = h2(Label::new("fixture")
        .field(seed)
        .field(what.as_bytes())
        .as_bytes());
    h[..N].try_into().expect("N ≤ 128")
}

fn device_signer(seed: &[u8; 32], name: &str) -> Signer {
    let part = |p: &str| -> [u8; 24] { derive(seed, &format!("{name}/{p}")) };
    Signer::from_seeds(
        &derive(seed, &format!("{name}/ed25519")),
        &[part("sha2-a"), part("sha2-b"), part("sha2-c")],
        &[part("shake-a"), part("shake-b"), part("shake-c")],
    )
}

struct Owner {
    signer: Signer,
    keys: KeySet,
    tenant: [u8; 16],
}

impl Owner {
    fn statement(
        &self,
        class: &str,
        name: &str,
        version: u64,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        Ok(
            sign_statement(&self.signer, &self.tenant, class, name, version, body, true)?
                .encode_to_vec(),
        )
    }
}

struct DeviceSpec<'a> {
    keys: KeySet,
    revoked_at: Option<(Position, [u8; 128])>,
    _name: &'a str,
}

fn directory(
    owner: &Owner,
    version: u64,
    generations: &[(u32, bool)],
    devices: &[DeviceSpec<'_>],
    prev: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let body = proto::Directory {
        owner: Some(owner.keys.to_proto()),
        generations: generations
            .iter()
            .map(|(n, active)| proto::Generation {
                number: *n,
                status: if *active {
                    proto::GenerationStatus::Active
                } else {
                    proto::GenerationStatus::Retired
                } as i32,
            })
            .collect(),
        devices: devices
            .iter()
            .map(|d| proto::Device {
                id: d.keys.device_id().to_vec().into(),
                role: proto::Role::Importer as i32,
                keys: Some(d.keys.to_proto()),
                watched: true,
                status: if d.revoked_at.is_some() {
                    proto::DeviceStatus::Revoked
                } else {
                    proto::DeviceStatus::Active
                } as i32,
                revoked_at: d.revoked_at.map(|(p, r)| {
                    proto::device::RevokedAt::LastValidSeal(proto::RecordRef {
                        r#gen: p.generation,
                        epoch: p.epoch,
                        seq: p.seq,
                        record_hash: r.to_vec().into(),
                    })
                }),
                enrolled_at_ms: T0_MS,
            })
            .collect(),
        issued_at_ms: T0_MS + version as i64,
        prev_hash: prev.map(|b| h2(b).to_vec()).unwrap_or_default().into(),
    }
    .encode_to_vec();
    owner.statement("directory", "main", version, body)
}

fn stable_ids(seed: &[u8; 32], i: usize) -> proto::StableId {
    use proto::stable_id::Id;
    let id = match i % 11 {
        0 => Id::Aci(derive::<16>(seed, &format!("aci/{i}")).to_vec().into()),
        1 => Id::Pni(derive::<16>(seed, &format!("pni/{i}")).to_vec().into()),
        2 => Id::E164(format!("+4924100{:05}", i % 100_000)),
        3 => Id::Group(derive::<32>(seed, &format!("group/{i}")).to_vec().into()),
        4 => Id::DistributionList(derive::<16>(seed, &format!("dl/{i}")).to_vec().into()),
        5 => Id::CallLink(derive::<32>(seed, &format!("link/{i}")).to_vec().into()),
        6 => Id::Self_(true),
        7 => Id::ReleaseNotes(true),
        8 => Id::DeletedContact(true),
        9 => Id::Username(format!("synthetic.{i:04}")),
        _ => Id::CustomColor(derive::<32>(seed, &format!("color/{i}")).to_vec().into()),
    };
    proto::StableId { id: Some(id) }
}

/// A protobuf field: tag and length-delimited content, or a varint.
fn field_bytes(num: u32, content: &[u8], out: &mut Vec<u8>) {
    varint(u64::from(num) << 3 | 2, out);
    varint(content.len() as u64, out);
    out.extend_from_slice(content);
}

fn field_varint(num: u32, v: u64, out: &mut Vec<u8>) {
    varint(u64::from(num) << 3, out);
    varint(v, out);
}

fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// The text of chat item `i`; its last word is unique and no prefix of
/// another's.
pub fn message_text(i: usize) -> String {
    format!("synthetic message {i} k{i:07}")
}

/// Synthetic frame bytes: a chat item (chatId 1, authorId 2, dateSent 3 and
/// standardMessage 11 with text 2, body 1) inside field 4 of a frame.
fn synthetic_chat_item(i: usize, sent: i64) -> Vec<u8> {
    let mut text = Vec::new();
    field_bytes(1, message_text(i).as_bytes(), &mut text);
    let mut standard = Vec::new();
    field_bytes(2, &text, &mut standard);
    let mut item = Vec::new();
    field_varint(1, (i % 7) as u64 + 1, &mut item);
    field_varint(2, (i % 5) as u64 + 1, &mut item);
    field_varint(3, sent as u64, &mut item);
    field_bytes(11, &standard, &mut item);
    let mut frame = Vec::new();
    field_bytes(4, &item, &mut frame);
    frame
}

fn observation(
    seed: &[u8; 32],
    account: &[u8; 16],
    i: usize,
    now: i64,
    run: usize,
) -> proto::Entry {
    use proto::{LocalRefKind, RawKind, Source};
    let (source, raw_kind, raw) = match i % 20 {
        0 => {
            let mut b = Vec::new();
            field_varint(1, 1, &mut b);
            field_varint(2, now as u64, &mut b);
            (Source::SignalBackup, RawKind::BackupInfo, b)
        }
        1 => (
            Source::SignalExport,
            RawKind::ExportLine,
            format!("{{\"synthetic\":true,\"line\":{i}}}").into_bytes(),
        ),
        _ => (
            Source::SignalBackup,
            RawKind::BackupFrame,
            synthetic_chat_item(i, now),
        ),
    };
    let refs = [
        LocalRefKind::Recipient,
        LocalRefKind::Chat,
        LocalRefKind::CustomColor,
        LocalRefKind::Unspecified,
    ]
    .iter()
    .enumerate()
    .map(|(k, kind)| proto::LocalRef {
        kind: *kind as i32,
        local_id: (i * 4 + k) as u64,
        stable: Some(stable_ids(seed, i + k)),
    })
    .collect();
    proto::Entry {
        kind: Some(proto::entry::Kind::Observation(proto::Observation {
            source: source as i32,
            raw_kind: raw_kind as i32,
            account_id: account.to_vec().into(),
            raw: raw.into(),
            observed_at_ms: now,
            identity: derive::<64>(seed, &format!("identity/{i}")).to_vec().into(),
            canonical_table: 1,
            refs,
            snapshot: format!("signal-backup-synthetic-{run:03}"),
            stripped: if i % 13 == 0 {
                vec!["Contact.profileKey".into()]
            } else {
                Vec::new()
            },
            message_ordinal: 0,
        })),
    }
}

/// An entry a replica projects as a searchable message: chat item `i`
/// carrying [`message_text`], sent at `sent_ms`; for tests that write their
/// own streams.
pub fn message_entry(seed: &[u8; 32], i: usize, sent_ms: i64) -> Vec<u8> {
    let mut e = observation(seed, &derive(seed, "account"), i, sent_ms, 0);
    if let Some(proto::entry::Kind::Observation(o)) = &mut e.kind {
        o.source = proto::Source::SignalBackup as i32;
        o.raw_kind = proto::RawKind::BackupFrame as i32;
        o.raw = synthetic_chat_item(i, sent_ms).into();
    }
    e.encode_to_vec()
}

fn import_report(
    seed: &[u8; 32],
    run: usize,
    started: i64,
    now: i64,
    written: u64,
) -> proto::Entry {
    proto::Entry {
        kind: Some(proto::entry::Kind::ImportReport(proto::ImportReport {
            started_at_ms: started,
            finished_at_ms: now,
            snapshot: format!("signal-backup-synthetic-{run:03}"),
            snapshot_created_at_ms: started,
            observations_written: written,
            observations_known: written / 3,
            media_written: 1,
            media_referenced: 2,
            media_missing: 1,
            chats: (0..3)
                .map(|c| proto::ChatCount {
                    chat: Some(stable_ids(seed, c)),
                    messages: 10 + c as u64,
                    first_sent_ms: started,
                    last_sent_ms: now,
                    timed_messages: c as u64,
                    skipped_by_policy: 0,
                })
                .collect(),
            skipped: vec![proto::Skipped {
                what: "synthetic frame".into(),
                reason: "kept out by the fixture".into(),
                count: 1,
            }],
            dry_run: run == 0,
            ..Default::default()
        })),
    }
}

/// Blob sizes: empty, small, one chunk exactly, just above one chunk, and
/// small ones after that.
fn blob_size(k: usize) -> usize {
    match k {
        0 => 0,
        1 => 3,
        2 => 1 << 20,
        3 => (1 << 20) + 17,
        _ => 200 + 97 * k,
    }
}

fn blob_file(seed: &[u8; 32], k: usize) -> Vec<u8> {
    let pattern: [u8; 64] = derive(seed, &format!("blob-content/{k}"));
    (0..blob_size(k))
        .map(|i| pattern[i % 64] ^ (i / 64) as u8)
        .collect()
}

/// Generates the archive under `out` (which must not hold one yet): the
/// folder vault in `out/archive`, writer state in `out/state`, and
/// `fixture.json`, `read-key.txt`, `anchor.txt` beside them.
pub fn generate(out: &Path, p: &Params) -> Result<Fixture, Error> {
    let seed = &p.seed;
    let root = ArchiveKey::from_bytes(derive(seed, "archive-key"));
    let signer = root.authority().owner_signer();
    let keys = signer.key_set();
    let oa = keys.owner_anchor();
    let owner = Owner {
        signer,
        keys,
        tenant: tenant_id(&oa),
    };
    let rk1 = root.reader_key(1)?;
    let rk2 = root.reader_key(2)?;
    let main = device_signer(seed, "main");
    let thief = device_signer(seed, "revoked");
    let (main_id, thief_id) = (main.key_set().device_id(), thief.key_set().device_id());
    let account: [u8; 16] = derive(seed, "account");

    let archive = out.join("archive");
    let store = FolderStore::create(&archive, &oa, FolderMode::Vault)?;
    let specs = |revoked: Option<(Position, [u8; 128])>| {
        vec![
            DeviceSpec {
                keys: main.key_set(),
                revoked_at: None,
                _name: "main",
            },
            DeviceSpec {
                keys: thief.key_set(),
                revoked_at: revoked,
                _name: "revoked",
            },
        ]
    };
    let d1 = directory(&owner, 1, &[(1, true)], &specs(None), None)?;
    store.put_statement(&d1)?;
    let floor = pin_of(&proto::Statement::decode(d1.as_slice())?);

    let config = WriterConfig {
        software: SOFTWARE.into(),
        batch_bytes: 64 * 1024,
        // The fixtures' runs seal by what stands unsealed only.
        seal_every_ms: i64::MAX,
    };
    let state = out.join("state");
    DeviceWriter::init(&state.join("main"))?;
    DeviceWriter::init(&state.join("revoked"))?;

    // The device to be revoked: a few entries, its last valid seal, then
    // more that a revocation will cut.
    let mut now = T0_MS;
    let thief_n = (p.entries / 10).max(4);
    let (cut, cut_rh, after_seal) = {
        let mut w = DeviceWriter::open(
            &state.join("revoked"),
            &store,
            &thief,
            vec![rk1.clone()],
            config.clone(),
        )?;
        w.set_source(now, ImportResult::Ok)?;
        let before = thief_n / 2;
        for i in 0..before {
            now += STEP_MS;
            w.append(
                &observation(seed, &account, 100_000 + i, now, 0).encode_to_vec(),
                now,
            )?;
        }
        now += STEP_MS;
        w.finish(RunEnd::Finished, now)?;
        let head = store.stream_head(&thief_id)?.ok_or("no stream")?;
        let cut = head.last_position().ok_or("empty stream")?;
        let seal = last_record(&store, &thief_id)?;
        for i in before..thief_n {
            now += STEP_MS;
            w.append(
                &observation(seed, &account, 100_000 + i, now, 0).encode_to_vec(),
                now,
            )?;
        }
        now += STEP_MS;
        w.flush(now)?;
        (cut, rh(&seal)?, thief_n - before)
    };

    // The main device, generation 1: import runs of observations and media,
    // each ending in an import report and the run's closing seal.
    let mut w = DeviceWriter::open(
        &state.join("main"),
        &store,
        &main,
        vec![rk1.clone()],
        config.clone(),
    )?;
    let mut blob_ids = Vec::new();
    let mut main_entries = 0;
    let half = p.entries / 2;
    // Import runs: each ends in an import report.
    let run_len = (p.entries / 6).max(10);
    let write_run = |w: &mut DeviceWriter<'_>,
                     from: usize,
                     to: usize,
                     now: &mut i64,
                     blob_ids: &mut Vec<[u8; 16]>,
                     main_entries: &mut usize|
     -> Result<(), Error> {
        let mut started = *now;
        let blob_every = (p.entries / p.blobs.max(1)).max(1);
        for i in from..to {
            *now += STEP_MS;
            let run = i / run_len;
            let ends_run = i % run_len == run_len - 1;
            let entry = if ends_run {
                let e = import_report(seed, run, started, *now, run_len as u64);
                w.set_source(started, ImportResult::Ok)?;
                started = *now;
                e
            } else if i % blob_every == blob_every / 2 && blob_ids.len() < p.blobs {
                let k = blob_ids.len();
                let file = blob_file(seed, k);
                let id: [u8; 16] = derive(seed, &format!("blob-id/{k}"));
                let r = w.put_blob_with(
                    &mut Cursor::new(file),
                    Key::from_bytes(derive(seed, &format!("blob-secret/{k}"))),
                    id,
                )?;
                blob_ids.push(id);
                proto::Entry {
                    kind: Some(proto::entry::Kind::Media(proto::Media {
                        blob: Some(r.to_proto()),
                        account_id: account.to_vec().into(),
                        signal_media_name: format!("synthetic-media-{k}"),
                        mime_type: if k % 2 == 0 {
                            "image/jpeg"
                        } else {
                            "application/pdf"
                        }
                        .into(),
                        file_name: format!("file-{k}.bin"),
                        thumbnail: if k == 1 {
                            vec![0xff, 0xd8, 0xff].into()
                        } else {
                            Vec::new().into()
                        },
                        observed_at_ms: *now,
                        ..Default::default()
                    })),
                }
            } else {
                observation(seed, &account, i, *now, run)
            };
            w.append(&entry.encode_to_vec(), *now)?;
            *main_entries += 1;
            if ends_run {
                w.finish(RunEnd::Finished, *now)?;
            }
        }
        w.flush(*now)?;
        Ok(())
    };
    w.set_source(now, ImportResult::None)?;
    write_run(&mut w, 0, half, &mut now, &mut blob_ids, &mut main_entries)?;
    // Two entries to redact: one observation, one media entry with its blob.
    let main_records = all_records(&store, &main_id)?;
    let mut picked: Vec<(Position, Vec<u8>, bool)> = Vec::new();
    let mut redacted_blob = [0u8; 16];
    for r in &main_records {
        let h = inkluse_core::record::Header::parse(r)?;
        if h.kind != inkluse_core::record::Kind::Entry {
            continue;
        }
        let ek = inkluse_core::chain::ChainKey::at(rk1.writer_key(&main_id), h.epoch).epoch_key(
            &owner.tenant,
            &main_id,
            h.generation,
        );
        let plain = inkluse_core::entry::open_entry(&ek, r)?;
        let media_blob = match proto::Entry::decode(plain.as_slice())?.kind {
            Some(proto::entry::Kind::Media(m)) => m.blob.map(|b| b.id.to_vec()),
            _ => None,
        };
        let is_media = media_blob.is_some();
        let want = if picked.is_empty() {
            !is_media && h.seq > 3
        } else {
            is_media
        };
        if want {
            picked.push((h.position(), r.clone(), is_media));
            if let Some(id) = media_blob {
                redacted_blob = id.as_slice().try_into()?;
            }
        }
        if picked.len() == 2 {
            break;
        }
    }
    let note = proto::RedactionNote {
        messages: vec![proto::MessageIdentity {
            chat: Some(stable_ids(seed, 1)),
            author: Some(stable_ids(seed, 2)),
            sent_time_ms: T0_MS,
        }],
        identities: vec![derive::<64>(seed, "identity/redacted").to_vec().into()],
        file_hashes: vec![],
    }
    .encode_to_vec();
    let redaction = proto::Redaction {
        targets: picked
            .iter()
            .map(|(pos, r, _)| proto::RedactionTarget {
                device: main_id.to_vec().into(),
                r#gen: pos.generation,
                epoch: pos.epoch,
                seq: pos.seq,
                body_hash: h2(&r[HEADER_LEN..]).to_vec().into(),
            })
            .collect(),
        blob_ids: vec![redacted_blob.to_vec().into()],
        wall_time_ms: now,
        note_gen: 1,
        sealed_note: seal_note(&rk1, &owner.tenant, "1", &note)?.into(),
    }
    .encode_to_vec();
    store.put_statement(&owner.statement("redaction", "1", 1, redaction)?)?;

    // Rotation: generation 2 active; the main writer closes 1 with a seal.
    let d2 = directory(
        &owner,
        2,
        &[(1, false), (2, true)],
        &specs(None),
        Some(&proto::Statement::decode(d1.as_slice())?.body),
    )?;
    store.put_statement(&d2)?;
    drop(w);
    let mut w = DeviceWriter::open(
        &state.join("main"),
        &store,
        &main,
        vec![rk1.clone(), rk2.clone()],
        config.clone(),
    )?;
    now += STEP_MS;
    w.start(now)?;
    write_run(
        &mut w,
        half,
        p.entries,
        &mut now,
        &mut blob_ids,
        &mut main_entries,
    )?;

    // Revocation of the second device at its last valid seal.
    let d3 = directory(
        &owner,
        3,
        &[(1, false), (2, true)],
        &specs(Some((cut, cut_rh))),
        Some(&proto::Statement::decode(d2.as_slice())?.body),
    )?;
    store.put_statement(&d3)?;
    now += STEP_MS;
    w.start(now)?;
    now += STEP_MS;
    w.finish(RunEnd::Finished, now)?;

    let read_key = proto::ReadKey {
        owner_anchor: oa.to_vec().into(),
        vault: String::new(),
        keys: [&rk1, &rk2]
            .iter()
            .map(|k: &&ReaderKey| proto::GenerationKey {
                generation: k.generation(),
                reader_key: k.as_bytes().to_vec().into(),
            })
            .collect(),
        floor: Some(floor.to_proto()),
        issued_at_ms: T0_MS,
    }
    .encode_to_vec();
    let read_key = encode(TextKind::ReadKey, &read_key)?;
    let anchor_text = encode(TextKind::OwnerAnchor, &oa)?;
    let redacted: Vec<(DeviceId, Position)> =
        picked.iter().map(|(p, _, _)| (main_id, *p)).collect();
    let revoked_entries_counting = thief_n - after_seal;
    let manifest = json!({
        "format": "inkluse-fixture-1",
        "seed": hex_encode(seed),
        "owner_anchor": hex_encode(&oa),
        "anchor": anchor_text,
        "floor": {"version": floor.version, "body_hash": hex_encode(&floor.body_hash)},
        "directory_versions": 3,
        "generations": [1, 2],
        "devices": {
            "main": {"id": hex_encode(&main_id), "entries": main_entries},
            "revoked": {
                "id": hex_encode(&thief_id),
                "last_valid_seal": [cut.generation, cut.epoch, cut.seq],
                "entries_counting": revoked_entries_counting,
                "entries_after_seal": after_seal,
            },
        },
        "redacted": redacted.iter().map(|(_, p)| [p.generation, p.epoch, p.seq]).collect::<Vec<_>>(),
        "redacted_blob": hex_encode(&redacted_blob),
        "blobs": blob_ids.iter().map(|b| hex_encode(b)).collect::<Vec<_>>(),
        "raw_is_synthetic": true,
        "clock": {"start_ms": T0_MS, "end_ms": now},
    });
    std::fs::write(
        out.join("fixture.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    std::fs::write(out.join("read-key.txt"), format!("{read_key}\n"))?;
    std::fs::write(out.join("anchor.txt"), format!("{anchor_text}\n"))?;
    Ok(Fixture {
        archive,
        owner_anchor: oa,
        read_key,
        anchor_text,
        floor,
        main_device: main_id,
        revoked_device: thief_id,
        revoked_at: cut,
        main_entries,
        revoked_entries_counting,
        revoked_entries_after_seal: after_seal,
        redacted,
        redacted_blob,
        blob_ids,
        manifest,
    })
}

/// What decides the bytes of an archive besides its parameters: this
/// generator, the client and core writers, and the format. A change to any
/// of them is a new cache entry.
const CACHE_INPUTS: &[&[u8]] = &[
    include_bytes!("lib.rs"),
    include_bytes!("../../../crates/client/src/writer.rs"),
    include_bytes!("../../../crates/client/src/store/folder.rs"),
    include_bytes!("../../../crates/client/src/store/segment.rs"),
    include_bytes!("../../../crates/core/src/writer.rs"),
    include_bytes!("../../../spec/format.md"),
    include_bytes!("../../../spec/proto/inkluse/v1/common.proto"),
    include_bytes!("../../../spec/proto/inkluse/v1/entry.proto"),
    include_bytes!("../../../spec/proto/inkluse/v1/record.proto"),
    include_bytes!("../../../spec/proto/inkluse/v1/statement.proto"),
    include_bytes!("../../../spec/proto/inkluse/v1/text.proto"),
];

fn cache_key(p: &Params) -> String {
    let mut l = Label::new("fixture-cache")
        .field(&p.seed)
        .u64(p.entries as u64)
        .u64(p.blobs as u64);
    for input in CACHE_INPUTS {
        l = l.field(&h2(input));
    }
    hex_encode(&inkluse_core::h2t::<16>(l.as_bytes()))
}

/// The archive for `p`, generated once under `cache` and reused by every
/// later call with the same parameters (`cache/inkluse-fixtures/<key>`).
/// Tests pass `env!("CARGO_TARGET_TMPDIR")`, so the archive lives under the
/// build's `target/` and goes with `cargo clean`. Callers only read it; one
/// that writes copies it first ([`copy_archive`]).
pub fn cached(cache: &Path, p: &Params) -> Result<Fixture, Error> {
    let parent = cache.join("inkluse-fixtures");
    let dir = parent.join(cache_key(p));
    if dir.join("fixture.json").exists() {
        return load(&dir);
    }
    std::fs::create_dir_all(&parent)?;
    let tmp = parent.join(format!(
        "{}.partial-{}",
        cache_key(p),
        hex_encode(&inkluse_core::primitives::os_random::<8>())
    ));
    let made = generate(&tmp, p).and_then(|_| {
        // Another process may have finished the same archive meanwhile.
        match std::fs::rename(&tmp, &dir) {
            Ok(()) => Ok(()),
            Err(_) if dir.join("fixture.json").exists() => Ok(()),
            Err(e) => Err(e.into()),
        }
    });
    if tmp.exists() {
        std::fs::remove_dir_all(&tmp)?;
    }
    made?;
    load(&dir)
}

/// Reads back an archive [`generate`] wrote under `out`.
pub fn load(out: &Path) -> Result<Fixture, Error> {
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("fixture.json"))?)?;
    let text = |file: &str| -> Result<String, Error> {
        Ok(std::fs::read_to_string(out.join(file))?.trim().to_owned())
    };
    let bytes = |v: &serde_json::Value| -> Result<Vec<u8>, Error> {
        Ok(inkluse_core::text::hex_decode(
            v.as_str().ok_or("fixture.json: a hex field")?,
        )?)
    };
    let id =
        |v: &serde_json::Value| -> Result<[u8; 16], Error> { Ok(bytes(v)?.as_slice().try_into()?) };
    let count = |v: &serde_json::Value| -> Result<usize, Error> {
        Ok(v.as_u64().ok_or("fixture.json: a count")? as usize)
    };
    let position = |v: &serde_json::Value| -> Result<Position, Error> {
        let n = |i: usize| -> Result<u32, Error> {
            Ok(v[i].as_u64().ok_or("fixture.json: a position")? as u32)
        };
        Ok(Position {
            generation: n(0)?,
            epoch: n(1)?,
            seq: n(2)?,
        })
    };
    let main = &manifest["devices"]["main"];
    let revoked = &manifest["devices"]["revoked"];
    let main_device = id(&main["id"])?;
    Ok(Fixture {
        archive: out.join("archive"),
        owner_anchor: bytes(&manifest["owner_anchor"])?.as_slice().try_into()?,
        read_key: text("read-key.txt")?,
        anchor_text: text("anchor.txt")?,
        floor: Pin {
            version: manifest["floor"]["version"]
                .as_u64()
                .ok_or("fixture.json: floor")?,
            body_hash: bytes(&manifest["floor"]["body_hash"])?
                .as_slice()
                .try_into()?,
        },
        main_device,
        revoked_device: id(&revoked["id"])?,
        revoked_at: position(&revoked["last_valid_seal"])?,
        main_entries: count(&main["entries"])?,
        revoked_entries_counting: count(&revoked["entries_counting"])?,
        revoked_entries_after_seal: count(&revoked["entries_after_seal"])?,
        redacted: manifest["redacted"]
            .as_array()
            .ok_or("fixture.json: redacted")?
            .iter()
            .map(|p| Ok((main_device, position(p)?)))
            .collect::<Result<_, Error>>()?,
        redacted_blob: id(&manifest["redacted_blob"])?,
        blob_ids: manifest["blobs"]
            .as_array()
            .ok_or("fixture.json: blobs")?
            .iter()
            .map(id)
            .collect::<Result<_, Error>>()?,
        manifest,
    })
}

/// Copies a fixture's archive to `to`, for a caller that writes into it.
pub fn copy_archive(f: &Fixture, to: &Path) -> Result<PathBuf, Error> {
    fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(to)?;
        for e in std::fs::read_dir(from)? {
            let e = e?;
            let target = to.join(e.file_name());
            if e.file_type()?.is_dir() {
                copy(&e.path(), &target)?;
            } else {
                std::fs::copy(e.path(), &target)?;
            }
        }
        Ok(())
    }
    copy(&f.archive, to)?;
    Ok(to.to_path_buf())
}

fn all_records(store: &FolderStore, device: &DeviceId) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = Vec::new();
    let mut after = String::new();
    loop {
        let page = store.list_records(&after, 10_000)?;
        if page.records.is_empty() {
            break;
        }
        for s in page.records {
            if let inkluse_client::store::Served::Record(r) = s {
                if inkluse_core::record::Header::parse(&r)?.device == *device {
                    out.push(r);
                }
            }
        }
        after = page.next_cursor;
    }
    Ok(out)
}

fn last_record(store: &FolderStore, device: &DeviceId) -> Result<Vec<u8>, Error> {
    all_records(store, device)?
        .pop()
        .ok_or_else(|| "no records".into())
}
