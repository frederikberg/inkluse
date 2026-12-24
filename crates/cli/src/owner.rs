//! The owner's commands on the archive key. The acts are
//! `inkluse_client::owner`'s; here is the I/O around them. Each builds on the
//! newest device list it verifies and refuses one below this computer's
//! memory. The archive key is read for the length of one command and kept
//! nowhere.

use inkluse_client::owner::{self, OtherAction, Owner, Place as ArchivePlace};
use inkluse_client::read_key::ReadKey;
use inkluse_client::status::Memory;
use inkluse_client::store::Served;
use inkluse_core::h2;
use inkluse_core::keys::{ArchiveKey, DeviceId};
use inkluse_core::primitives::os_random;
use inkluse_core::proto;
use inkluse_core::record::HEADER_LEN;
use inkluse_core::statement::{self, redaction_number, seal_note, sign_statement};
use inkluse_core::text::{TextKind, decode, hex_decode, hex_encode};
use prost::Message;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::config::Config;
use crate::fail::{Code, Fail, Result};
use crate::output::{emit, emit_beside, pairs, table};
use crate::read::iso;
use crate::secret::{Place, confirm};
use crate::vault::{self, Location};

/// How long a purge statement stays valid; the vault accepts at most 7 days.
const PURGE_VALID_MS: i64 = 3_600_000;

/// The configured vault for an owner command; `init` is how an owner
/// configures one, so its absence is a usage error here.
fn location(cfg: &Config) -> Result<Location> {
    let v = cfg.vault.as_deref().ok_or_else(|| {
        Fail::usage(
            "set `vault` in the configuration or pass --vault (an https:// address or a folder)",
        )
    })?;
    Location::parse(v)
}

/// The owner, the place and this computer's memory of the archive.
struct Acting {
    owner: Owner,
    key_text: Zeroizing<String>,
    loc: Location,
    place: Box<dyn ArchivePlace>,
    memory: Memory,
}

fn acting(cfg: &Config) -> Result<Acting> {
    let loc = location(cfg)?;
    let (owner, key_text) = vault::owner(cfg)?;
    if cfg.anchor.is_some() && vault::anchor(cfg)? != owner.owner_anchor {
        return Err(Fail::usage(
            "this archive key is another archive's than the one this computer is configured for",
        ));
    }
    let place = vault::place(cfg, &loc, &owner.owner_anchor, false, None)?;
    let memory = vault::memory(cfg, &owner.owner_anchor)?;
    Ok(Acting {
        owner,
        key_text,
        loc,
        place,
        memory,
    })
}

/// Saves the memory and writes the anchor into the configuration.
fn done(cfg: &Config, a: &Acting) -> Result<()> {
    vault::save_memory(cfg, &a.memory)?;
    cfg.write_archive(None, &a.owner.anchor_text())
}

fn alarm(e: inkluse_client::Error) -> Fail {
    match e {
        inkluse_client::Error::Alarm(why) => {
            Fail::new(Code::Rollback, format!("refusing to sign: {why}"))
        }
        other => other.into(),
    }
}

pub fn init(
    cfg: &Config,
    j: bool,
    key_to: &str,
    invite_from: Option<&str>,
    importer: bool,
) -> Result<Code> {
    let loc = location(cfg)?;
    let sink = Place::parse(key_to, "--archive-key-to")?;
    let device_key = crate::importer::device_key_path(cfg);
    if importer && device_key.exists() {
        return Err(Fail::usage(format!(
            "this computer imports into an archive already ({} exists)",
            device_key.display()
        )));
    }
    // Everything that can fail before a key exists, first.
    let invite = match (&loc, invite_from) {
        (Location::Http(url), spec) => {
            let invite = spec
                .map(|s| Place::parse(s, "--invite-from")?.read("the invite code"))
                .transpose()?;
            inkluse_client::store::http::TokenProvider::token(&vault::Tokens::new(cfg, url)?)?;
            invite
        }
        (Location::Folder(dir), None) => {
            if dir.join("inkluse-store.json").exists() {
                return Err(Fail::usage(format!(
                    "{} holds an archive already; init makes a new one",
                    dir.display()
                )));
            }
            None
        }
        (Location::Folder(_), Some(_)) => {
            return Err(Fail::usage("a folder vault takes no invite code"));
        }
    };
    let text = owner::new_archive_key();
    let o = Owner::from_text(&text)?;
    // The key leaves first: nothing is created that its owner cannot sign for.
    sink.write("the archive key", &text)?;
    let place = vault::place(
        cfg,
        &loc,
        &o.owner_anchor,
        true,
        invite.as_deref().map(|s| s.as_str()),
    )?;
    let mut memory = Memory::new(&o.owner_anchor);
    let now = inkluse_client::now_ms();
    let not_created = |e: inkluse_client::Error| {
        Fail::from(e).with_prefix(
            "the archive key was written, but the archive was not created; discard the key",
        )
    };
    let (directory_version, generation, device) = if importer {
        // The device key is stored before anything names it.
        let signer = inkluse_core::sig::Signer::generate();
        vault::write_private(&device_key, &signer.to_secret_bytes())?;
        let enrolled = owner::enrol(place.as_ref(), &o, &signer.key_set(), &[], &mut memory, now)
            .map_err(|e| {
            let _ = std::fs::remove_file(&device_key);
            not_created(e)
        })?;
        (
            enrolled.directory_version,
            enrolled.generation,
            Some(hex_encode(&enrolled.device_id)),
        )
    } else {
        let issued = owner::create(place.as_ref(), &o, &mut memory, now).map_err(not_created)?;
        (issued.directory_version, issued.generation, None)
    };
    vault::save_memory(cfg, &memory)?;
    cfg.write_archive(None, &o.anchor_text())?;
    let doc = json!({
        "vault": loc.address(),
        "owner_anchor": o.anchor_text(),
        "directory_version": directory_version,
        "generation": generation,
        "importer": device,
    });
    emit_beside(j, "init", doc, sink == Place::Std, |d| {
        pairs(
            d,
            &[
                "vault",
                "owner_anchor",
                "directory_version",
                "generation",
                "importer",
            ],
        ) + "The archive key went to where --archive-key-to named. Issue a read key with \
               `inkluse read-key --to …`.\n"
    });
    Ok(Code::Ok)
}

pub fn read_key(cfg: &Config, j: bool, to: &str) -> Result<Code> {
    let sink = Place::parse(to, "--to")?;
    let mut a = acting(cfg)?;
    let issued = owner::issue_read_key(
        a.place.as_ref(),
        &a.owner,
        &mut a.memory,
        inkluse_client::now_ms(),
    )
    .map_err(alarm)?;
    sink.write("the read key", &issued.read_key)?;
    done(cfg, &a)?;
    let doc = json!({
        "directory_version": issued.directory_version,
        "generation": issued.generation,
    });
    emit_beside(j, "read-key", doc, sink == Place::Std, |d| {
        format!(
            "A read key for every generation up to {} was written, at device list version {}.\n",
            d["generation"], d["directory_version"]
        )
    });
    Ok(Code::Ok)
}

pub fn rotate(cfg: &Config, j: bool, read_key_to: Option<&str>, yes: bool) -> Result<Code> {
    let sink = read_key_to
        .map(|t| Place::parse(t, "--read-key-to"))
        .transpose()?;
    let mut a = acting(cfg)?;
    confirm(
        "Start a new generation: every read key issued before reads nothing written from now on.",
        yes,
    )?;
    let issued = owner::rotate(
        a.place.as_ref(),
        &a.owner,
        &mut a.memory,
        inkluse_client::now_ms(),
    )
    .map_err(alarm)?;
    if let Some(s) = &sink {
        s.write("the read key", &issued.read_key)?;
    }
    done(cfg, &a)?;
    let doc = json!({
        "directory_version": issued.directory_version,
        "generation": issued.generation,
        "read_key_written": sink.is_some(),
    });
    emit_beside(j, "rotate", doc, sink == Some(Place::Std), |d| {
        pairs(d, &["generation", "directory_version", "read_key_written"])
            + "Replace the read key wherever it is kept with one issued now \
               (`inkluse read-key --to …` if it was not written).\n"
    });
    Ok(Code::Ok)
}

fn device_rows(state: &owner::ArchiveState) -> Vec<Value> {
    state
        .devices
        .iter()
        .map(|d| {
            json!({
                "device": hex_encode(&d.id),
                "enrolled_at_ms": d.enrolled_at_ms,
                "enrolled_at": iso(d.enrolled_at_ms),
                "watched": d.watched,
                "revoked": d.revoked,
                "last_checkpoint_at_ms": d.last_checkpoint_at_ms,
                "last_checkpoint_at": d.last_checkpoint_at_ms.map(iso),
                "last_seal_at_ms": d.last_seal_at_ms,
                "last_seal_at": d.last_seal_at_ms.map(iso),
                "last_seal": d.last_seal.map(|p| [p.generation, p.epoch, p.seq]),
                "records_after_last_seal": d.records_after_last_seal,
            })
        })
        .collect()
}

pub fn device_list(cfg: &Config, j: bool) -> Result<Code> {
    let mut a = acting(cfg)?;
    let state = owner::look(a.place.as_ref(), &a.owner, &mut a.memory).map_err(alarm)?;
    done(cfg, &a)?;
    let doc = json!({
        "directory_version": state.directory_version,
        "generation": state.generation,
        "devices": device_rows(&state),
    });
    emit(j, "device-list", doc, |d| {
        format!(
            "device list version {}, key generation {}\n",
            d["directory_version"], d["generation"]
        ) + &table(
            d["devices"].as_array().map(Vec::as_slice).unwrap_or(&[]),
            &[
                "device",
                "watched",
                "revoked",
                "enrolled_at",
                "last_checkpoint_at",
                "last_seal_at",
            ],
        )
    });
    Ok(Code::Ok)
}

fn device_id(hex: &str) -> Result<DeviceId> {
    hex_decode(hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Fail::usage(format!("`{hex}` is not a device id (32 hex characters)")))
}

pub fn device_retire(
    cfg: &Config,
    j: bool,
    device_hex: &str,
    lost: bool,
    no_valid_seal: bool,
    yes: bool,
) -> Result<Code> {
    let device = device_id(device_hex)?;
    let mut a = acting(cfg)?;
    let (question, action) = if lost {
        // The cut the vault shows now; the act signs exactly this one or
        // nothing.
        let shown = owner::look(a.place.as_ref(), &a.owner, &mut a.memory).map_err(alarm)?;
        let view = shown
            .devices
            .iter()
            .find(|d| d.id == device)
            .ok_or_else(|| Fail::usage(format!("device {device_hex} is not in the device list")))?;
        let question = match (view.last_seal, view.last_seal_at_ms) {
            (Some(p), Some(at)) => format!(
                "Revoke device {device_hex} at its last valid seal ({}/{}/{}, {}) and start a new \
                 generation. Everything it archived after that seal stops counting and leaves \
                 every local copy: {}.",
                p.generation,
                p.epoch,
                p.seq,
                iso(at),
                match (view.records_after_last_seal, view.last_checkpoint_at_ms) {
                    (Some(n), _) => format!("{n} records"),
                    (None, Some(t)) =>
                        format!("its records up to its newest checkpoint, {}", iso(t)),
                    (None, None) => "its records after it".into(),
                }
            ),
            _ if view.has_records && !no_valid_seal => {
                return Err(Fail::new(
                    Code::Unverified,
                    format!(
                        "the vault holds records of device {device_hex} but shows no valid seal of \
                         it: revoking it now drops everything it ever archived from every local \
                         copy. Nothing was signed. If that is meant, add --no-valid-seal"
                    ),
                ));
            }
            _ => format!(
                "Revoke device {device_hex} with no valid seal and start a new generation. \
                 Nothing it ever archived counts any more, and it leaves every local copy."
            ),
        };
        (question, OtherAction::RevokeAt(view.last_seal))
    } else {
        (
            format!("Stop watching device {device_hex}; it stays enrolled."),
            OtherAction::StopWatching,
        )
    };
    confirm(&question, yes)?;
    let state = owner::retire(
        a.place.as_ref(),
        &a.owner,
        &device,
        action,
        &mut a.memory,
        inkluse_client::now_ms(),
    )
    .map_err(alarm)?;
    done(cfg, &a)?;
    let doc = json!({
        "device": device_hex,
        "lost": lost,
        "directory_version": state.directory_version,
        "generation": state.generation,
        "devices": device_rows(&state),
    });
    emit(j, "device-retire", doc, |d| {
        let mut s = pairs(d, &["device", "lost", "directory_version", "generation"]);
        if lost {
            s.push_str(
                "A new generation started: issue a new read key with `inkluse read-key --to …`.\n",
            );
            s.push_str(
                "The phone's sign-in is still valid at the vault: list it with `inkluse sign-ins` and end it with `inkluse sign-ins end <id>`, then end its session at your identity provider.\n",
            );
        }
        s
    });
    Ok(Code::Ok)
}

/// The signer of the archive key's text, for statements the owner acts do
/// not sign themselves.
fn signer(text: &str) -> Result<inkluse_core::sig::Signer> {
    let bytes = decode(TextKind::ArchiveKey, text.trim())?;
    let k: [u8; 64] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Fail::usage("the archive key is not 64 bytes"))?;
    Ok(ArchiveKey::from_bytes(k).authority().owner_signer())
}

pub fn redact(
    cfg: &Config,
    j: bool,
    chat: &str,
    author: &str,
    sent_ms: i64,
    yes: bool,
) -> Result<Code> {
    let mut a = acting(cfg)?;
    let now = inkluse_client::now_ms();
    // A read key for every generation, from the owner: this computer's local
    // copy, read with all of them and synced first.
    let issued =
        owner::issue_read_key(a.place.as_ref(), &a.owner, &mut a.memory, now).map_err(alarm)?;
    let rk = ReadKey::from_text(&issued.read_key)?;
    let store = a.place.store();
    let mut replica = inkluse_replica::Replica::open_full(&cfg.local_copy, &rk.keys)?;
    let options = inkluse_replica::sync::Options {
        page_size: cfg.page_size,
        thresholds: cfg.thresholds,
        from_start: false,
        accept_revocation: None,
    };
    let synced = inkluse_replica::sync::sync(&mut replica, store, &rk, &options, now)?;
    if !synced.report.findings.is_empty() {
        return Err(Fail::new(
            Code::Unverified,
            format!(
                "refusing to redact from a local copy whose sync found {}: see `inkluse sync`",
                serde_json::to_string(&synced.report.findings).expect("serializable")
            ),
        ));
    }
    let plan = replica
        .owner()?
        .redaction_plan(chat, author, sent_ms)?
        .ok_or_else(|| {
            Fail::usage(
                "the local copy holds no such message (chat, author, sent_ms as `read` prints them)",
            )
        })?;

    // Each target's body hash, from the records the vault serves.
    let mut hashes: std::collections::BTreeMap<inkluse_replica::Position, [u8; 128]> =
        Default::default();
    let mut after = String::new();
    loop {
        let page = store.list_records(&after, cfg.page_size)?;
        if page.records.is_empty() {
            break;
        }
        for s in &page.records {
            let h = s.header()?;
            let p = inkluse_replica::Position::new(h.device, h.position());
            let Some((_, want)) = plan.entries.iter().find(|(q, _)| *q == p) else {
                continue;
            };
            if s.rh()? != *want {
                return Err(Fail::new(
                    Code::Unverified,
                    "the vault serves another record than the local copy verified",
                ));
            }
            hashes.insert(
                p,
                match s {
                    Served::Record(r) => h2(&r[HEADER_LEN..]),
                    Served::Tombstone(t) => *t.body_hash(),
                },
            );
        }
        if page.next_cursor == after {
            break;
        }
        after = page.next_cursor;
    }
    if hashes.len() != plan.entries.len() {
        return Err(Fail::new(
            Code::Unverified,
            "the vault does not serve every record the local copy holds of this message",
        ));
    }

    let mut numbers: Vec<u64> = store
        .list_statements(statement::REDACTION)?
        .iter()
        .filter_map(|s| redaction_number(&s.name))
        .collect();
    numbers.sort_unstable();
    if numbers.iter().enumerate().any(|(i, n)| *n != i as u64 + 1) {
        return Err(Fail::new(
            Code::Unverified,
            "the vault's redaction numbers are not contiguous",
        ));
    }
    let name = (numbers.len() + 1).to_string();
    let mut messages = Vec::new();
    for c in &plan.chat_ids {
        for au in &plan.author_ids {
            if let (Some(chat), Some(author)) = (
                inkluse_model::stable::parse(c),
                inkluse_model::stable::parse(au),
            ) {
                messages.push(proto::MessageIdentity {
                    chat: Some(chat),
                    author: Some(author),
                    sent_time_ms: sent_ms,
                });
            }
        }
    }
    let note = Zeroizing::new(
        proto::RedactionNote {
            messages,
            identities: plan.identities.iter().map(|i| i.clone().into()).collect(),
            file_hashes: plan.file_hashes.iter().map(|h| h.to_vec().into()).collect(),
        }
        .encode_to_vec(),
    );
    let note_gen = issued.generation;
    let note_key = rk
        .keys
        .iter()
        .find(|k| k.generation() == note_gen)
        .ok_or_else(|| Fail::error("the read key lacks the active generation"))?;
    let body = proto::Redaction {
        targets: hashes
            .iter()
            .map(|(p, body_hash)| proto::RedactionTarget {
                device: p.device.to_vec().into(),
                r#gen: p.generation,
                epoch: p.epoch,
                seq: p.seq,
                body_hash: body_hash.to_vec().into(),
            })
            .collect(),
        blob_ids: plan.blob_ids.iter().map(|b| b.to_vec().into()).collect(),
        wall_time_ms: now,
        note_gen,
        sealed_note: seal_note(note_key, &a.owner.tenant, &name, &note)?.into(),
    };
    confirm(
        &format!(
            "Redaction {name}: the message sent {} in chat {chat} by {author}: {} records, {} files{}.",
            crate::read::iso(sent_ms),
            body.targets.len(),
            body.blob_ids.len(),
            if plan.shared_media > 0 {
                format!(
                    " ({} attached files stay: another message holds them too)",
                    plan.shared_media
                )
            } else {
                String::new()
            }
        ),
        yes,
    )?;
    let (targets, blobs) = (body.targets.len(), body.blob_ids.len());
    let st = sign_statement(
        &signer(&a.key_text)?,
        &a.owner.tenant,
        statement::REDACTION,
        &name,
        1,
        body.encode_to_vec(),
        false,
    )?;
    store.put_statement(&st.encode_to_vec())?;
    inkluse_replica::sync::sync(&mut replica, store, &rk, &options, inkluse_client::now_ms())?;
    let removed = replica
        .owner()?
        .redaction_plan(chat, author, sent_ms)?
        .is_none();
    done(cfg, &a)?;
    let doc = json!({
        "redaction": name,
        "entries": targets,
        "blobs": blobs,
        "identities": plan.identities.len(),
        "kept_shared_media": plan.shared_media,
        "removed": removed,
    });
    emit(j, "redact", doc, |d| {
        pairs(
            d,
            &[
                "redaction",
                "entries",
                "blobs",
                "kept_shared_media",
                "removed",
            ],
        ) + "Mirrors keep the message until `mirror --apply-redactions`; other local copies drop it at their next sync.\n"
    });
    Ok(if removed { Code::Ok } else { Code::Unverified })
}

pub fn purge(cfg: &Config, j: bool, yes: bool) -> Result<Code> {
    use inkluse_client::store::Store;
    let a = acting(cfg)?;
    let Location::Http(url) = &a.loc else {
        return Err(Fail::usage(
            "a folder vault is not purged: delete its folder, and every copy of it",
        ));
    };
    confirm(
        &format!(
            "Purge the archive at {url}: the vault deletes everything it stores of it. Copies \
             elsewhere (mirrors, local copies) stay."
        ),
        yes,
    )?;
    let now = inkluse_client::now_ms();
    let body = proto::Purge {
        vault: url.clone(),
        not_after_ms: now + PURGE_VALID_MS,
        wall_time_ms: now,
        nonce: os_random::<16>().to_vec().into(),
    };
    let st = sign_statement(
        &signer(&a.key_text)?,
        &a.owner.tenant,
        statement::PURGE,
        "main",
        1,
        body.encode_to_vec(),
        false,
    )?;
    let store = vault::http(cfg, url, &a.owner.owner_anchor)?;
    store.put_statement(&st.encode_to_vec())?;
    store.purge_tenant().map_err(|e| {
        Fail::from(e).with_prefix(
            "the vault did not purge; the purge statement is stored and valid for an hour",
        )
    })?;
    let doc = json!({"vault": url, "purged": true});
    emit(j, "purge", doc, |d| {
        pairs(d, &["vault", "purged"])
            + "The local copy, the memory and the configuration of this computer stay; delete them when done.\n"
    });
    Ok(Code::Ok)
}
