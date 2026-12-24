//! The commands that need no key: the sign-in, the daily status with its
//! memory, mirroring, and letting a sign-in read. They work from what the
//! first sync configured: the vault and the owner anchor.

use std::path::Path;

use inkluse_client::mirror::{MirrorOptions, apply_redactions, mirror as mirror_store};
use inkluse_client::status::{StatusConfig, status as status_check};
use inkluse_client::store::Store;
use inkluse_client::store::folder::{FolderMode, FolderStore};
use inkluse_client::store::http::HttpStore;
use inkluse_core::text::hex_encode;
use serde_json::{Value, json};

use crate::config::Config;
use crate::fail::{Code, Fail, Result};
use crate::output::{self, emit, pairs};
use crate::read::iso;
use crate::vault::{self, Location, Tokens, write_private};

/// The vault a sign-in is for: the configured one, else the one the read key
/// names, so a computer that was never synced can sign in before its first
/// sync (which needs the sign-in).
fn sign_in_location(cfg: &Config) -> Result<Location> {
    if cfg.vault.is_some() {
        return vault::location(cfg);
    }
    if cfg.read_key_from.is_none() {
        return Err(Fail::new(
            Code::NotConfigured,
            "no vault is configured: set `vault` to the vault's address, or `read_key_from` to \
             where the read key comes from (it names the vault)",
        ));
    }
    let rk = vault::read_key(cfg)?;
    if rk.vault.is_empty() {
        return Err(Fail::usage("a folder vault needs no sign-in"));
    }
    vault::location_for(cfg, &rk)
}

pub fn login(cfg: &Config, j: bool, port: u16) -> Result<Code> {
    let Location::Http(url) = sign_in_location(cfg)? else {
        return Err(Fail::usage("a folder vault needs no sign-in"));
    };
    let doc = crate::login::login(cfg, &url, port)?;
    emit(j, "login", doc, |d| {
        pairs(d, &["vault", "subject", "kept_in"])
    });
    Ok(Code::Ok)
}

pub fn logout(cfg: &Config, j: bool) -> Result<Code> {
    let Location::Http(url) = sign_in_location(cfg)? else {
        return Err(Fail::usage("a folder vault needs no sign-in"));
    };
    let doc = crate::login::logout(cfg, &url)?;
    emit(j, "logout", doc, |d| {
        pairs(d, &["vault", "revoked", "forgotten"])
    });
    Ok(Code::Ok)
}

fn clock(ms: &Value) -> String {
    ms.as_i64()
        .filter(|t| *t > 0)
        .map(iso)
        .unwrap_or_else(|| "none".into())
}

pub fn status(cfg: &Config, j: bool) -> Result<Code> {
    let oa = vault::anchor(cfg)?;
    let store = vault::open(cfg, &vault::location(cfg)?, &oa)?;
    let mut memory = vault::memory(cfg, &oa)?;
    let report = status_check(
        store.as_ref(),
        &StatusConfig {
            owner_anchor: oa,
            thresholds: cfg.thresholds,
            page_size: cfg.page_size,
        },
        &mut memory,
        inkluse_client::now_ms(),
    )?;
    vault::save_memory(cfg, &memory)?;
    let outcome = report.outcome();
    let mut doc = serde_json::to_value(&report).expect("serializable");
    doc["outcome"] = serde_json::to_value(outcome).expect("serializable");
    emit(j, "status", doc, |d| {
        let mut s = pairs(
            d,
            &[
                "outcome",
                "directory_version",
                "blobs",
                "redactions",
                "redactions_last_7_days",
            ],
        );
        for f in d["findings"].as_array().into_iter().flatten() {
            s.push_str(&format!("finding: {}\n", output::cell(f)));
        }
        for a in d["alarms"].as_array().into_iter().flatten() {
            if a["kind"] == "blobs_gone" {
                let named: Vec<String> = a["blobs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(output::cell)
                    .collect();
                let count = a["count"].as_u64().unwrap_or(0);
                let more = count.saturating_sub(named.len() as u64);
                s.push_str(&format!(
                    "ALARM: files the vault listed before are gone: {count} ({}{})\n",
                    named.join(", "),
                    if more > 0 {
                        format!(" and {more} more")
                    } else {
                        String::new()
                    }
                ));
            } else {
                s.push_str(&format!("ALARM: {}\n", output::cell(a)));
            }
        }
        for dev in d["devices"].as_array().into_iter().flatten() {
            let state = if dev["revoked"] == json!(true) {
                "revoked".to_owned()
            } else if dev["watched"] != json!(true) {
                "not watched".to_owned()
            } else {
                let h = &dev["verdict"]["health"];
                let level = |k: &str| {
                    h[k].as_str()
                        .unwrap_or_else(|| h["state"].as_str().unwrap_or("?"))
                        .to_owned()
                };
                format!(
                    "phone clock {} ({}), source clock {} ({}), seal clock {} ({}){}",
                    clock(&dev["clock"]["checkpoint_wall_ms"]),
                    level("device"),
                    clock(&dev["clock"]["source_as_of_ms"]),
                    level("source"),
                    clock(&dev["clock"]["newest_seal_wall_ms"]),
                    level("seal"),
                    if h["failed"] == json!(true) {
                        ", last run failed"
                    } else {
                        ""
                    }
                )
            };
            s.push_str(&format!(
                "device {}: {state}\n",
                dev["device"].as_str().unwrap_or("")
            ));
            s.extend(crate::read::behind_rotation_line(dev));
        }
        s
    });
    Ok(outcome.into())
}

pub fn mirror(cfg: &Config, j: bool, to: &Path, apply: bool) -> Result<Code> {
    let oa = vault::anchor(cfg)?;
    let src = vault::open(cfg, &vault::location(cfg)?, &oa)?;
    let dst = FolderStore::create(to, &oa, FolderMode::Mirror)
        .map_err(|e| Fail::error(format!("the mirror {}: {e}", to.display())))?;
    // Cursors per source and mirror, so the next run continues where this one stopped.
    let id = inkluse_core::h2t::<16>(
        inkluse_core::Label::new("cli-mirror")
            .field(src.location().as_bytes())
            .field(dst.location().as_bytes())
            .as_bytes(),
    );
    let cursors = cfg
        .state_dir
        .join("mirror")
        .join(format!("{}.json", hex_encode(&id)));
    let (records_after, blobs_after) = match std::fs::read(&cursors) {
        Ok(b) => {
            let v: Value = serde_json::from_slice(&b)
                .map_err(|e| Fail::error(format!("{}: {e}", cursors.display())))?;
            (
                v["records_after"].as_str().unwrap_or("").to_owned(),
                v["blobs_after"].as_str().unwrap_or("").to_owned(),
            )
        }
        Err(_) => (String::new(), String::new()),
    };
    let report = mirror_store(
        src.as_ref(),
        &dst,
        &MirrorOptions {
            records_after,
            blobs_after,
            page_size: cfg.page_size,
        },
    )?;
    write_private(
        &cursors,
        json!({"records_after": report.records_after, "blobs_after": report.blobs_after})
            .to_string()
            .as_bytes(),
    )?;
    let applied = if apply {
        let (frames, blobs) = apply_redactions(&dst)?;
        json!({"records": frames, "blobs": blobs})
    } else {
        Value::Null
    };
    let conflicts = !report.conflicts.is_empty();
    let doc = json!({"to": to, "report": report, "redactions_applied": applied});
    emit(j, "mirror", doc, |d| {
        let mut s = pairs(d, &["to"]);
        s.push_str(&pairs(
            &d["report"],
            &[
                "statements",
                "batches",
                "records",
                "blobs",
                "left_out",
                "unclosed",
            ],
        ));
        for c in d["report"]["conflicts"].as_array().into_iter().flatten() {
            s.push_str(&format!("conflict: {}\n", output::cell(c)));
        }
        if !d["redactions_applied"].is_null() {
            s.push_str(&format!(
                "redactions applied: {}\n",
                d["redactions_applied"]
            ));
        }
        s
    });
    Ok(if conflicts {
        Code::Unverified
    } else {
        Code::Ok
    })
}

pub fn members_add(cfg: &Config, j: bool, subject: &str) -> Result<Code> {
    let oa = vault::anchor(cfg)?;
    let Location::Http(url) = vault::location(cfg)? else {
        return Err(Fail::usage(
            "a folder vault has no sign-ins: whoever can read the folder holds the archive",
        ));
    };
    let store = HttpStore::new(&url, oa, Box::new(Tokens::new(cfg, &url)?), cfg.timeout);
    store.add_member(subject, "reader")?;
    let doc = json!({"vault": url, "subject": subject, "role": "reader"});
    emit(j, "members", doc, |d| {
        pairs(d, &["vault", "subject", "role"])
    });
    Ok(Code::Ok)
}
