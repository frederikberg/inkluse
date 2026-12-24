//! The commands of whoever runs a vault: invite codes (made, listed,
//! cancelled), and every archive's usage and quota. They need a sign-in the vault lists as one of its
//! operators (`auth.operator_subjects`), and no key; they read nothing of any
//! archive's content.

use inkluse_client::store::http::{self, AdminTenant, PendingInvite, TokenProvider};
use inkluse_core::text::{TextKind, encode, hex_encode};
use serde_json::{Value, json};

use crate::config::Config;
use crate::fail::{Code, Fail, Result};
use crate::output::{by_handle, emit, emit_beside, handle, pairs, table};
use crate::read::iso;
use crate::secret::Place;
use crate::vault::{Location, Tokens};

/// The longest note an invite takes (the contract's limit).
const NOTE_MAX: usize = 200;

/// The configured vault's address and its tokens.
fn vault(cfg: &Config) -> Result<(String, Tokens)> {
    let v = cfg.vault.as_deref().ok_or_else(|| {
        Fail::usage(
            "set `vault` in the configuration or pass --vault (the vault's https:// address)",
        )
    })?;
    let Location::Http(url) = Location::parse(v)? else {
        return Err(Fail::usage(
            "a folder vault has no operator: whoever can write the folder runs it",
        ));
    };
    let tokens = Tokens::new(cfg, &url)?;
    Ok((url, tokens))
}

/// The vault's answer to a caller who is none of its operators, said as such.
fn refused(tokens: &Tokens, e: inkluse_client::Error) -> Fail {
    match e {
        inkluse_client::Error::Vault {
            status: 403, code, ..
        } if code == "operator_only" => {
            let who = tokens
                .token()
                .ok()
                .and_then(|t| http::token_identity(&t).ok())
                .map_or_else(
                    || "this sign-in".to_owned(),
                    |(_, s)| format!("the sign-in {s}"),
                );
            Fail::error(format!(
                "the vault refused: {who} is not one of its operators (auth.operator_subjects in \
                 the vault's configuration)"
            ))
        }
        other => other.into(),
    }
}

/// A size in bytes: a number, optionally followed by a unit (B, kB, MB,
/// GB, TB in powers of 1000; KiB, MiB, GiB, TiB in powers of 1024).
pub fn parse_size(text: &str) -> Option<u64> {
    let t = text.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (number, unit) = t.split_at(split);
    let n: f64 = number.parse().ok()?;
    let factor: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "kb" => 1e3,
        "mb" => 1e6,
        "gb" => 1e9,
        "tb" => 1e12,
        "kib" => 1024.0,
        "mib" => 1024.0 * 1024.0,
        "gib" => 1024.0 * 1024.0 * 1024.0,
        "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let bytes = (n * factor).round();
    (bytes.is_finite() && bytes <= u64::MAX as f64).then_some(bytes as u64)
}

/// A size for a person: bytes below 1 KiB, else in the largest binary unit
/// that keeps the number at 1 or more, with at most one decimal.
pub fn show_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    let shown = format!("{value:.1}");
    format!(
        "{} {}",
        shown.strip_suffix(".0").unwrap_or(&shown),
        UNITS[unit]
    )
}

fn size_arg(text: &str, what: &str) -> Result<u64> {
    parse_size(text).ok_or_else(|| {
        Fail::usage(format!(
            "{what}: {text:?} is no size; give bytes or a number with a unit (500 MB, 50 GiB)"
        ))
    })
}

pub fn invite(
    cfg: &Config,
    j: bool,
    quota: Option<&str>,
    days: Option<u32>,
    note: Option<&str>,
    to: Option<&str>,
) -> Result<Code> {
    let quota_bytes = match quota {
        Some(q) => size_arg(q, "--quota")?,
        None => size_arg(&cfg.operator.invite_quota, "operator.invite_quota")?,
    };
    let days = days.unwrap_or(cfg.operator.invite_days);
    if days == 0 {
        return Err(Fail::usage("an invite code is valid for one day or more"));
    }
    if note.is_some_and(|n| n.chars().count() > NOTE_MAX) {
        return Err(Fail::usage(format!(
            "--note takes at most {NOTE_MAX} characters"
        )));
    }
    let sink = Place::parse(to.unwrap_or("-"), "--to")?;
    sink.check_writable("the invite code")?;
    let (url, tokens) = vault(cfg)?;
    let expires = inkluse_client::now_ms() + i64::from(days) * 86_400_000;
    let made = http::create_invite(&url, &tokens, cfg.timeout, quota_bytes, expires, note)
        .map_err(|e| refused(&tokens, e))?;
    sink.write("the invite code", &made.code).map_err(|f| {
        f.with_prefix("the invite code was made but not written; it goes unused, make another")
    })?;
    let doc = json!({
        "vault": url,
        "quota_bytes": quota_bytes,
        "expires_at_ms": made.expires_at_ms,
        "expires_at": iso(made.expires_at_ms),
        "note": note,
    });
    emit_beside(j, "operator-invite", doc, sink == Place::Std, |d| {
        let mut s = pairs(d, &["vault", "expires_at"]);
        if d["note"].is_string() {
            s.push_str(&pairs(d, &["note"]));
        }
        s.push_str(&format!(
            "quota: {}\n",
            show_size(d["quota_bytes"].as_u64().unwrap_or(0))
        ));
        s + "The code creates one archive, once, before it expires; the person enters it where \
             the phone app creates the archive, or with `inkluse init --invite-from`.\n"
    });
    Ok(Code::Ok)
}

fn invite_row(i: &PendingInvite) -> Value {
    json!({
        "id": i.id,
        "quota_bytes": i.quota_bytes,
        "created_ms": i.created_at_ms,
        "created_at": iso(i.created_at_ms),
        "expires_ms": i.expires_at_ms,
        "expires_at": iso(i.expires_at_ms),
        "note": i.note,
    })
}

/// Every invite that can still be used: when made and when it expires, its
/// quota and note. The code is not among it: the vault keeps only its hash.
pub fn invites(cfg: &Config, j: bool) -> Result<Code> {
    let (url, tokens) = vault(cfg)?;
    let list = http::list_invites(&url, &tokens, cfg.timeout).map_err(|e| refused(&tokens, e))?;
    let doc = json!({"vault": url, "invites": list.iter().map(invite_row).collect::<Vec<_>>()});
    emit(j, "operator-invites", doc, |d| {
        let rows: Vec<Value> = d["invites"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let mut r = r.clone();
                r["handle"] = handle(r["id"].as_str().unwrap_or("")).into();
                r["quota"] = show_size(r["quota_bytes"].as_u64().unwrap_or(0)).into();
                r
            })
            .collect();
        table(
            &rows,
            &["handle", "created_at", "expires_at", "quota", "note"],
        )
    });
    Ok(Code::Ok)
}

/// Cancels the invite whose id starts with `id`; its code is refused from
/// then on.
pub fn cancel(cfg: &Config, j: bool, id: &str) -> Result<Code> {
    let (url, tokens) = vault(cfg)?;
    let list = http::list_invites(&url, &tokens, cfg.timeout).map_err(|e| refused(&tokens, e))?;
    let found = by_handle(
        &list,
        |i| i.id.as_str(),
        id,
        "invite",
        "inkluse operator invites",
    )?;
    http::cancel_invite(&url, &tokens, cfg.timeout, &found.id).map_err(|e| refused(&tokens, e))?;
    let doc = json!({"vault": url, "invite": invite_row(found)});
    emit(j, "operator-invite-cancel", doc, |d| {
        format!(
            "cancelled: {} ({}, expires {})\n",
            handle(d["invite"]["id"].as_str().unwrap_or("")),
            d["invite"]["note"].as_str().unwrap_or("no note"),
            d["invite"]["expires_at"].as_str().unwrap_or(""),
        )
    });
    Ok(Code::Ok)
}

fn row(t: &AdminTenant) -> Value {
    json!({
        "archive": hex_encode(&t.tenant),
        "owner_anchor": encode(TextKind::OwnerAnchor, &t.owner_anchor).expect("64 bytes"),
        "created_ms": t.created_at_ms,
        "created_at": iso(t.created_at_ms),
        "used_bytes": t.used_bytes,
        "quota_bytes": t.quota_bytes,
    })
}

/// A row as the table shows it.
fn shown(r: &Value) -> Value {
    let mut r = r.clone();
    r["used"] = show_size(r["used_bytes"].as_u64().unwrap_or(0)).into();
    r["quota"] = show_size(r["quota_bytes"].as_u64().unwrap_or(0)).into();
    r
}

pub fn archives(cfg: &Config, j: bool) -> Result<Code> {
    let (url, tokens) = vault(cfg)?;
    let list = http::admin_tenants(&url, &tokens, cfg.timeout).map_err(|e| refused(&tokens, e))?;
    let doc = json!({"vault": url, "archives": list.iter().map(row).collect::<Vec<_>>()});
    emit(j, "operator-archives", doc, |d| {
        let rows: Vec<Value> = d["archives"]
            .as_array()
            .into_iter()
            .flatten()
            .map(shown)
            .collect();
        table(&rows, &["created_at", "used", "quota", "archive"])
    });
    Ok(Code::Ok)
}

pub fn quota(cfg: &Config, j: bool, archive: &str, size: &str) -> Result<Code> {
    let quota_bytes = size_arg(size, "the quota")?;
    let (url, tokens) = vault(cfg)?;
    let list = http::admin_tenants(&url, &tokens, cfg.timeout).map_err(|e| refused(&tokens, e))?;
    let wanted = archive.trim();
    let found = list
        .iter()
        .find(|t| {
            let r = row(t);
            r["archive"].as_str() == Some(&wanted.to_ascii_lowercase())
                || r["owner_anchor"].as_str() == Some(wanted)
        })
        .ok_or_else(|| {
            Fail::usage(format!(
                "the vault has no archive {wanted}; `inkluse operator archives` lists them"
            ))
        })?;
    http::set_quota(&url, &tokens, cfg.timeout, &found.owner_anchor, quota_bytes)
        .map_err(|e| refused(&tokens, e))?;
    let mut changed = found.clone();
    changed.quota_bytes = quota_bytes;
    let doc = json!({"vault": url, "archive": row(&changed)});
    emit(j, "operator-quota", doc, |d| {
        let r = shown(&d["archive"]);
        pairs(&r, &["archive", "used", "quota"])
    });
    Ok(Code::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_read_in_decimal_and_binary_units_and_show_in_binary_ones() {
        assert_eq!(parse_size("53687091200"), Some(53_687_091_200));
        assert_eq!(parse_size("50 GiB"), Some(53_687_091_200));
        assert_eq!(parse_size("50gib"), Some(53_687_091_200));
        assert_eq!(parse_size("500 MB"), Some(500_000_000));
        assert_eq!(parse_size("1.5 KiB"), Some(1536));
        assert_eq!(parse_size("0"), Some(0));
        for bad in ["", "GiB", "-1 GiB", "50 GiBs", "1e9", "fifty"] {
            assert_eq!(parse_size(bad), None, "{bad:?}");
        }
        assert_eq!(show_size(0), "0 B");
        assert_eq!(show_size(1023), "1023 B");
        assert_eq!(show_size(1536), "1.5 KiB");
        assert_eq!(show_size(53_687_091_200), "50 GiB");
    }
}
