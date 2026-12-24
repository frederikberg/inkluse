//! The sign-ins of the signed-in person at the vault: every phone and
//! computer that signed in, as the vault knows them, and ending one. Ending a
//! sign-in is how a lost phone stops reaching the archive; it needs no key.

use inkluse_client::store::http::{self, SignInRow};
use serde_json::{Value, json};

use crate::config::Config;
use crate::fail::{Code, Fail, Result};
use crate::output::{by_handle, emit, handle, pairs, table, untrusted};
use crate::read::iso;
use crate::vault::{self, Location, Tokens};

/// What is left to do after the vault refuses a sign-in: the identity
/// provider still honours the phone's session until it is ended there.
const AT_THE_PROVIDER: &str = "The vault refuses this sign-in from now on. The identity provider \
    still honours its session and refresh token: end the session there too.\n";

fn vault(cfg: &Config) -> Result<(String, Tokens)> {
    let Location::Http(url) = vault::location(cfg)? else {
        return Err(Fail::usage(
            "a folder vault has no sign-ins: whoever can read the folder holds the archive",
        ));
    };
    let tokens = Tokens::new(cfg, &url)?;
    Ok((url, tokens))
}

fn row(s: &SignInRow) -> Value {
    json!({
        "id": s.id,
        "kind": s.kind,
        "device_name": s.device_name.as_deref().map(untrusted),
        "created_ms": s.created_at_ms,
        "created_at": iso(s.created_at_ms),
        "last_seen_ms": s.last_seen_at_ms,
        "last_seen_at": iso(s.last_seen_at_ms),
        "revoked": s.revoked,
        "current": s.current,
    })
}

/// A row as the table shows it.
fn shown(r: &Value) -> Value {
    let mut r = r.clone();
    r["handle"] = handle(r["id"].as_str().unwrap_or("")).into();
    r["state"] = match (r["revoked"].as_bool(), r["current"].as_bool()) {
        (Some(true), _) => "ended",
        (_, Some(true)) => "this one",
        _ => "active",
    }
    .into();
    r
}

pub fn list(cfg: &Config, j: bool) -> Result<Code> {
    let (url, tokens) = vault(cfg)?;
    let all = http::list_sign_ins(&url, &tokens, cfg.timeout)?;
    let doc = json!({"vault": url, "sign_ins": all.iter().map(row).collect::<Vec<_>>()});
    emit(j, "sign-ins", doc, |d| {
        let rows: Vec<Value> = d["sign_ins"]
            .as_array()
            .into_iter()
            .flatten()
            .map(shown)
            .collect();
        table(
            &rows,
            &[
                "handle",
                "state",
                "kind",
                "device_name",
                "last_seen_at",
                "created_at",
            ],
        )
    });
    Ok(Code::Ok)
}

/// Ends the sign-in whose id starts with `id`: the vault refuses it from
/// then on.
pub fn end(cfg: &Config, j: bool, id: &str) -> Result<Code> {
    let (url, tokens) = vault(cfg)?;
    let all = http::list_sign_ins(&url, &tokens, cfg.timeout)?;
    let found = by_handle(&all, |s| s.id.as_str(), id, "sign-in", "inkluse sign-ins")?;
    if found.current {
        return Err(Fail::usage(
            "that is the sign-in this command runs with: `inkluse logout` ends the one kept on \
             this computer, and a token_from sign-in ends at its identity provider",
        ));
    }
    http::revoke_sign_in(&url, &tokens, cfg.timeout, &found.id)?;
    let mut ended = found.clone();
    ended.revoked = true;
    let doc = json!({"vault": url, "sign_in": row(&ended)});
    emit(j, "sign-in-end", doc, |d| {
        let r = shown(&d["sign_in"]);
        pairs(&r, &["handle", "kind", "device_name", "last_seen_at"]) + AT_THE_PROVIDER
    });
    Ok(Code::Ok)
}
