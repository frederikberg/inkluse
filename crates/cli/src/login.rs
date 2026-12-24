//! Signing in to a vault: OIDC authorization code with PKCE, redirected to
//! `http://127.0.0.1:<port>/callback` on this machine. The vault names the
//! issuer and client at `GET /api/auth/config`.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::Duration;

use inkluse_core::primitives::os_random;
use inkluse_core::text::b64url_encode;
use serde::Deserialize;
use serde_json::json;
use sha2::Digest;

use crate::config::Config;
use crate::fail::{Code, Fail, Result};
use crate::vault::{SignIn, sign_in_path, write_private};
use inkluse_client::store::http::token_identity;

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build()
        .into()
}

/// Percent-encodes a query or form value.
fn encode(v: &str) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn decode(v: &str) -> String {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (
            b[i],
            b.get(i + 1).copied().and_then(hex),
            b.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(h), Some(l)) => {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
            (b'+', ..) => out.push(b' '),
            (c, ..) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn get_json<T: for<'de> Deserialize<'de>>(agent: &ureq::Agent, url: &str, what: &str) -> Result<T> {
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|e| Fail::error(format!("{what}: {e}")))?;
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let status = resp.status().as_u16();
    if status != 200 || !ct.starts_with("application/json") {
        return Err(Fail::new(
            Code::NotSignedIn,
            format!(
                "{what} answered {status} with {} instead of JSON: a sign-in gate in front of it, \
                 or not an Inkluse vault",
                if ct.is_empty() {
                    "no content type"
                } else {
                    &ct
                }
            ),
        ));
    }
    let body = resp
        .body_mut()
        .with_config()
        .limit(1 << 20)
        .read_to_vec()
        .map_err(|e| Fail::error(format!("{what}: {e}")))?;
    serde_json::from_slice(&body).map_err(|e| Fail::error(format!("{what}: {e}")))
}

pub struct Granted {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at_ms: i64,
}

/// One request to the issuer's token endpoint.
pub fn token_request(endpoint: &str, form: &[(&str, &str)], timeout: Duration) -> Result<Granted> {
    #[derive(Deserialize)]
    struct Answer {
        access_token: Option<String>,
        refresh_token: Option<String>,
        expires_in: Option<i64>,
        error: Option<String>,
        error_description: Option<String>,
    }
    let body: String = form
        .iter()
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut resp = agent(timeout)
        .post(endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .send(body.as_bytes())
        .map_err(|e| Fail::error(format!("the token endpoint: {e}")))?;
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(1 << 20)
        .read_to_vec()
        .map_err(|e| Fail::error(format!("the token endpoint: {e}")))?;
    let a: Answer = serde_json::from_slice(&bytes).map_err(|_| {
        Fail::error(format!(
            "the token endpoint answered {} without JSON",
            resp.status()
        ))
    })?;
    match (a.access_token, a.error) {
        (Some(access_token), None) => Ok(Granted {
            access_token,
            refresh_token: a.refresh_token,
            expires_at_ms: inkluse_client::now_ms() + a.expires_in.unwrap_or(0) * 1000,
        }),
        (_, e) => Err(Fail::new(
            Code::NotSignedIn,
            format!(
                "the issuer refused: {}{}",
                e.unwrap_or_else(|| "no token".into()),
                a.error_description
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            ),
        )),
    }
}

/// Waits for the browser's request to `/callback` and answers it; returns
/// its query parameters.
fn callback(listener: &TcpListener) -> Result<Vec<(String, String)>> {
    loop {
        let (mut stream, _) = listener
            .accept()
            .map_err(|e| Fail::io("waiting for the sign-in", e))?;
        let mut line = String::new();
        BufReader::new(&stream)
            .read_line(&mut line)
            .map_err(|e| Fail::io("reading the sign-in callback", e))?;
        let target = line.split_whitespace().nth(1).unwrap_or("");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if path != "/callback" {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            continue;
        }
        let page = "<!doctype html><title>Inkluse</title><p>You can close this tab and return to the terminal.</p>";
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
            page.len()
        );
        return Ok(query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (decode(k), decode(v)))
            .collect());
    }
}

/// `inkluse login`: signs in and keeps the sign-in in the state directory.
/// The browser comes back to `port` on the loopback address, any free port
/// when it is 0.
pub fn login(cfg: &Config, vault: &str, port: u16) -> Result<serde_json::Value> {
    #[derive(Deserialize)]
    struct AuthConfig {
        issuer: String,
        client_id: String,
        scopes: String,
    }
    #[derive(Deserialize)]
    struct Discovery {
        authorization_endpoint: String,
        token_endpoint: String,
    }
    let http = agent(cfg.timeout);
    let ac: AuthConfig = get_json(
        &http,
        &format!("{vault}/api/auth/config"),
        "the vault's sign-in configuration",
    )?;
    let d: Discovery = get_json(
        &http,
        &format!(
            "{}/.well-known/openid-configuration",
            ac.issuer.trim_end_matches('/')
        ),
        "the issuer's discovery document",
    )?;
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| Fail::io(format!("listening for the sign-in on 127.0.0.1:{port}"), e))?;
    let port = listener
        .local_addr()
        .map_err(|e| Fail::io("listening for the sign-in", e))?
        .port();
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let state = b64url_encode(&os_random::<16>());
    let verifier = b64url_encode(&os_random::<32>());
    let challenge = b64url_encode(&sha2::Sha256::digest(verifier.as_bytes()));
    let sep = if d.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!(
        "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        d.authorization_endpoint,
        encode(&ac.client_id),
        encode(&redirect),
        encode(&ac.scopes),
        encode(&state),
        encode(&challenge),
    );
    eprintln!(
        "Open this address in a browser on this machine, or on one that forwards port {port} \
         here (ssh -L {port}:127.0.0.1:{port} <this machine>), to sign in:\n\n  {url}\n"
    );
    let params = callback(&listener)?;
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    if let Some(e) = get("error") {
        return Err(Fail::new(
            Code::NotSignedIn,
            format!(
                "the issuer refused the sign-in: {e}{}",
                get("error_description")
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            ),
        ));
    }
    if get("state") != Some(state.as_str()) {
        return Err(Fail::new(
            Code::NotSignedIn,
            "the sign-in callback carried another state: not the sign-in this command started",
        ));
    }
    let code =
        get("code").ok_or_else(|| Fail::new(Code::NotSignedIn, "the callback carried no code"))?;
    let t = token_request(
        &d.token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect),
            ("client_id", &ac.client_id),
            ("code_verifier", &verifier),
        ],
        cfg.timeout,
    )?;
    let subject = token_identity(&t.access_token).ok().map(|(_, s)| s);
    let s = SignIn {
        vault: vault.to_owned(),
        issuer: ac.issuer,
        client_id: ac.client_id,
        token_endpoint: d.token_endpoint,
        access_token: t.access_token,
        refresh_token: t.refresh_token,
        expires_at_ms: t.expires_at_ms,
    };
    let path = sign_in_path(cfg);
    write_private(&path, &serde_json::to_vec(&s).expect("serializable"))?;
    Ok(json!({
        "vault": vault,
        "issuer": s.issuer,
        "subject": subject,
        "expires_at_ms": s.expires_at_ms,
        "refreshable": s.refresh_token.is_some(),
        "kept_in": path,
    }))
}

/// `inkluse logout`: revokes the sign-in at the vault and forgets it.
pub fn logout(cfg: &Config, vault: &str) -> Result<serde_json::Value> {
    let path = sign_in_path(cfg);
    let Ok(bytes) = std::fs::read(&path) else {
        return Ok(json!({"vault": vault, "revoked": false, "forgotten": false}));
    };
    let s: SignIn = serde_json::from_slice(&bytes)
        .map_err(|e| Fail::error(format!("{}: {e}", path.display())))?;
    let resp = agent(cfg.timeout)
        .post(&format!("{}/api/v1/me/sign-ins/current/revoke", s.vault))
        .header("Authorization", &format!("Bearer {}", s.access_token))
        .send_empty();
    let revoked = resp.is_ok_and(|r| r.status().as_u16() == 204);
    std::fs::remove_file(&path).map_err(|e| Fail::io(path.display(), e))?;
    Ok(json!({"vault": s.vault, "revoked": revoked, "forgotten": true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encoding_round_trips() {
        for v in [
            "openid profile",
            "http://127.0.0.1:1/callback",
            "a+b=c&d",
            "ü",
        ] {
            assert_eq!(decode(&encode(v)), v);
        }
        assert_eq!(decode("a+b%2"), "a b%2");
    }
}
