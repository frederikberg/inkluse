//! The vault's HTTP API (spec/api/openapi.yaml).
//!
//! Every call carries a bearer token from a [`TokenProvider`]; obtaining one
//! is the caller's business. Redirects are never followed: a sign-in gate in
//! front of the vault answers an unauthenticated call with a redirect or a
//! login page, which is reported as [`Error::NotSignedIn`], as is a 401.

use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use inkluse_core::keys::{DeviceId, OwnerAnchor};
use inkluse_core::proto;
use inkluse_core::record::Tombstone;
use inkluse_core::text::{b64url_decode, b64url_encode, hex_encode};
use prost::Message;
use serde::Deserialize;

use super::{
    BatchAnswer, BlobId, BlobInfo, BlobPage, ChunkAnswer, Quota, RecordPage, Served, StatementRef,
    Store, StoredHead, StreamSummary, TenantSummary,
};
use crate::cancel::Cancel;
use crate::error::{Error, Result};

const JSON: &str = "application/json";
const PROTOBUF: &str = "application/x-protobuf";
/// Largest JSON or protobuf answer read into memory; a record page of the
/// vault's largest page size of full-size entries stays far below it.
const MAX_ANSWER: u64 = 1 << 30;

/// How often one request is repeated after the vault answered 429 (a sign-in
/// over its request rate), and the longest `Retry-After` it is waited for.
const RATE_RETRIES: u32 = 5;
const RATE_WAIT_MAX: Duration = Duration::from_secs(30);
/// A wait is made of sleeps this long, so a cancel ends it within one.
const WAIT_SLICE: Duration = Duration::from_millis(50);

/// Supplies the bearer token for each request.
pub trait TokenProvider: Send + Sync {
    fn token(&self) -> Result<String>;

    /// A token fetched anew, asked for once after the vault refused the one
    /// [`TokenProvider::token`] gave; a cached one is no use then.
    fn token_refreshed(&self) -> Result<String> {
        self.token()
    }

    /// The name the vault lists this sign-in under, sent as `X-Device-Name`
    /// with every request when there is one.
    fn device_name(&self) -> Option<String> {
        None
    }
}

impl<T: TokenProvider + ?Sized> TokenProvider for Arc<T> {
    fn token(&self) -> Result<String> {
        (**self).token()
    }

    fn token_refreshed(&self) -> Result<String> {
        (**self).token_refreshed()
    }

    fn device_name(&self) -> Option<String> {
        (**self).device_name()
    }
}

/// A fixed token, for machine sign-ins that mint their own and for tests.
pub struct StaticToken(pub String);

impl TokenProvider for StaticToken {
    fn token(&self) -> Result<String> {
        Ok(self.0.clone())
    }
}

/// Limits on the phases of each request, for a run with a time budget: a
/// request that cannot connect, send or receive within them fails as
/// [`Error::Transport`] instead of holding the run past its budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoTimeouts {
    pub connect: Duration,
    /// Sending the request head, and then its body.
    pub send: Duration,
    /// Waiting for the answer's head, and then reading its body.
    pub receive: Duration,
    /// When the run ends: a request is not repeated after a 429 if waiting
    /// for the vault would reach past it.
    pub deadline: Option<Instant>,
}

pub struct HttpStore {
    base: String,
    oa: OwnerAnchor,
    tenant_path: String,
    agent: ureq::Agent,
    tokens: Box<dyn TokenProvider>,
    io: Mutex<Option<IoTimeouts>>,
    cancel: Option<Cancel>,
    invite: Option<String>,
}

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build()
        .into()
}

/// `url` if the library may talk to it: `https://` anywhere, plain `http://`
/// only to this machine itself (a loopback address or `localhost`), where no
/// network carries it. The host is what follows the last `@` of the
/// authority, so `http://localhost:80@host/` is `host`'s address. Otherwise
/// the reason, in a sentence.
pub fn check_address(url: &str) -> std::result::Result<&str, &'static str> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(url);
    }
    let Some(rest) = lower.strip_prefix("http://") else {
        return Err("the address does not start with https://");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host_port.split(':').next().unwrap_or_default(),
    };
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if loopback {
        Ok(url)
    } else {
        Err("plain http:// is refused except to this device itself; use https://")
    }
}

/// One archive the signed-in caller is a member of (operation listTenants).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    pub owner_anchor: OwnerAnchor,
    /// `reader`, `admin` or `writer:<device hex>`.
    pub role: String,
    /// When the archive was created; `None` from a vault that does not say.
    pub created_at_ms: Option<i64>,
}

/// The archives the caller of `tokens` is a member of at the vault at
/// `base_url`.
pub fn list_tenants(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
) -> Result<Vec<Membership>> {
    #[derive(Deserialize)]
    struct Item {
        owner_anchor: String,
        role: String,
        created_at: Option<i64>,
    }
    #[derive(Deserialize)]
    struct List {
        tenants: Vec<Item>,
    }
    let agent = agent(timeout);
    let url = format!("{}/api/v1/tenants", base_url.trim_end_matches('/'));
    let resp = send_signed(
        tokens,
        &Patience::default(),
        |auth| auth.apply(agent.get(&url)).call(),
        transport,
    )?;
    let a = read_answer(resp)?;
    if a.status != 200 {
        return Err(a.error());
    }
    let list: List = a.json()?;
    list.tenants
        .into_iter()
        .map(|t| {
            Ok(Membership {
                owner_anchor: inkluse_core::text::hex_decode(&t.owner_anchor)?
                    .try_into()
                    .map_err(|_| Error::Protocol("an owner anchor is not 64 bytes".into()))?,
                role: t.role,
                created_at_ms: t.created_at,
            })
        })
        .collect()
}

/// A new invite code (operation createInvite); the vault shows it only once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub code: String,
    pub expires_at_ms: i64,
}

/// One archive as the vault's operator sees it (operation adminListTenants).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminTenant {
    pub owner_anchor: OwnerAnchor,
    pub tenant: [u8; 16],
    pub created_at_ms: i64,
    pub used_bytes: u64,
    pub quota_bytes: u64,
}

/// One JSON request to a route of the vault at `base_url` that needs no
/// tenant (an operator route, the caller's sign-ins), as the caller of
/// `tokens`; the answer, whatever its status.
fn signed_call(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<Answer> {
    let agent = agent(timeout);
    let url = format!("{}{path}", base_url.trim_end_matches('/'));
    let body = body.map(|b| b.to_string());
    let resp = send_signed(
        tokens,
        &Patience::default(),
        |auth| match (method, &body) {
            ("GET", None) => auth.apply(agent.get(&url)).call(),
            ("DELETE", None) => auth.apply(agent.delete(&url)).call(),
            ("POST", None) => auth.apply(agent.post(&url)).send_empty(),
            ("POST", Some(b)) => auth
                .apply(agent.post(&url))
                .header("Content-Type", JSON)
                .send(b.as_bytes()),
            ("PATCH", Some(b)) => auth
                .apply(agent.patch(&url))
                .header("Content-Type", JSON)
                .send(b.as_bytes()),
            _ => unreachable!("request shapes of the operator routes"),
        },
        transport,
    )?;
    read_answer(resp)
}

/// Creates an invite code for one new archive with `quota_bytes`, valid
/// until `expires_at_ms` (operation createInvite, operator).
pub fn create_invite(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
    quota_bytes: u64,
    expires_at_ms: i64,
    note: Option<&str>,
) -> Result<Invite> {
    #[derive(Deserialize)]
    struct Created {
        code: String,
        expires_at: i64,
    }
    let mut body = serde_json::json!({"quota_bytes": quota_bytes, "expires_at": expires_at_ms});
    if let Some(n) = note {
        body["note"] = n.into();
    }
    let a = signed_call(
        base_url,
        tokens,
        timeout,
        "POST",
        "/api/v1/admin/invites",
        Some(&body),
    )?;
    if a.status != 201 {
        return Err(a.error());
    }
    let c: Created = a.json()?;
    Ok(Invite {
        code: c.code,
        expires_at_ms: c.expires_at,
    })
}

/// Every archive of the vault with its usage and quota (operation
/// adminListTenants, operator).
pub fn admin_tenants(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
) -> Result<Vec<AdminTenant>> {
    #[derive(Deserialize)]
    struct Item {
        owner_anchor: String,
        tenant: String,
        created_at: i64,
        used_bytes: u64,
        quota_bytes: u64,
    }
    #[derive(Deserialize)]
    struct List {
        tenants: Vec<Item>,
    }
    let a = signed_call(
        base_url,
        tokens,
        timeout,
        "GET",
        "/api/v1/admin/tenants",
        None,
    )?;
    if a.status != 200 {
        return Err(a.error());
    }
    let list: List = a.json()?;
    list.tenants
        .into_iter()
        .map(|t| {
            Ok(AdminTenant {
                owner_anchor: inkluse_core::text::hex_decode(&t.owner_anchor)?
                    .try_into()
                    .map_err(|_| Error::Protocol("an owner anchor is not 64 bytes".into()))?,
                tenant: hex16(&t.tenant, "tenant id")?,
                created_at_ms: t.created_at,
                used_bytes: t.used_bytes,
                quota_bytes: t.quota_bytes,
            })
        })
        .collect()
}

/// Sets the quota of the archive anchored at `oa` (operation
/// adminUpdateTenant, operator).
pub fn set_quota(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
    oa: &OwnerAnchor,
    quota_bytes: u64,
) -> Result<()> {
    let a = signed_call(
        base_url,
        tokens,
        timeout,
        "PATCH",
        &format!("/api/v1/admin/tenants/{}", hex_encode(oa)),
        Some(&serde_json::json!({ "quota_bytes": quota_bytes })),
    )?;
    match a.status {
        204 => Ok(()),
        _ => Err(a.error()),
    }
}

/// One invite code that can still be used (operation adminListInvites,
/// operator). The vault keeps only the code's hash, so the code is not here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingInvite {
    pub id: String,
    pub quota_bytes: u64,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub note: Option<String>,
}

/// The invite codes of the vault that are neither used, expired nor
/// cancelled, oldest first (operation adminListInvites, operator).
pub fn list_invites(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
) -> Result<Vec<PendingInvite>> {
    #[derive(Deserialize)]
    struct Item {
        id: String,
        quota_bytes: u64,
        created_at: i64,
        expires_at: i64,
        note: Option<String>,
    }
    #[derive(Deserialize)]
    struct List {
        invites: Vec<Item>,
    }
    let a = signed_call(
        base_url,
        tokens,
        timeout,
        "GET",
        "/api/v1/admin/invites",
        None,
    )?;
    if a.status != 200 {
        return Err(a.error());
    }
    let list: List = a.json()?;
    Ok(list
        .invites
        .into_iter()
        .map(|i| PendingInvite {
            id: i.id,
            quota_bytes: i.quota_bytes,
            created_at_ms: i.created_at,
            expires_at_ms: i.expires_at,
            note: i.note,
        })
        .collect())
}

/// Cancels the invite `id` (operation adminCancelInvite, operator); its
/// code is refused from then on.
pub fn cancel_invite(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
    id: &str,
) -> Result<()> {
    let a = signed_call(
        base_url,
        tokens,
        timeout,
        "DELETE",
        &format!("/api/v1/admin/invites/{id}"),
        None,
    )?;
    match a.status {
        204 => Ok(()),
        _ => Err(a.error()),
    }
}

/// One sign-in of the caller at the vault (operation listSignIns).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInRow {
    pub id: String,
    /// `native`, `browser` or `machine`.
    pub kind: String,
    /// The name the app gave it; `None` for one that sent none.
    pub device_name: Option<String>,
    pub created_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub revoked: bool,
    /// The sign-in this very call was made with.
    pub current: bool,
}

/// The caller's sign-ins (operation listSignIns), oldest first.
pub fn list_sign_ins(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
) -> Result<Vec<SignInRow>> {
    #[derive(Deserialize)]
    struct Item {
        id: String,
        kind: String,
        device_name: Option<String>,
        created_at: i64,
        last_seen_at: i64,
        revoked: bool,
        current: Option<bool>,
    }
    #[derive(Deserialize)]
    struct List {
        sign_ins: Vec<Item>,
    }
    let a = signed_call(
        base_url,
        tokens,
        timeout,
        "GET",
        "/api/v1/me/sign-ins",
        None,
    )?;
    if a.status != 200 {
        return Err(a.error());
    }
    let list: List = a.json()?;
    Ok(list
        .sign_ins
        .into_iter()
        .map(|i| SignInRow {
            id: i.id,
            kind: i.kind,
            device_name: i.device_name,
            created_at_ms: i.created_at,
            last_seen_at_ms: i.last_seen_at,
            revoked: i.revoked,
            current: i.current.unwrap_or(false),
        })
        .collect())
}

/// Revokes the caller's sign-in `id`, or `current` for the one this call is
/// made with (operation revokeSignIn).
pub fn revoke_sign_in(
    base_url: &str,
    tokens: &dyn TokenProvider,
    timeout: Duration,
    id: &str,
) -> Result<()> {
    let a = signed_call(
        base_url,
        tokens,
        timeout,
        "POST",
        &format!("/api/v1/me/sign-ins/{id}/revoke"),
        None,
    )?;
    match a.status {
        204 => Ok(()),
        _ => Err(a.error()),
    }
}

/// The issuer and subject of a JWT bearer token, read without verifying it:
/// what an owner-signed claim names (format.md §9.2).
pub fn token_identity(token: &str) -> Result<(String, String)> {
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
        sub: String,
    }
    let payload = token
        .split('.')
        .nth(1)
        .ok_or_else(|| Error::NotSignedIn("the token is not a JWT".into()))?;
    let bytes = b64url_decode(payload.trim_end_matches('='))
        .map_err(|_| Error::NotSignedIn("the token's claims are not base64url".into()))?;
    let c: Claims = serde_json::from_slice(&bytes)
        .map_err(|_| Error::NotSignedIn("the token names no issuer and subject".into()))?;
    Ok((c.iss, c.sub))
}

struct Answer {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

impl Answer {
    fn is_json(&self) -> bool {
        self.content_type.starts_with(JSON)
    }

    fn json<T: for<'de> Deserialize<'de>>(&self) -> Result<T> {
        if !self.is_json() {
            return Err(not_the_api(self.status, &self.content_type));
        }
        serde_json::from_slice(&self.body).map_err(|e| {
            Error::Protocol(format!(
                "answer {} is not the contract's JSON: {e}",
                self.status
            ))
        })
    }

    fn protobuf<T: Message + Default>(&self) -> Result<T> {
        if !self.content_type.starts_with(PROTOBUF) {
            return Err(not_the_api(self.status, &self.content_type));
        }
        T::decode(self.body.as_slice())
            .map_err(|_| Error::Protocol(format!("answer {} is not protobuf", self.status)))
    }

    /// The contract's error for any status the caller did not expect.
    fn error(&self) -> Error {
        #[derive(Deserialize)]
        struct Body {
            error: String,
            detail: Option<String>,
        }
        if (300..400).contains(&self.status) {
            return Error::NotSignedIn(format!(
                "the vault answered {} (a redirect): a sign-in gate sits in front of it; sign in \
                 and pass the token",
                self.status
            ));
        }
        let parsed = if self.is_json() {
            serde_json::from_slice::<Body>(&self.body).ok()
        } else {
            None
        };
        match (self.status, parsed) {
            (401, b) => Error::NotSignedIn(
                b.map(|b| b.detail.unwrap_or(b.error))
                    .unwrap_or_else(|| "the token was refused".into()),
            ),
            (status, Some(b)) => Error::Vault {
                status,
                code: b.error,
                detail: b.detail,
            },
            (status, None) if status >= 500 => Error::Transport(format!(
                "the vault answered {status} without the contract's error body"
            )),
            (status, None) => not_the_api(status, &self.content_type),
        }
    }

    fn code(&self) -> Option<String> {
        #[derive(Deserialize)]
        struct Body {
            error: String,
        }
        serde_json::from_slice::<Body>(&self.body)
            .ok()
            .map(|b| b.error)
    }
}

fn not_the_api(status: u16, content_type: &str) -> Error {
    Error::NotSignedIn(format!(
        "the vault answered {status} with {} instead of the API: likely a sign-in gate; sign in \
         and pass the token",
        if content_type.is_empty() {
            "no content type"
        } else {
            content_type
        }
    ))
}

#[derive(Deserialize)]
struct HeadJson {
    #[serde(rename = "gen")]
    generation: Option<u32>,
    epoch: Option<u32>,
    next_seq: Option<u32>,
    #[serde(rename = "final")]
    is_final: Option<bool>,
    t: Option<String>,
}

impl HeadJson {
    fn parse(self) -> Result<Option<StoredHead>> {
        match (
            self.generation,
            self.epoch,
            self.next_seq,
            self.is_final,
            self.t,
        ) {
            (None, None, None, None, None) => Ok(None),
            (Some(generation), Some(epoch), Some(next_seq), Some(is_final), Some(t)) => {
                Ok(Some(StoredHead {
                    generation,
                    epoch,
                    next_seq,
                    is_final,
                    t: hash128(&t, "head t")?,
                }))
            }
            _ => Err(Error::Protocol(
                "a stream head with some fields null".into(),
            )),
        }
    }
}

#[derive(Deserialize)]
struct BlobJson {
    blob: String,
    device: String,
    size: u64,
    ciphertext_hash: String,
    chunk_count: u32,
}

impl BlobJson {
    fn parse(self) -> Result<BlobInfo> {
        Ok(BlobInfo {
            id: hex16(&self.blob, "blob id")?,
            device: hex16(&self.device, "blob device")?,
            size: self.size,
            ciphertext_hash: hash128(&self.ciphertext_hash, "blob hash")?,
            chunk_count: self.chunk_count,
        })
    }
}

fn hash128(b64: &str, what: &str) -> Result<[u8; 128]> {
    b64url_decode(b64)?
        .try_into()
        .map_err(|_| Error::Protocol(format!("{what} is not 128 bytes")))
}

fn hex16(hex: &str, what: &str) -> Result<[u8; 16]> {
    inkluse_core::text::hex_decode(hex)?
        .try_into()
        .map_err(|_| Error::Protocol(format!("{what} is not 16 bytes")))
}

impl HttpStore {
    /// A store for the tenant anchored at `oa` on the vault at `base_url`
    /// (scheme and host, no trailing slash needed).
    pub fn new(
        base_url: &str,
        oa: OwnerAnchor,
        tokens: Box<dyn TokenProvider>,
        timeout: Duration,
    ) -> Self {
        let base = base_url.trim_end_matches('/').to_string();
        HttpStore {
            tenant_path: format!("/api/v1/tenants/{}", hex_encode(&oa)),
            base,
            oa,
            agent: agent(timeout),
            tokens,
            io: Mutex::new(None),
            cancel: None,
            invite: None,
        }
    }

    /// Closes this store's connections when `cancel` fires; requests fail
    /// with [`Error::Cancelled`] from then on.
    pub fn with_cancel(mut self, cancel: &Cancel) -> Self {
        cancel.register(&self.agent);
        self.cancel = Some(cancel.clone());
        self
    }

    /// The invite code [`HttpStore::create_tenant`] presents; without one
    /// only an operator subject creates an archive.
    pub fn with_invite(mut self, code: &str) -> Self {
        self.invite = Some(code.to_string());
        self
    }

    /// Limits each request's phases from now on (`None`: the overall
    /// timeout only).
    pub fn set_io_timeouts(&self, io: Option<IoTimeouts>) {
        *self.io.lock().expect("not poisoned") = io;
    }

    fn limited<B>(&self, r: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        match *self.io.lock().expect("not poisoned") {
            None => r,
            Some(io) => r
                .config()
                .timeout_connect(Some(io.connect))
                .timeout_send_request(Some(io.send))
                .timeout_send_body(Some(io.send))
                .timeout_recv_response(Some(io.receive))
                .timeout_recv_body(Some(io.receive))
                .build(),
        }
    }

    fn transport(&self, e: ureq::Error) -> Error {
        if self.cancel.as_ref().is_some_and(Cancel::is_cancelled) {
            Error::Cancelled
        } else {
            transport(e)
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}{}", self.base, self.tenant_path, path)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        body: Option<(&str, &[u8])>,
    ) -> Result<Answer> {
        let resp = self.raw(method, path, query, body, None)?;
        read_answer(resp)
    }

    fn raw(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        body: Option<(&str, &[u8])>,
        range_from: Option<u64>,
    ) -> Result<Response> {
        self.raw_at(method, &self.url(path), query, body, range_from)
    }

    fn raw_at(
        &self,
        method: &str,
        url: &str,
        query: &[(&str, String)],
        body: Option<(&str, &[u8])>,
        range_from: Option<u64>,
    ) -> Result<Response> {
        let patience = Patience {
            cancel: self.cancel.as_ref(),
            deadline: self
                .io
                .lock()
                .expect("not poisoned")
                .and_then(|io| io.deadline),
        };
        send_signed(
            &*self.tokens,
            &patience,
            |auth| match (method, body) {
                ("GET", None) => {
                    let mut r = auth.apply(self.agent.get(url));
                    for (k, v) in query {
                        r = r.query(*k, v);
                    }
                    if let Some(off) = range_from.filter(|o| *o > 0) {
                        r = r.header("Range", &format!("bytes={off}-"));
                    }
                    self.limited(r).call()
                }
                ("POST", Some((ct, b))) => self
                    .limited(auth.apply(self.agent.post(url)).header("Content-Type", ct))
                    .send(b),
                ("PUT", Some((ct, b))) => {
                    let mut r = auth.apply(self.agent.put(url)).header("Content-Type", ct);
                    for (k, v) in query {
                        r = r.query(*k, v);
                    }
                    self.limited(r).send(b)
                }
                ("DELETE", None) => self.limited(auth.apply(self.agent.delete(url))).call(),
                _ => unreachable!("request shapes used by this store"),
            },
            |e| self.transport(e),
        )
    }

    fn records(
        &self,
        after: &str,
        limit: u32,
        not_device: Option<&DeviceId>,
    ) -> Result<RecordPage> {
        let mut query = vec![("limit", limit.to_string())];
        if !after.is_empty() {
            query.push(("after", after.to_string()));
        }
        if let Some(d) = not_device {
            query.push(("not_device", hex_encode(d)));
        }
        let a = self.request("GET", "/records", &query, None)?;
        if a.status != 200 {
            return Err(a.error());
        }
        let page: proto::RecordPage = a.protobuf()?;
        let records = page
            .records
            .into_iter()
            .map(|r| match r.content {
                Some(proto::stored_record::Content::Record(b)) => Ok(Served::Record(b.to_vec())),
                Some(proto::stored_record::Content::Tombstone(t)) => Ok(Served::Tombstone(
                    Tombstone::from_parts(&t.header, &t.body_hash)?,
                )),
                None => Err(Error::Protocol("an empty stored record".into())),
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(RecordPage {
            records,
            next_cursor: page.next_cursor,
        })
    }

    /// Whether this store's tenant exists at the vault and is visible to
    /// the caller.
    pub fn exists(&self) -> Result<bool> {
        let a = self.request("GET", "", &[], None)?;
        match a.status {
            200 => Ok(true),
            404 if a.code().as_deref() == Some("tenant_not_found") => Ok(false),
            _ => Err(a.error()),
        }
    }

    /// Creates this store's tenant (operation createTenant): `claim` is the
    /// encoded owner-signed claim statement, `owner` the owner key set the
    /// anchor follows from. Presents the invite of [`HttpStore::with_invite`]
    /// if there is one.
    pub fn create_tenant(&self, owner: &inkluse_core::keys::KeySet, claim: &[u8]) -> Result<()> {
        let mut body = serde_json::json!({
            "owner_keys": {
                "ed25519": b64url_encode(&owner.ed25519),
                "slh_dsa_sha2_192s": b64url_encode(&owner.slh_dsa_sha2_192s),
                "slh_dsa_shake_192s": b64url_encode(&owner.slh_dsa_shake_192s),
            },
            "claim": b64url_encode(claim),
        });
        if let Some(code) = &self.invite {
            body["invite_code"] = code.as_str().into();
        }
        let resp = self.raw_at(
            "POST",
            &format!("{}/api/v1/tenants", self.base),
            &[],
            Some((JSON, body.to_string().as_bytes())),
            None,
        )?;
        let a = read_answer(resp)?;
        match a.status {
            201 => Ok(()),
            _ => Err(a.error()),
        }
    }

    /// Attaches a sign-in subject to this tenant with a role (operation
    /// addMember): `reader`, `admin` or `writer:<device hex>`.
    pub fn add_member(&self, subject: &str, role: &str) -> Result<()> {
        let body = serde_json::json!({ "subject": subject, "role": role }).to_string();
        let a = self.request("POST", "/members", &[], Some((JSON, body.as_bytes())))?;
        match a.status {
            201 => Ok(()),
            _ => Err(a.error()),
        }
    }

    /// The tenant's members (operation listMembers, admin): subject and role.
    pub fn list_members(&self) -> Result<Vec<(String, String)>> {
        #[derive(Deserialize)]
        struct Member {
            subject: String,
            role: String,
        }
        #[derive(Deserialize)]
        struct List {
            members: Vec<Member>,
        }
        let a = self.request("GET", "/members", &[], None)?;
        if a.status != 200 {
            return Err(a.error());
        }
        let list: List = a.json()?;
        Ok(list
            .members
            .into_iter()
            .map(|m| (m.subject, m.role))
            .collect())
    }

    /// Deletes this store's tenant and everything it stores (operation
    /// purgeTenant, admin). The vault does so only while the owner-signed
    /// statement purge/main it holds names this vault, is valid and its
    /// nonce unused; otherwise it answers 409 `purge_invalid`.
    pub fn purge_tenant(&self) -> Result<()> {
        let a = self.request("DELETE", "", &[], None)?;
        match a.status {
            202 => Ok(()),
            _ => Err(a.error()),
        }
    }

    /// The issuer and subject of the caller's current token.
    pub fn caller_identity(&self) -> Result<(String, String)> {
        token_identity(&self.tokens.token()?)
    }

    /// The vault's base URL, as a claim names it.
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// Loads a folder-vault archive into this tenant, which must store
    /// nothing yet (operation importTenant). `tar` is an uncompressed tar of
    /// the layout.
    pub fn import_archive(&self, tar: &std::fs::File) -> Result<()> {
        let token = self.tokens.token()?;
        let resp = self
            .agent
            .post(&self.url("/import"))
            .header("Authorization", &format!("Bearer {token}"))
            .header("Content-Type", "application/x-tar")
            .send(tar)
            .map_err(|e| self.transport(e))?;
        let a = read_answer(resp)?;
        match a.status {
            201 => Ok(()),
            _ => Err(a.error()),
        }
    }
}

fn transport(e: ureq::Error) -> Error {
    Error::Transport(e.to_string())
}

type Response = ureq::http::Response<ureq::Body>;

/// What one request presents: the bearer token and the sign-in's name.
struct Auth {
    bearer: String,
    device: Option<String>,
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

impl Auth {
    fn apply<B>(&self, r: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        let r = r.header("Authorization", &self.bearer);
        match &self.device {
            // As bytes, so a name with letters beyond ASCII goes out as the
            // UTF-8 the vault reads.
            Some(name) => r.header("X-Device-Name", name.as_bytes()),
            None => r,
        }
    }
}

/// What ends a wait for the vault.
#[derive(Default)]
struct Patience<'a> {
    cancel: Option<&'a Cancel>,
    deadline: Option<Instant>,
}

impl Patience<'_> {
    /// Waits `wait`, ending at once on cancel. `Ok(false)`: it is longer than
    /// a request is worth waiting for. An error: the wait reaches past the
    /// end of the run, which is better spent closing.
    fn pause(&self, wait: Duration) -> Result<bool> {
        if wait > RATE_WAIT_MAX {
            return Ok(false);
        }
        let until = Instant::now() + wait;
        if self.deadline.is_some_and(|d| until >= d) {
            return Err(Error::Transport(format!(
                "the vault asked for a pause of {} s, which the run has not left",
                wait.as_secs()
            )));
        }
        loop {
            if self.cancel.is_some_and(Cancel::is_cancelled) {
                return Err(Error::Cancelled);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(true);
            }
            std::thread::sleep(left.min(WAIT_SLICE));
        }
    }
}

/// The seconds of an answer's `Retry-After`, at least one.
fn retry_after(resp: &Response) -> Duration {
    let secs = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(1);
    Duration::from_secs(secs.max(1))
}

/// Makes the request `send` describes as the signed-in caller. A 401 (or a
/// redirect to a sign-in) is answered once with a refreshed token; a 429 is
/// waited out for its `Retry-After` and repeated, at most [`RATE_RETRIES`]
/// times. Any other answer, and the last 429, is returned for the caller to
/// judge.
fn send_signed(
    tokens: &dyn TokenProvider,
    patience: &Patience<'_>,
    mut send: impl FnMut(&Auth) -> std::result::Result<Response, ureq::Error>,
    fail: impl Fn(ureq::Error) -> Error,
) -> Result<Response> {
    let mut auth = Auth {
        bearer: bearer(&tokens.token()?),
        device: tokens.device_name(),
    };
    let (mut refreshed, mut waits) = (false, 0);
    loop {
        let resp = send(&auth).map_err(&fail)?;
        let status = resp.status().as_u16();
        if (status == 401 || (300..400).contains(&status)) && !refreshed {
            refreshed = true;
            auth.bearer = bearer(&tokens.token_refreshed()?);
        } else if status == 429 && waits < RATE_RETRIES {
            if !patience.pause(retry_after(&resp))? {
                return Ok(resp);
            }
            waits += 1;
        } else {
            return Ok(resp);
        }
    }
}

fn read_answer(mut resp: ureq::http::Response<ureq::Body>) -> Result<Answer> {
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let body = resp
        .body_mut()
        .with_config()
        .limit(MAX_ANSWER)
        .read_to_vec()
        .map_err(transport)?;
    Ok(Answer {
        status,
        content_type,
        body,
    })
}

impl Store for HttpStore {
    fn owner_anchor(&self) -> &OwnerAnchor {
        &self.oa
    }

    fn location(&self) -> String {
        self.base.clone()
    }

    fn list_statements(&self, class: &str) -> Result<Vec<StatementRef>> {
        #[derive(Deserialize)]
        struct Item {
            class: String,
            name: String,
            version: u64,
        }
        #[derive(Deserialize)]
        struct List {
            statements: Vec<Item>,
        }
        let a = self.request("GET", "/statements", &[("class", class.to_string())], None)?;
        if a.status != 200 {
            return Err(a.error());
        }
        let list: List = a.json()?;
        Ok(list
            .statements
            .into_iter()
            .map(|i| StatementRef {
                class: i.class,
                name: i.name,
                version: i.version,
            })
            .collect())
    }

    fn get_statement(
        &self,
        class: &str,
        name: &str,
        version: Option<u64>,
    ) -> Result<Option<Vec<u8>>> {
        let query: Vec<(&str, String)> = version
            .map(|v| vec![("version", v.to_string())])
            .unwrap_or_default();
        let a = self.request("GET", &format!("/statements/{class}/{name}"), &query, None)?;
        match a.status {
            200 => {
                if !a.content_type.starts_with(PROTOBUF) {
                    return Err(not_the_api(a.status, &a.content_type));
                }
                Ok(Some(a.body))
            }
            404 if a.code().as_deref() == Some("statement_not_found") => Ok(None),
            _ => Err(a.error()),
        }
    }

    fn put_statement(&self, statement: &[u8]) -> Result<()> {
        let st = inkluse_core::statement::parse_statement(statement)?;
        let a = self.request(
            "PUT",
            &format!("/statements/{}/{}", st.statement_class, st.name),
            &[],
            Some((PROTOBUF, statement)),
        )?;
        match a.status {
            201 => Ok(()),
            _ => Err(a.error()),
        }
    }

    fn append_batch(&self, device: &DeviceId, records: &[Vec<u8>]) -> Result<BatchAnswer> {
        let body = proto::RecordBatch {
            records: records.iter().map(|r| r.clone().into()).collect(),
        }
        .encode_to_vec();
        let a = self.request(
            "POST",
            &format!("/streams/{}/batches", hex_encode(device)),
            &[],
            Some((PROTOBUF, &body)),
        )?;
        match a.status {
            200 => Ok(BatchAnswer::Stored(a.json::<HeadJson>()?.parse()?)),
            409 => Ok(BatchAnswer::Refused(a.json::<HeadJson>()?.parse()?)),
            _ => Err(a.error()),
        }
    }

    fn stream_head(&self, device: &DeviceId) -> Result<Option<StoredHead>> {
        let a = self.request(
            "GET",
            &format!("/streams/{}/head", hex_encode(device)),
            &[],
            None,
        )?;
        match a.status {
            200 => a.json::<HeadJson>()?.parse(),
            _ => Err(a.error()),
        }
    }

    fn list_records(&self, after: &str, limit: u32) -> Result<RecordPage> {
        self.records(after, limit, None)
    }

    fn list_records_except(
        &self,
        after: &str,
        limit: u32,
        not_device: &DeviceId,
    ) -> Result<RecordPage> {
        let mut page = self.records(after, limit, Some(not_device))?;
        // A vault that does not know the parameter serves them anyway.
        page.records
            .retain(|r| r.header().is_ok_and(|h| h.device != *not_device));
        Ok(page)
    }

    fn put_chunk(
        &self,
        device: &DeviceId,
        blob: &BlobId,
        index: u32,
        sealed: &[u8],
    ) -> Result<ChunkAnswer> {
        #[derive(Deserialize)]
        struct Stored {
            chunk_hash: String,
        }
        let a = self.request(
            "PUT",
            &format!("/blobs/{}/chunks/{index}", hex_encode(blob)),
            // Always sent: an admin must name the device, a writer may.
            &[("device", hex_encode(device))],
            Some(("application/octet-stream", sealed)),
        )?;
        match a.status {
            200 => Ok(ChunkAnswer::Stored(hash128(
                &a.json::<Stored>()?.chunk_hash,
                "chunk hash",
            )?)),
            409 => Ok(ChunkAnswer::AlreadyStored(hash128(
                &a.json::<Stored>()?.chunk_hash,
                "chunk hash",
            )?)),
            410 => Ok(ChunkAnswer::BlobComplete),
            _ => Err(a.error()),
        }
    }

    fn complete_blob(&self, blob: &BlobId, chunk_count: u32, hc: &[u8; 128]) -> Result<BlobInfo> {
        let body = serde_json::json!({
            "chunk_count": chunk_count,
            "ciphertext_hash": b64url_encode(hc),
        })
        .to_string();
        let a = self.request(
            "POST",
            &format!("/blobs/{}/complete", hex_encode(blob)),
            &[],
            Some((JSON, body.as_bytes())),
        )?;
        match a.status {
            200 => a.json::<BlobJson>()?.parse(),
            _ => Err(a.error()),
        }
    }

    fn list_blobs(&self, after: &str, limit: u32) -> Result<BlobPage> {
        #[derive(Deserialize)]
        struct Page {
            blobs: Vec<BlobJson>,
            next_cursor: String,
        }
        let mut query = vec![("limit", limit.to_string())];
        if !after.is_empty() {
            query.push(("after", after.to_string()));
        }
        let a = self.request("GET", "/blobs", &query, None)?;
        if a.status != 200 {
            return Err(a.error());
        }
        let page: Page = a.json()?;
        Ok(BlobPage {
            blobs: page
                .blobs
                .into_iter()
                .map(BlobJson::parse)
                .collect::<Result<_>>()?,
            next_cursor: page.next_cursor,
        })
    }

    fn get_blob(&self, blob: &BlobId, offset: u64) -> Result<Option<Box<dyn Read + Send + '_>>> {
        let resp = self.raw(
            "GET",
            &format!("/blobs/{}", hex_encode(blob)),
            &[],
            None,
            Some(offset),
        )?;
        let status = resp.status().as_u16();
        match status {
            200 if offset == 0 => Ok(Some(Box::new(resp.into_body().into_reader()))),
            206 => Ok(Some(Box::new(resp.into_body().into_reader()))),
            200 => Err(Error::Protocol("the vault ignored a range request".into())),
            _ => {
                let a = read_answer(resp)?;
                if a.status == 404 && a.code().as_deref() == Some("blob_not_found") {
                    Ok(None)
                } else {
                    Err(a.error())
                }
            }
        }
    }

    fn tenant_summary(&self) -> Result<TenantSummary> {
        #[derive(Deserialize)]
        struct Stream {
            device: String,
            head: HeadJson,
            newest_mark: Option<String>,
            newest_seal: Option<String>,
            newest_open: Option<String>,
        }
        #[derive(Deserialize)]
        struct Summary {
            has_directory: bool,
            redactions: u64,
            streams: Vec<Stream>,
            used_bytes: u64,
            quota_bytes: u64,
        }
        let a = self.request("GET", "", &[], None)?;
        if a.status != 200 {
            return Err(a.error());
        }
        let s: Summary = a.json()?;
        let streams = s
            .streams
            .into_iter()
            .map(|st| {
                Ok(StreamSummary {
                    device: hex16(&st.device, "stream device")?,
                    head: st.head.parse()?,
                    newest_mark: st.newest_mark.map(|b| b64url_decode(&b)).transpose()?,
                    newest_seal: st.newest_seal.map(|b| b64url_decode(&b)).transpose()?,
                    newest_open: st.newest_open.map(|b| b64url_decode(&b)).transpose()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(TenantSummary {
            has_directory: s.has_directory,
            redactions: s.redactions,
            streams,
            quota: Some(Quota {
                used_bytes: s.used_bytes,
                quota_bytes: s.quota_bytes,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, content_type: &str, body: &str) -> Answer {
        Answer {
            status,
            content_type: content_type.into(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn plain_http_reaches_only_this_machine() {
        for ok in [
            "https://inkluse.example.org",
            "HTTPS://inkluse.example.org/x",
            "http://localhost:8080",
            "http://127.0.0.1:1234/api",
            "http://[::1]:8000",
            "http://me@localhost:8080",
        ] {
            assert!(check_address(ok).is_ok(), "{ok}");
        }
        for refused in [
            "http://inkluse.example.org",
            "http://10.0.2.2:8000",
            "http://127.0.0.1.example.org",
            "http://localhost.example.org",
            "http://user@inkluse.example.org",
            "http://localhost@inkluse.example.org",
            "http://localhost:80@evil.example/",
            "http://127.0.0.1:80@evil.example",
            "http://[::1]:80@evil.example/",
            "http://localhost:80@evil.example:8080/x?y=localhost",
            "ftp://localhost",
            "inkluse.example.org",
        ] {
            assert!(check_address(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_server_error_with_the_contracts_body_is_a_refusal_and_without_one_unreachable() {
        let full = answer(
            507,
            JSON,
            r#"{"error":"storage_full","detail":"the vault's storage is full"}"#,
        );
        assert!(
            matches!(full.error(), Error::Vault { status: 507, ref code, .. } if code == "storage_full"),
            "{:?}",
            full.error()
        );
        for bare in [
            answer(500, "text/plain", "Internal Server Error"),
            answer(502, JSON, ""),
        ] {
            assert!(
                matches!(bare.error(), Error::Transport(_)),
                "{:?}",
                bare.error()
            );
        }
    }
}
