//! An in-process vault speaking the API contract on localhost, backed by a
//! folder vault, with switches that make it lie, withhold, drop, reorder,
//! replay or stall. For tests only (feature `mock-vault`).
//!
//! It serves one tenant. Started with [`MockVault::start_empty`], the tenant
//! does not exist until a `createTenant` with a valid claim; its creator
//! becomes admin. Started with [`MockVault::start_unclaimed`], the first
//! valid `createTenant` also decides which owner anchor the tenant has. A
//! `purgeTenant` that a stored purge statement allows deletes the tenant. A
//! token that is a JWT names the caller's subject; any other accepted token is
//! the subject `mock-subject`. A subject made an operator with
//! [`MockVault::make_operator`] reaches the operator routes: its invite codes
//! are taken by `createTenant` and give the tenant their quota, and it
//! lists and cancels them. The caller's sign-ins are listed and revoked at
//! `/api/v1/me/sign-ins`; [`MockVault::add_sign_in`] adds another one.

use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use inkluse_core::keys::{KeySet, OwnerAnchor};
use inkluse_core::proto;
use inkluse_core::text::{b64url_encode, hex_decode, hex_encode};
use prost::Message;
use tiny_http::{Header, Method, Response, Server};

use crate::error::Error;
use crate::mirror::{MirrorOptions, mirror};
use crate::store::folder::{FolderMode, FolderStore};
use crate::store::{BatchAnswer, BlobInfo, ChunkAnswer, Served, Store, StoredHead};

/// Ports the mock tries, in order.
pub const PORTS: std::ops::RangeInclusive<u16> = 18250..=18299;

/// How the mock answers a call without the right token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// 401 with the contract's error body.
    Unauthorized,
    /// A sign-in gate: 302 to a login page.
    Redirect,
    /// A sign-in gate that serves its login page with 200.
    LoginPage,
}

/// Misbehaviour switches; all off by default.
#[derive(Clone, Debug, Default)]
pub struct Faults {
    /// Records at these indices of the ingest order are never served.
    pub drop_records: BTreeSet<usize>,
    /// Each record page is served in reverse order.
    pub reverse_pages: bool,
    /// Record pages start from the beginning whatever the cursor says.
    pub replay_from_start: bool,
    /// Byte flipped in every served record at these indices (index, offset).
    pub tamper: Vec<(usize, usize)>,
    /// Directory versions above this are neither listed nor served.
    pub directory_upto: Option<u64>,
    /// Lists this directory version as current but does not serve it.
    pub list_directory_extra: bool,
    /// Redaction statements from this number on are neither listed nor served.
    pub redactions_from: Option<u64>,
    /// Every head the vault reports (batch answers, heads, summary).
    pub lie_head: Option<Option<StoredHead>>,
    /// Batch uploads are answered 200 with the head as it was before.
    pub claim_stored: bool,
    /// The newest seal in the summary is withheld.
    pub hide_newest_seal: bool,
    /// A chunk upload is never read nor answered, until the mock stops or a
    /// minute passed.
    pub stall_chunks: bool,
}

/// The quota of a tenant created without an operator's invite (50 GiB).
const DEFAULT_QUOTA: u64 = 53_687_091_200;

/// An invite code an operator created at the mock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockInvite {
    pub id: String,
    pub code: String,
    pub quota_bytes: u64,
    pub expires_at_ms: i64,
    pub note: Option<String>,
    pub created_at_ms: i64,
    pub used: bool,
    pub cancelled: bool,
}

/// A sign-in of the caller at the mock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockSignIn {
    pub id: String,
    pub kind: String,
    pub device_name: Option<String>,
    pub created_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub revoked: bool,
    /// The one the mock's own token belongs to.
    pub current: bool,
}

/// The id of the sign-in the mock's token belongs to.
pub const CURRENT_SIGN_IN: &str = "00000000-0000-4000-8000-000000000001";

/// The longest a stalled request is held.
const STALL: Duration = Duration::from_secs(60);

struct Shared {
    /// The tenant's folder vault, and the same folder opened to load an
    /// import into; set once the owner anchor is known.
    stores: OnceLock<(FolderStore, FolderStore)>,
    root: PathBuf,
    token: String,
    gate: Gate,
    faults: Mutex<Faults>,
    /// The body of `GET /api/auth/config`; 404 while unset.
    auth_config: Mutex<Option<String>>,
    /// `(subject, role)` of every member, in the order added.
    members: Mutex<Vec<(String, String)>>,
    /// When the tenant was created; `None` until it exists.
    created_at: Mutex<Option<i64>>,
    /// When the mock began holding a stalled request, the latest first.
    stalled: Mutex<Vec<Instant>>,
    /// Blobs a chunk was stored of.
    started: Mutex<BTreeSet<[u8; 16]>>,
    /// The invite code `createTenant` must present; any is accepted while
    /// unset.
    invite: Mutex<Option<String>>,
    /// The next authenticated requests answered 429, and the `Retry-After`
    /// seconds they carry.
    rate_limited: Mutex<(u32, u64)>,
    /// Every `X-Device-Name` an authenticated request carried.
    device_names: Mutex<BTreeSet<String>>,
    /// Subjects the operator routes answer.
    operators: Mutex<BTreeSet<String>>,
    /// Every invite code an operator created, in order.
    invites: Mutex<Vec<MockInvite>>,
    /// The caller's sign-ins, the mock's own first.
    sign_ins: Mutex<Vec<MockSignIn>>,
    /// The tenant's quota in bytes.
    quota: Mutex<u64>,
    /// The stored purge/main, which a folder vault does not take.
    purge_statement: Mutex<Option<proto::Statement>>,
    /// Purge nonces used up.
    purge_nonces: Mutex<BTreeSet<Vec<u8>>>,
    /// The mock's own base URL, as a purge statement must name it.
    url: String,
    stop: AtomicBool,
}

impl Shared {
    fn stores_for(root: &Path, oa: &OwnerAnchor) -> crate::Result<(FolderStore, FolderStore)> {
        let store = FolderStore::create(root, oa, FolderMode::Vault)?;
        let importer = FolderStore::open(root, FolderMode::Mirror)?;
        Ok((store, importer))
    }

    fn store(&self) -> Option<&FolderStore> {
        self.stores.get().map(|(s, _)| s)
    }
}

pub struct MockVault {
    shared: Arc<Shared>,
    server: Arc<Server>,
    port: u16,
    thread: Option<JoinHandle<()>>,
}

impl MockVault {
    /// Starts a vault for the tenant `oa` with its data under `root`,
    /// accepting the bearer `token`, whose subject is the tenant's admin.
    pub fn start(root: &Path, oa: &OwnerAnchor, token: &str, gate: Gate) -> crate::Result<Self> {
        let v = Self::start_empty(root, oa, token, gate)?;
        *v.shared.created_at.lock().expect("not poisoned") = Some(crate::now_ms());
        let subject = crate::store::http::token_identity(token)
            .map(|(_, s)| s)
            .unwrap_or_else(|_| "mock-subject".into());
        v.shared
            .members
            .lock()
            .expect("not poisoned")
            .push((subject, "admin".into()));
        Ok(v)
    }

    /// Starts a vault where the tenant `oa` does not exist yet.
    pub fn start_empty(
        root: &Path,
        oa: &OwnerAnchor,
        token: &str,
        gate: Gate,
    ) -> crate::Result<Self> {
        let stores = OnceLock::new();
        let _ = stores.set(Shared::stores_for(root, oa)?);
        Self::serve(root, stores, token, gate)
    }

    /// Starts a vault with no tenant whose owner anchor is not known yet: the
    /// first valid `createTenant` makes it, under `root`.
    pub fn start_unclaimed(root: &Path, token: &str, gate: Gate) -> crate::Result<Self> {
        Self::serve(root, OnceLock::new(), token, gate)
    }

    fn serve(
        root: &Path,
        stores: OnceLock<(FolderStore, FolderStore)>,
        token: &str,
        gate: Gate,
    ) -> crate::Result<Self> {
        let (server, port) = bind()?;
        let server = Arc::new(server);
        let shared = Arc::new(Shared {
            stores,
            root: root.to_path_buf(),
            token: token.to_string(),
            gate,
            faults: Mutex::new(Faults::default()),
            auth_config: Mutex::new(None),
            members: Mutex::new(Vec::new()),
            created_at: Mutex::new(None),
            stalled: Mutex::new(Vec::new()),
            started: Mutex::new(BTreeSet::new()),
            invite: Mutex::new(None),
            rate_limited: Mutex::new((0, 0)),
            device_names: Mutex::new(BTreeSet::new()),
            operators: Mutex::new(BTreeSet::new()),
            invites: Mutex::new(Vec::new()),
            sign_ins: Mutex::new(vec![MockSignIn {
                id: CURRENT_SIGN_IN.into(),
                kind: "machine".into(),
                device_name: None,
                created_at_ms: crate::now_ms(),
                last_seen_at_ms: crate::now_ms(),
                revoked: false,
                current: true,
            }]),
            quota: Mutex::new(DEFAULT_QUOTA),
            purge_statement: Mutex::new(None),
            purge_nonces: Mutex::new(BTreeSet::new()),
            url: format!("http://127.0.0.1:{port}"),
            stop: AtomicBool::new(false),
        });
        let (s, sh) = (server.clone(), shared.clone());
        let thread = std::thread::spawn(move || {
            for req in s.incoming_requests() {
                handle(&sh, req);
            }
        });
        Ok(MockVault {
            shared,
            server,
            port,
            thread: Some(thread),
        })
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// The store behind the API, for setting up and inspecting state.
    /// Panics on an unclaimed vault before its tenant was created.
    pub fn store(&self) -> &FolderStore {
        self.shared
            .store()
            .expect("the tenant's owner anchor is known")
    }

    /// Whether the tenant exists: created and not purged.
    pub fn exists(&self) -> bool {
        self.shared
            .created_at
            .lock()
            .expect("not poisoned")
            .is_some()
    }

    /// From now on `createTenant` must present this invite code.
    pub fn require_invite(&self, code: &str) {
        *self.shared.invite.lock().expect("not poisoned") = Some(code.to_string());
    }

    /// The next `answers` authenticated requests are answered 429 with
    /// `Retry-After: retry_after_seconds`, and nothing is done for them.
    pub fn rate_limit(&self, answers: u32, retry_after_seconds: u64) {
        *self.shared.rate_limited.lock().expect("not poisoned") = (answers, retry_after_seconds);
    }

    /// The device names authenticated requests carried, sorted.
    pub fn device_names(&self) -> Vec<String> {
        self.shared
            .device_names
            .lock()
            .expect("not poisoned")
            .iter()
            .cloned()
            .collect()
    }

    pub fn set_faults(&self, f: Faults) {
        *self.shared.faults.lock().expect("not poisoned") = f;
    }

    /// Answers `GET /api/auth/config` (which needs no token) with this JSON.
    pub fn set_auth_config(&self, config: serde_json::Value) {
        *self.shared.auth_config.lock().expect("not poisoned") = Some(config.to_string());
    }

    /// When each stalled request began to be held, in order.
    pub fn stalled(&self) -> Vec<Instant> {
        self.shared.stalled.lock().expect("not poisoned").clone()
    }

    /// `(subject, role)` of every member.
    pub fn members(&self) -> Vec<(String, String)> {
        self.shared.members.lock().expect("not poisoned").clone()
    }

    /// From now on `subject` reaches the operator routes.
    pub fn make_operator(&self, subject: &str) {
        self.shared
            .operators
            .lock()
            .expect("not poisoned")
            .insert(subject.to_string());
    }

    /// Every invite code an operator created, in order.
    pub fn invites(&self) -> Vec<MockInvite> {
        self.shared.invites.lock().expect("not poisoned").clone()
    }

    /// Another sign-in of the caller, as a phone's would be; `id` is a UUID.
    pub fn add_sign_in(&self, id: &str, kind: &str, device_name: Option<&str>, seen_at_ms: i64) {
        self.shared
            .sign_ins
            .lock()
            .expect("not poisoned")
            .push(MockSignIn {
                id: id.into(),
                kind: kind.into(),
                device_name: device_name.map(str::to_string),
                created_at_ms: seen_at_ms - 86_400_000,
                last_seen_at_ms: seen_at_ms,
                revoked: false,
                current: false,
            });
    }

    /// The caller's sign-ins, the mock's own first.
    pub fn sign_ins(&self) -> Vec<MockSignIn> {
        self.shared.sign_ins.lock().expect("not poisoned").clone()
    }

    /// The tenant's quota in bytes.
    pub fn quota(&self) -> u64 {
        *self.shared.quota.lock().expect("not poisoned")
    }
}

impl Drop for MockVault {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.server.unblock();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn bind() -> crate::Result<(Server, u16)> {
    for port in PORTS {
        if let Ok(l) = TcpListener::bind(("127.0.0.1", port)) {
            let server = Server::from_listener(l, None)
                .map_err(|e| Error::Transport(format!("mock vault: {e}")))?;
            return Ok((server, port));
        }
    }
    Err(Error::Transport(
        "mock vault: no free port in 18250–18299".into(),
    ))
}

type Resp = Response<std::io::Cursor<Vec<u8>>>;

fn header(k: &str, v: &str) -> Header {
    Header::from_bytes(k.as_bytes(), v.as_bytes()).expect("valid header")
}

fn json(status: u16, v: serde_json::Value) -> Resp {
    Response::from_data(v.to_string().into_bytes())
        .with_status_code(status)
        .with_header(header("Content-Type", "application/json"))
}

fn protobuf(bytes: Vec<u8>) -> Resp {
    Response::from_data(bytes).with_header(header("Content-Type", "application/x-protobuf"))
}

fn error(status: u16, code: &str, detail: &str) -> Resp {
    json(status, serde_json::json!({"error": code, "detail": detail}))
}

fn from_error(e: Error) -> Resp {
    match e {
        Error::Vault {
            status,
            code,
            detail,
        } => error(status, &code, detail.as_deref().unwrap_or("")),
        Error::Format(f) => error(422, "format", &f.to_string()),
        other => error(400, "invalid_request", &other.to_string()),
    }
}

fn head_json(h: Option<StoredHead>) -> serde_json::Value {
    match h {
        None => {
            serde_json::json!({"gen": null, "epoch": null, "next_seq": null, "final": null, "t": null})
        }
        Some(h) => serde_json::json!({
            "gen": h.generation, "epoch": h.epoch, "next_seq": h.next_seq,
            "final": h.is_final, "t": b64url_encode(&h.t),
        }),
    }
}

fn blob_json(b: &BlobInfo) -> serde_json::Value {
    serde_json::json!({
        "blob": hex_encode(&b.id), "device": hex_encode(&b.device), "size": b.size,
        "ciphertext_hash": b64url_encode(&b.ciphertext_hash), "chunk_count": b.chunk_count,
    })
}

fn query(url: &str, key: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| percent_decode(v))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (
            b[i],
            b.get(i + 1).copied().and_then(hex),
            b.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (b'+', ..) => {
                out.push(b' ');
                i += 1;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn handle(sh: &Shared, mut req: tiny_http::Request) {
    if req.method() == &Method::Get && req.url() == "/api/auth/config" {
        let resp = match sh.auth_config.lock().expect("not poisoned").clone() {
            Some(c) => Response::from_data(c.into_bytes())
                .with_header(header("Content-Type", "application/json")),
            None => error(404, "not_found", "no such route"),
        };
        let _ = req.respond(resp);
        return;
    }
    let auth_ok = req.headers().iter().any(|h| {
        h.field.equiv("Authorization") && h.value.as_str() == format!("Bearer {}", sh.token)
    });
    let subject = crate::store::http::token_identity(&sh.token)
        .map(|(_, s)| s)
        .unwrap_or_else(|_| "mock-subject".into());
    if !auth_ok {
        let resp = match sh.gate {
            Gate::Unauthorized => error(401, "unauthorized", "no valid token"),
            Gate::Redirect => Response::from_data(Vec::new())
                .with_status_code(302)
                .with_header(header("Location", "https://sign-in.example/login")),
            Gate::LoginPage => Response::from_data(b"<html>sign in</html>".to_vec())
                .with_header(header("Content-Type", "text/html")),
        };
        let _ = req.respond(resp);
        return;
    }
    if let Some(name) = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("X-Device-Name"))
    {
        sh.device_names
            .lock()
            .expect("not poisoned")
            .insert(name.value.as_str().to_string());
    }
    let limited = {
        let mut r = sh.rate_limited.lock().expect("not poisoned");
        let answer = (r.0 > 0).then_some(r.1);
        r.0 = r.0.saturating_sub(1);
        answer
    };
    if let Some(seconds) = limited {
        let resp = error(429, "rate_limited", "too many requests")
            .with_header(header("Retry-After", &seconds.to_string()));
        let _ = req.respond(resp);
        return;
    }
    let stalled = sh.faults.lock().expect("not poisoned").stall_chunks
        && req.method() == &Method::Put
        && req.url().contains("/chunks/");
    if stalled {
        let since = Instant::now();
        sh.stalled.lock().expect("not poisoned").push(since);
        while !sh.stop.load(Ordering::SeqCst) && since.elapsed() < STALL {
            std::thread::sleep(Duration::from_millis(20));
        }
        return;
    }
    let mut body = Vec::new();
    let _ = req.as_reader().read_to_end(&mut body);
    let method = req.method().clone();
    let url = req.url().to_string();
    let range = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Range"))
        .map(|h| h.value.as_str().to_string());
    let path = url.split('?').next().unwrap_or("").to_string();
    if path == "/api/v1/tenants" {
        let resp = tenants(sh, &method, &subject, &body).unwrap_or_else(from_error);
        let _ = req.respond(resp);
        return;
    }
    if let Some(rest) = path.strip_prefix("/api/v1/me/sign-ins") {
        let resp = sign_ins(sh, &method, rest);
        let _ = req.respond(resp);
        return;
    }
    if let Some(rest) = path.strip_prefix("/api/v1/admin/") {
        let resp = admin(sh, &method, &subject, rest, &body).unwrap_or_else(from_error);
        let _ = req.respond(resp);
        return;
    }
    let exists = sh.created_at.lock().expect("not poisoned").is_some();
    let Some((store, rest)) = sh.store().filter(|_| exists).and_then(|s| {
        let prefix = format!("/api/v1/tenants/{}", hex_encode(s.owner_anchor()));
        Some((s, path.strip_prefix(&prefix)?))
    }) else {
        let _ = req.respond(error(404, "tenant_not_found", "no such tenant"));
        return;
    };
    let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();

    // A blob read streams from the file.
    if let (Method::Get, ["blobs", id]) = (&method, parts.as_slice()) {
        let id: Option<[u8; 16]> = hex_decode(id).ok().and_then(|b| b.try_into().ok());
        let path = id.map(|id| {
            let h = hex_encode(&id);
            sh.root
                .join("blobs")
                .join(&h[..2])
                .join(format!("{h}.blob"))
        });
        let Some(Ok(mut f)) = path.map(std::fs::File::open) else {
            let _ = req.respond(error(404, "blob_not_found", "no complete blob"));
            return;
        };
        let from = range
            .as_deref()
            .and_then(|r| r.strip_prefix("bytes="))
            .and_then(|r| r.strip_suffix('-'))
            .and_then(|n| n.parse::<u64>().ok());
        let mut data = Vec::new();
        let _ = f.seek(SeekFrom::Start(from.unwrap_or(0)));
        let _ = f.read_to_end(&mut data);
        let resp = Response::from_data(data)
            .with_status_code(if from.is_some() { 206 } else { 200 })
            .with_header(header("Content-Type", "application/octet-stream"));
        let _ = req.respond(resp);
        return;
    }
    let resp = route(sh, store, &subject, &method, &parts, &url, body).unwrap_or_else(from_error);
    let _ = req.respond(resp);
}

fn route(
    sh: &Shared,
    store: &FolderStore,
    subject: &str,
    method: &Method,
    parts: &[&str],
    url: &str,
    body: Vec<u8>,
) -> crate::Result<Resp> {
    let faults = sh.faults.lock().expect("not poisoned").clone();
    Ok(match (method, parts) {
        (Method::Get, []) => {
            let mut s = store.tenant_summary()?;
            for st in &mut s.streams {
                if let Some(h) = faults.lie_head {
                    st.head = h;
                }
                if faults.hide_newest_seal {
                    st.newest_seal = None;
                }
            }
            json(
                200,
                serde_json::json!({
                    "tenant": hex_encode(&inkluse_core::keys::tenant_id(store.owner_anchor())),
                    "owner_anchor": hex_encode(store.owner_anchor()),
                    "created_at": sh.created_at.lock().expect("not poisoned").unwrap_or(0),
                    "used_bytes": 0, "quota_bytes": *sh.quota.lock().expect("not poisoned"),
                    "has_directory": s.has_directory, "redactions": s.redactions,
                    "streams": s.streams.iter().map(|st| serde_json::json!({
                        "device": hex_encode(&st.device), "stored_bytes": 0,
                        "head": head_json(st.head),
                        "newest_mark": st.newest_mark.as_ref().map(|b| b64url_encode(b)),
                        "newest_seal": st.newest_seal.as_ref().map(|b| b64url_encode(b)),
                        "newest_open": st.newest_open.as_ref().map(|b| b64url_encode(b)),
                    })).collect::<Vec<_>>(),
                }),
            )
        }
        (Method::Get, ["statements"]) => {
            let class = query(url, "class").unwrap_or_default();
            let mut list = store.list_statements(&class)?;
            if class == "directory" {
                if let Some(v) = faults.directory_upto {
                    for s in &mut list {
                        s.version = s.version.min(v);
                    }
                }
                if faults.list_directory_extra {
                    for s in &mut list {
                        s.version += 1;
                    }
                }
            }
            if class == "redaction" {
                if let Some(n) = faults.redactions_from {
                    list.retain(|s| s.name.parse::<u64>().is_ok_and(|x| x < n));
                }
            }
            json(
                200,
                serde_json::json!({"statements": list.iter().map(|s| serde_json::json!({
                    "class": s.class, "name": s.name, "version": s.version,
                })).collect::<Vec<_>>()}),
            )
        }
        (Method::Get, ["statements", class, name]) => {
            let version = query(url, "version").and_then(|v| v.parse::<u64>().ok());
            let hidden = match *class {
                "directory" => version
                    .zip(faults.directory_upto)
                    .is_some_and(|(v, upto)| v > upto),
                "redaction" => faults
                    .redactions_from
                    .is_some_and(|n| name.parse::<u64>().is_ok_and(|x| x >= n)),
                _ => false,
            };
            match store.get_statement(class, name, version)? {
                Some(b) if !hidden => protobuf(b),
                _ => error(404, "statement_not_found", "no such statement"),
            }
        }
        (Method::Put, ["statements", "purge", "main"]) => {
            let st = inkluse_core::statement::parse_statement(&body)?;
            let owner = owner_keys(store)?;
            inkluse_core::statement::verify_statement(
                &st,
                &owner,
                &inkluse_core::keys::tenant_id(store.owner_anchor()),
                true,
            )?;
            *sh.purge_statement.lock().expect("not poisoned") = Some(st);
            Response::from_data(Vec::new()).with_status_code(201)
        }
        (Method::Put, ["statements", _, _]) => {
            store.put_statement(&body)?;
            Response::from_data(Vec::new()).with_status_code(201)
        }
        (Method::Post, ["streams", device, "batches"]) => {
            let device = parse16(device)?;
            let batch = proto::RecordBatch::decode(body.as_slice())
                .map_err(|_| Error::Protocol("not a RecordBatch".into()))?;
            let records: Vec<Vec<u8>> = batch.records.iter().map(|r| r.to_vec()).collect();
            let before = store.stream_head(&device)?;
            let answer = store.append_batch(&device, &records)?;
            let (status, head) = match answer {
                BatchAnswer::Stored(h) => (200, h),
                BatchAnswer::Refused(h) => (409, h),
            };
            let (status, head) = if faults.claim_stored {
                (200, before)
            } else {
                (status, head)
            };
            json(status, head_json(faults.lie_head.unwrap_or(head)))
        }
        (Method::Get, ["streams", device, "head"]) => {
            let h = store.stream_head(&parse16(device)?)?;
            json(200, head_json(faults.lie_head.unwrap_or(h)))
        }
        (Method::Get, ["records"]) => {
            let after = if faults.replay_from_start {
                String::new()
            } else {
                query(url, "after").unwrap_or_default()
            };
            let limit = query(url, "limit")
                .and_then(|l| l.parse().ok())
                .unwrap_or(100);
            let not_device = query(url, "not_device").map(|d| parse16(&d)).transpose()?;
            // Faults index records in a stable order: the store's own.
            let all = store.list_records("", u32::MAX)?;
            let page = store.list_records(&after, limit)?;
            let mut out = Vec::new();
            for r in page.records {
                if not_device.is_some_and(|d| r.header().is_ok_and(|h| h.device == d)) {
                    continue;
                }
                let idx = all
                    .records
                    .iter()
                    .position(|x| *x == r)
                    .unwrap_or(usize::MAX);
                if faults.drop_records.contains(&idx) {
                    continue;
                }
                let r = match r {
                    Served::Record(mut b) => {
                        for (i, off) in &faults.tamper {
                            if *i == idx && *off < b.len() {
                                b[*off] ^= 1;
                            }
                        }
                        Served::Record(b)
                    }
                    t => t,
                };
                out.push(r);
            }
            if faults.reverse_pages {
                out.reverse();
            }
            let next = if faults.replay_from_start && page.next_cursor.is_empty() {
                String::new()
            } else {
                page.next_cursor
            };
            let msg = proto::RecordPage {
                records: out
                    .into_iter()
                    .map(|r| proto::StoredRecord {
                        content: Some(match r {
                            Served::Record(b) => proto::stored_record::Content::Record(b.into()),
                            Served::Tombstone(t) => {
                                proto::stored_record::Content::Tombstone(proto::Tombstone {
                                    header: t.header().to_vec().into(),
                                    body_hash: t.body_hash().to_vec().into(),
                                })
                            }
                        }),
                    })
                    .collect(),
                next_cursor: next,
            };
            protobuf(msg.encode_to_vec())
        }
        (Method::Put, ["blobs", id, "chunks", index]) => {
            let index: u32 = index
                .parse()
                .map_err(|_| Error::Protocol("chunk index".into()))?;
            let id = parse16(id)?;
            // The blob belongs to the device named; an admin holds no
            // writer role that would name one, so it must name it.
            let device = query(url, "device").map(|d| parse16(&d)).transpose()?;
            let admin = sh
                .members
                .lock()
                .expect("not poisoned")
                .iter()
                .any(|(s, r)| s == subject && r == "admin");
            let new = !sh.started.lock().expect("not poisoned").contains(&id);
            if admin && new && device.is_none() {
                return Ok(error(
                    400,
                    "invalid_request",
                    "an admin names the device a new blob belongs to",
                ));
            }
            let answer = store.put_chunk(&device.unwrap_or_default(), &id, index, &body)?;
            sh.started.lock().expect("not poisoned").insert(id);
            match answer {
                ChunkAnswer::Stored(h) => {
                    json(200, serde_json::json!({"chunk_hash": b64url_encode(&h)}))
                }
                ChunkAnswer::AlreadyStored(h) => {
                    json(409, serde_json::json!({"chunk_hash": b64url_encode(&h)}))
                }
                ChunkAnswer::BlobComplete => error(410, "blob_complete", "the blob is complete"),
            }
        }
        (Method::Post, ["blobs", id, "complete"]) => {
            let v: serde_json::Value = serde_json::from_slice(&body)
                .map_err(|_| Error::Protocol("complete body".into()))?;
            let n = v["chunk_count"].as_u64().unwrap_or(0) as u32;
            let hc: [u8; 128] =
                inkluse_core::text::b64url_decode(v["ciphertext_hash"].as_str().unwrap_or(""))?
                    .try_into()
                    .map_err(|_| Error::Protocol("hash length".into()))?;
            json(200, blob_json(&store.complete_blob(&parse16(id)?, n, &hc)?))
        }
        (Method::Get, ["blobs"]) => {
            let after = query(url, "after").unwrap_or_default();
            let limit = query(url, "limit")
                .and_then(|l| l.parse().ok())
                .unwrap_or(100);
            let page = store.list_blobs(&after, limit)?;
            json(
                200,
                serde_json::json!({
                    "blobs": page.blobs.iter().map(blob_json).collect::<Vec<_>>(),
                    "next_cursor": page.next_cursor,
                }),
            )
        }
        (Method::Get, ["members"]) => {
            let members = sh.members.lock().expect("not poisoned");
            json(
                200,
                serde_json::json!({"members": members.iter().enumerate().map(|(i, (s, r))| {
                    serde_json::json!({"id": i.to_string(), "subject": s, "role": r, "added_at": 0})
                }).collect::<Vec<_>>()}),
            )
        }
        (Method::Post, ["members"]) => {
            let v: serde_json::Value =
                serde_json::from_slice(&body).map_err(|_| Error::Protocol("member body".into()))?;
            let (Some(s), Some(r)) = (v["subject"].as_str(), v["role"].as_str()) else {
                return Ok(error(400, "invalid_request", "subject and role"));
            };
            let mut members = sh.members.lock().expect("not poisoned");
            if members.iter().any(|(m, _)| m == s) {
                return Ok(error(
                    409,
                    "member_exists",
                    "the subject already has a role here",
                ));
            }
            members.push((s.to_string(), r.to_string()));
            json(
                201,
                serde_json::json!({"id": members.len().to_string(), "subject": s, "role": r, "added_at": 0}),
            )
        }
        (Method::Post, ["import"]) => {
            if !store.list_records("", 1)?.records.is_empty() {
                return Ok(error(
                    409,
                    "tenant_not_empty",
                    "the tenant stores something",
                ));
            }
            let unpack = sh.root.join("incoming").join("import");
            let _ = std::fs::remove_dir_all(&unpack);
            tar::Archive::new(body.as_slice())
                .unpack(&unpack)
                .map_err(|e| Error::io(&unpack, e))?;
            let src = FolderStore::open(&unpack, FolderMode::Mirror)?;
            mirror(
                &src,
                &sh.stores.get().expect("the tenant exists").1,
                &MirrorOptions {
                    records_after: String::new(),
                    blobs_after: String::new(),
                    page_size: 1000,
                },
            )?;
            let _ = std::fs::remove_dir_all(&unpack);
            json(201, serde_json::json!({}))
        }
        (Method::Delete, []) => purge(sh, subject)?,
        _ => error(404, "not_found", "no such route"),
    })
}

/// `purgeTenant`: an admin, and a stored purge/main that names this vault,
/// has not expired and whose nonce is unused.
fn purge(sh: &Shared, subject: &str) -> crate::Result<Resp> {
    let admin = sh
        .members
        .lock()
        .expect("not poisoned")
        .iter()
        .any(|(s, r)| s == subject && r == "admin");
    if !admin {
        return Ok(error(403, "forbidden", "only an admin purges"));
    }
    let invalid = |why: &str| Ok(error(409, "purge_invalid", why));
    let Some(st) = sh.purge_statement.lock().expect("not poisoned").clone() else {
        return invalid("no purge statement is stored");
    };
    let body = proto::Purge::decode(st.body.as_ref())
        .map_err(|_| Error::Protocol("not a Purge".into()))?;
    if body.vault != sh.url {
        return invalid("the purge statement names another vault");
    }
    if body.not_after_ms < crate::now_ms() {
        return invalid("the purge statement has expired");
    }
    if !sh
        .purge_nonces
        .lock()
        .expect("not poisoned")
        .insert(body.nonce.to_vec())
    {
        return invalid("the purge statement's nonce is used");
    }
    *sh.created_at.lock().expect("not poisoned") = None;
    sh.members.lock().expect("not poisoned").clear();
    Ok(Response::from_data(Vec::new()).with_status_code(202))
}

/// The owner's keys, from the tenant's newest directory.
fn owner_keys(store: &FolderStore) -> crate::Result<KeySet> {
    let bytes = store
        .get_statement("directory", "main", None)?
        .ok_or_else(|| Error::Protocol("the tenant has no directory yet".into()))?;
    let st = inkluse_core::statement::parse_statement(&bytes)?;
    let dir = proto::Directory::decode(st.body.as_ref())
        .map_err(|_| Error::Protocol("not a Directory".into()))?;
    Ok(KeySet::from_proto(&dir.owner.ok_or_else(|| {
        Error::Protocol("a directory without owner keys".into())
    })?)?)
}

/// `listTenants` and `createTenant`.
fn tenants(sh: &Shared, method: &Method, subject: &str, body: &[u8]) -> crate::Result<Resp> {
    Ok(match method {
        Method::Get => {
            let Some(oa) = sh.store().map(|s| *s.owner_anchor()) else {
                return Ok(json(200, serde_json::json!({ "tenants": [] })));
            };
            let created = *sh.created_at.lock().expect("not poisoned");
            let role = sh
                .members
                .lock()
                .expect("not poisoned")
                .iter()
                .find(|(s, _)| s == subject)
                .map(|(_, r)| r.clone());
            let listed: Vec<serde_json::Value> = created
                .zip(role)
                .map(|(at, role)| {
                    serde_json::json!({
                        "owner_anchor": hex_encode(&oa),
                        "tenant": hex_encode(&inkluse_core::keys::tenant_id(&oa)),
                        "role": role, "created_at": at,
                    })
                })
                .into_iter()
                .collect();
            json(200, serde_json::json!({ "tenants": listed }))
        }
        Method::Post => {
            let v: serde_json::Value = serde_json::from_slice(body)
                .map_err(|_| Error::Protocol("createTenant body".into()))?;
            let key = |k: &str| -> crate::Result<Vec<u8>> {
                Ok(inkluse_core::text::b64url_decode(
                    v["owner_keys"][k].as_str().unwrap_or(""),
                )?)
            };
            let keys = KeySet::from_proto(&proto::KeySet {
                ed25519: key("ed25519")?.into(),
                slh_dsa_sha2_192s: key("slh_dsa_sha2_192s")?.into(),
                slh_dsa_shake_192s: key("slh_dsa_shake_192s")?.into(),
            })?;
            let claim = inkluse_core::statement::parse_statement(
                &inkluse_core::text::b64url_decode(v["claim"].as_str().unwrap_or(""))?,
            )?;
            let presented = v["invite_code"].as_str();
            let minted = {
                let invites = sh.invites.lock().expect("not poisoned");
                presented.and_then(|code| {
                    invites.iter().position(|i| {
                        i.code == code
                            && !i.used
                            && !i.cancelled
                            && i.expires_at_ms > crate::now_ms()
                    })
                })
            };
            let invite = sh.invite.lock().expect("not poisoned").clone();
            if minted.is_none()
                && invite
                    .as_deref()
                    .is_some_and(|code| presented != Some(code))
            {
                return Ok(error(
                    403,
                    "invite_invalid",
                    "the invite code is missing or unknown",
                ));
            }
            let oa = match sh.store() {
                Some(s) => *s.owner_anchor(),
                None => keys.owner_anchor(),
            };
            if keys.owner_anchor() != oa {
                return Ok(error(
                    403,
                    "invite_invalid",
                    "this mock serves another tenant",
                ));
            }
            if claim.statement_class != inkluse_core::statement::CLAIM
                || inkluse_core::statement::verify_statement(
                    &claim,
                    &keys,
                    &inkluse_core::keys::tenant_id(&oa),
                    true,
                )
                .is_err()
            {
                return Ok(error(422, "claim_invalid", "the claim does not verify"));
            }
            let mut created = sh.created_at.lock().expect("not poisoned");
            if created.is_some() {
                return Ok(error(
                    409,
                    "tenant_exists",
                    "a tenant with this owner anchor exists",
                ));
            }
            if sh.stores.get().is_none() {
                let _ = sh.stores.set(Shared::stores_for(&sh.root, &oa)?);
            }
            *created = Some(crate::now_ms());
            if let Some(i) = minted {
                let mut invites = sh.invites.lock().expect("not poisoned");
                invites[i].used = true;
                *sh.quota.lock().expect("not poisoned") = invites[i].quota_bytes;
            }
            sh.members
                .lock()
                .expect("not poisoned")
                .push((subject.to_string(), "admin".into()));
            json(201, serde_json::json!({}))
        }
        _ => error(405, "method_not_allowed", "no such method"),
    })
}

/// `listSignIns` and `revokeSignIn`; `rest` is what follows `/api/v1/me/sign-ins`.
fn sign_ins(sh: &Shared, method: &Method, rest: &str) -> Resp {
    let mut all = sh.sign_ins.lock().expect("not poisoned");
    let parts: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    match (method, parts.as_slice()) {
        (Method::Get, [""]) => {
            let listed: Vec<serde_json::Value> = all
                .iter()
                .map(|s| {
                    let mut row = serde_json::json!({
                        "id": s.id, "kind": s.kind, "created_at": s.created_at_ms,
                        "last_seen_at": s.last_seen_at_ms, "revoked": s.revoked,
                        "current": s.current,
                    });
                    if let Some(n) = &s.device_name {
                        row["device_name"] = n.as_str().into();
                    }
                    row
                })
                .collect();
            json(200, serde_json::json!({ "sign_ins": listed }))
        }
        (Method::Post, [id, "revoke"]) => {
            match all
                .iter_mut()
                .find(|s| s.id == *id || (*id == "current" && s.current))
            {
                Some(s) => {
                    s.revoked = true;
                    Response::from_data(Vec::new()).with_status_code(204)
                }
                None => error(404, "sign_in_not_found", "no such sign-in"),
            }
        }
        _ => error(404, "not_found", "no such route"),
    }
}

/// The operator routes: `createInvite`, `adminListInvites`, `adminCancelInvite`,
/// `adminListTenants` and `adminUpdateTenant`, for a subject made an operator only.
fn admin(
    sh: &Shared,
    method: &Method,
    subject: &str,
    rest: &str,
    body: &[u8],
) -> crate::Result<Resp> {
    if !sh.operators.lock().expect("not poisoned").contains(subject) {
        return Ok(error(
            403,
            "operator_only",
            "operator routes are for auth.operator_subjects",
        ));
    }
    let anchor = sh
        .store()
        .map(|s| *s.owner_anchor())
        .filter(|_| sh.created_at.lock().expect("not poisoned").is_some());
    Ok(match (method, rest) {
        (Method::Post, "invites") => {
            let v: serde_json::Value = serde_json::from_slice(body)
                .map_err(|_| Error::Protocol("createInvite body".into()))?;
            let (Some(quota_bytes), Some(expires_at_ms)) =
                (v["quota_bytes"].as_u64(), v["expires_at"].as_i64())
            else {
                return Ok(error(400, "invalid_request", "quota_bytes and expires_at"));
            };
            if expires_at_ms <= crate::now_ms() {
                return Ok(error(400, "invalid_request", "expires_at has passed"));
            }
            let code = b64url_encode(&inkluse_core::primitives::os_random::<32>());
            let id = {
                let h = hex_encode(&inkluse_core::primitives::os_random::<16>());
                format!(
                    "{}-{}-4{}-8{}-{}",
                    &h[..8],
                    &h[8..12],
                    &h[13..16],
                    &h[17..20],
                    &h[20..]
                )
            };
            sh.invites.lock().expect("not poisoned").push(MockInvite {
                id,
                code: code.clone(),
                quota_bytes,
                expires_at_ms,
                note: v["note"].as_str().map(str::to_string),
                created_at_ms: crate::now_ms(),
                used: false,
                cancelled: false,
            });
            json(
                201,
                serde_json::json!({"code": code, "expires_at": expires_at_ms}),
            )
        }
        (Method::Get, "invites") => {
            let listed: Vec<serde_json::Value> = sh
                .invites
                .lock()
                .expect("not poisoned")
                .iter()
                .filter(|i| !i.used && !i.cancelled && i.expires_at_ms > crate::now_ms())
                .map(|i| {
                    let mut row = serde_json::json!({
                        "id": i.id, "quota_bytes": i.quota_bytes,
                        "created_at": i.created_at_ms, "expires_at": i.expires_at_ms,
                    });
                    if let Some(n) = &i.note {
                        row["note"] = n.as_str().into();
                    }
                    row
                })
                .collect();
            json(200, serde_json::json!({ "invites": listed }))
        }
        (Method::Delete, rest) if rest.starts_with("invites/") => {
            let named = &rest["invites/".len()..];
            let mut invites = sh.invites.lock().expect("not poisoned");
            match invites.iter_mut().find(|i| {
                i.id == named && !i.used && !i.cancelled && i.expires_at_ms > crate::now_ms()
            }) {
                Some(i) => {
                    i.cancelled = true;
                    Response::from_data(Vec::new()).with_status_code(204)
                }
                None => error(404, "invite_not_found", "no such invite"),
            }
        }
        (Method::Get, "tenants") => {
            let listed: Vec<serde_json::Value> = anchor
                .map(|oa| {
                    serde_json::json!({
                        "owner_anchor": hex_encode(&oa),
                        "tenant": hex_encode(&inkluse_core::keys::tenant_id(&oa)),
                        "created_at": sh.created_at.lock().expect("not poisoned").unwrap_or(0),
                        "used_bytes": 0,
                        "quota_bytes": *sh.quota.lock().expect("not poisoned"),
                    })
                })
                .into_iter()
                .collect();
            json(200, serde_json::json!({ "tenants": listed }))
        }
        (Method::Patch, rest) if rest.starts_with("tenants/") => {
            let named = &rest["tenants/".len()..];
            if anchor.is_none_or(|oa| hex_encode(&oa) != named) {
                return Ok(error(404, "tenant_not_found", "no such tenant"));
            }
            let v: serde_json::Value = serde_json::from_slice(body)
                .map_err(|_| Error::Protocol("adminUpdateTenant body".into()))?;
            let Some(q) = v["quota_bytes"].as_u64() else {
                return Ok(error(400, "invalid_request", "quota_bytes"));
            };
            *sh.quota.lock().expect("not poisoned") = q;
            Response::from_data(Vec::new()).with_status_code(204)
        }
        _ => error(404, "not_found", "no such route"),
    })
}

fn parse16(hex: &str) -> crate::Result<[u8; 16]> {
    hex_decode(hex)?
        .try_into()
        .map_err(|_| Error::Protocol("an id is not 16 bytes".into()))
}
