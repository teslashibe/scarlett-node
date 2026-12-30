use std::{
    collections::HashMap,
    env,
    net::IpAddr,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt},
    net::TcpListener,
};
use tokio_util::io::ReaderStream;

use crate::{
    redditpolicy,
    relay::verifier::{Conn, Failure, HopClock, TimedOut, Timing, TokenWait, WebReader, web_session},
    verifier_attest::{self, Attestation, Signer, WebHopInput, XExchangeInput},
    verifier_store::{self, Record, Store},
    webpolicy::{self, Framer},
    xpolicy::{self, Exchange, ProofMode, Spec},
};

const MAX_TTL: Duration = Duration::from_secs(600);
const MAX_SENT: usize = 16 << 10;
const MAX_RECV: usize = xpolicy::MAX_RECV;
const MAX_DURABLE_X_EXCHANGES: usize = 10;
const READ_SLOTS: usize = 16;
const PRE_TOKEN_LIMIT: usize = 2048;
const PRE_TOKEN_PER_ADDRESS: usize = 64;

struct Config {
    key: String,
    signer: Arc<Signer>,
    session_limit: Duration,
    limits: verifier_store::Limits,
    concurrency: usize,
    slots: Arc<tokio::sync::Semaphore>,
    relay_tls: Arc<rustls::ClientConfig>,
    web_concurrency: usize,
    web_slots: Arc<tokio::sync::Semaphore>,
    web_timing: Timing,
    busy_refusals: AtomicU64,
    events: crate::verifier_events::Feed,
    pre_token: Arc<PreToken>,
    token_wait: Duration,
    idle_wait: Duration,
}

impl Config {
    fn new(
        key: String,
        signer: Arc<Signer>,
        session_limit: Duration,
        limits: verifier_store::Limits,
        concurrency: usize,
        web_concurrency: usize,
        relay_tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            key,
            signer,
            session_limit,
            limits,
            concurrency,
            slots: Arc::new(tokio::sync::Semaphore::new(concurrency)),
            relay_tls,
            web_concurrency,
            web_slots: Arc::new(tokio::sync::Semaphore::new(web_concurrency)),
            web_timing: Timing::WEB,
            busy_refusals: AtomicU64::new(0),
            events: crate::verifier_events::Feed::new(),
            pre_token: Arc::new(PreToken::new(PRE_TOKEN_LIMIT, PRE_TOKEN_PER_ADDRESS)),
            token_wait: Duration::from_secs(10),
            idle_wait: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Status {
    Rejected {
        reason: String,
    },
    Expired,
    XRead {
        remaining_attempts: usize,
        complete: bool,
        pending: Vec<usize>,
        exchanges: Vec<XRecord>,
        rejections: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attestation: Option<Attestation>,
    },
    WebRead {
        remaining_sessions: usize,
        complete: bool,
        next_url: Option<String>,
        hops: Vec<WebHop>,
        rejections: Vec<String>,
        rejection: Option<Rejection>,
        body_released_at_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attestation: Option<Attestation>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rejection {
    reason: String,
    received_bytes: u64,
    entity_bytes: u64,
    declared_bytes: Option<u64>,
}

impl Rejection {
    fn new(reason: &str, counts: webpolicy::Counts) -> Self {
        Self {
            reason: reason.into(),
            received_bytes: counts.received as u64,
            entity_bytes: counts.entity as u64,
            declared_bytes: counts.declared,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebHop {
    index: usize,
    url: String,
    status_code: u16,
    location: Option<String>,
    location_refused: Option<String>,
    head_base64: String,
    body_stored: bool,
    body_bytes: usize,
    body_sha256: String,
    response_sha256: String,
    framing: String,
    sent_bytes: usize,
    received_bytes: usize,
    server_name: String,
    tls_version: String,
    cipher_suite: String,
    alpn: Option<String>,
    cert_chain_sha256: String,
    leaf_cert_sha256: String,
    started_at_ms: u64,
    duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_cookie_names: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_cookie_sha256: Option<String>,
}

const WEB_REJECTIONS: [&str; 8] = [
    "tls_failed",
    "request_rejected",
    "page_too_large",
    "response_invalid",
    "server_closed",
    "session_timeout",
    "execution_uncertain",
    "proof_rejected",
];
const WEB_TLS_VERSION: &str = "TLSv1_3";
const WEB_CIPHER_SUITE: &str = "TLS13_AES_128_GCM_SHA256";

#[derive(Clone, Serialize, Deserialize)]
struct XRecord {
    index: usize,
    fulfilled: bool,
    #[serde(flatten)]
    exchange: Exchange,
    #[serde(skip)]
    cursors: Vec<String>,
    sent_bytes: usize,
    received_bytes: usize,
    duration_ms: u64,
}

#[derive(Clone)]
enum ReadSpecs {
    X(Arc<Vec<Spec>>, usize),
    Reddit(Arc<Vec<redditpolicy::Spec>>, usize),
}

impl ReadSpecs {
    fn len(&self) -> usize {
        match self {
            Self::X(specs, _) => specs.len(),
            Self::Reddit(specs, _) => specs.len(),
        }
    }

    fn attempts(&self) -> usize {
        match self {
            Self::X(_, attempts) | Self::Reddit(_, attempts) => *attempts,
        }
    }

    fn outcome(&self, exchange: &Exchange) -> (bool, Vec<String>) {
        match self {
            Self::X(..) => xpolicy::outcome(exchange),
            Self::Reddit(..) => redditpolicy::outcome(exchange),
        }
    }

    fn assign(&self, done: &[(usize, &Exchange, &[String])], exchange: &Exchange) -> Result<usize> {
        match self {
            Self::X(specs, _) => xpolicy::assign(specs, done, exchange),
            Self::Reddit(specs, _) => redditpolicy::assign(specs, done, exchange),
        }
    }

    fn provider(&self) -> &'static str {
        match self {
            Self::X(..) => "X",
            Self::Reddit(..) => "Reddit",
        }
    }
}

enum Kind {
    X(ReadSpecs, ProofMode),
    Web(Arc<webpolicy::Job>),
}

struct Entry {
    payload: Value,
    kind: Kind,
    expires: Instant,
    status: Status,
    expires_ms: u64,
    fence: String,
    in_flight: usize,
}

struct Sessions {
    by_job: HashMap<String, Entry>,
    by_token: HashMap<String, String>,
    store: Option<Store>,
    failed: bool,
    temp_bodies: Option<TempBodies>,
    purged: HashMap<String, u64>,
}

impl Default for Sessions {
    fn default() -> Self {
        Self {
            by_job: HashMap::new(),
            by_token: HashMap::new(),
            store: None,
            failed: false,
            temp_bodies: Some(TempBodies::new()),
            purged: HashMap::new(),
        }
    }
}

struct TempBodies(PathBuf);

impl TempBodies {
    fn new() -> Self {
        let dir = env::temp_dir().join(format!("scarlett-verifier-bodies-{:032x}", rand::random::<u128>()));
        let _ = std::fs::DirBuilder::new().mode(0o700).create(&dir);
        Self(dir)
    }
}

impl Drop for TempBodies {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum NoBody {
    Unknown,
    None,
    Released,
}

fn unlink_later(paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    tokio::task::spawn_blocking(move || {
        for path in paths {
            if let Err(e) = std::fs::remove_file(&path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("verifier: could not remove a page body file: {}", e.kind());
            }
        }
    });
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn kind(payload: &Value, durable: bool) -> Result<(Kind, Status)> {
    if payload["type"] == "x.read" {
        let (specs, max) = xpolicy::validate_job(payload)?;
        let mode = xpolicy::proof_mode(payload)?;
        if durable && (specs.len() > MAX_DURABLE_X_EXCHANGES || max != specs.len()) {
            bail!("durable X jobs require 1-{MAX_DURABLE_X_EXCHANGES} exchanges with one attempt each");
        }
        let pending = (0..specs.len()).collect();
        Ok((
            Kind::X(ReadSpecs::X(Arc::new(specs), max), mode),
            Status::XRead {
                remaining_attempts: max,
                complete: false,
                pending,
                exchanges: Vec::new(),
                rejections: Vec::new(),
                attestation: None,
            },
        ))
    } else if payload["type"] == "reddit.read" {
        let (specs, max) = redditpolicy::validate_job(payload)?;
        let mode = redditpolicy::proof_mode(payload)?;
        if durable && (specs.len() > MAX_DURABLE_X_EXCHANGES || !(2 * specs.len()..=3 * specs.len()).contains(&max)) {
            bail!("durable Reddit jobs require 1-{MAX_DURABLE_X_EXCHANGES} exchanges with 2-3 attempts each");
        }
        let pending = (0..specs.len()).collect();
        Ok((
            Kind::X(ReadSpecs::Reddit(Arc::new(specs), max), mode),
            Status::XRead {
                remaining_attempts: max,
                complete: false,
                pending,
                exchanges: Vec::new(),
                rejections: Vec::new(),
                attestation: None,
            },
        ))
    } else if payload["type"] == webpolicy::PAYLOAD_TYPE {
        let job = webpolicy::validate_job(payload)?;
        let sessions = job.max_redirects + 1;
        Ok((
            Kind::Web(Arc::new(job)),
            Status::WebRead {
                remaining_sessions: sessions,
                complete: false,
                next_url: None,
                hops: Vec::new(),
                rejections: Vec::new(),
                rejection: None,
                body_released_at_ms: None,
                attestation: None,
            },
        ))
    } else {
        bail!("unsupported verifier job type")
    }
}

fn valid_attestation(att: &Attestation) -> bool {
    att.kind == verifier_attest::PROOF_TYPE
        && !att.key_id.is_empty()
        && att.receipt_sha256.len() == 64
        && att
            .receipt_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && att.signed_at_ms > 0
        && !att.signature.is_empty()
}

fn validate_receipt(kind: &Kind, status: &Status, in_flight: usize) -> Result<()> {
    match (kind, status) {
        (_, Status::Rejected { .. } | Status::Expired) if in_flight == 0 => Ok(()),
        (
            Kind::X(specs, _),
            Status::XRead {
                remaining_attempts,
                complete,
                pending,
                exchanges,
                rejections,
                attestation,
            },
        ) => {
            if remaining_attempts
                .checked_add(exchanges.len())
                .and_then(|n| n.checked_add(rejections.len()))
                .and_then(|n| n.checked_add(in_flight))
                != Some(specs.attempts())
            {
                bail!("invalid read receipt attempt count");
            }
            let mut done: Vec<(usize, &Exchange, &[String])> = Vec::new();
            let max_recv = match specs {
                ReadSpecs::X(..) => MAX_RECV,
                ReadSpecs::Reddit(..) => redditpolicy::MAX_RECV,
            };
            let cursors: Vec<Vec<String>> = exchanges.iter().map(|r| specs.outcome(&r.exchange).1).collect();
            for (record, cursors) in exchanges.iter().zip(&cursors) {
                if record.index != specs.assign(&done, &record.exchange)?
                    || record.fulfilled != specs.outcome(&record.exchange).0
                    || record.sent_bytes > MAX_SENT
                    || record.received_bytes > max_recv
                {
                    bail!("invalid X receipt exchange");
                }
                if record.fulfilled {
                    done.push((record.index, &record.exchange, cursors));
                }
            }
            let expected: Vec<_> = (0..specs.len()).filter(|i| !done.iter().any(|(k, _, _)| k == i)).collect();
            if pending != &expected || *complete != expected.is_empty() {
                bail!("invalid X receipt completion");
            }
            if *complete != attestation.is_some() || attestation.as_ref().is_some_and(|a| !valid_attestation(a)) {
                bail!("invalid X receipt attestation");
            }
            Ok(())
        }
        (
            Kind::Web(job),
            Status::WebRead {
                remaining_sessions,
                complete,
                next_url,
                hops,
                rejections,
                rejection,
                body_released_at_ms,
                attestation,
            },
        ) => {
            if in_flight > 1
                || remaining_sessions
                    .checked_add(hops.len())
                    .and_then(|n| n.checked_add(rejections.len()))
                    .and_then(|n| n.checked_add(in_flight))
                    != Some(job.max_redirects + 1)
                || rejections.len() > 1
                || rejections.iter().any(|r| !WEB_REJECTIONS.contains(&r.as_str()))
                || ((in_flight > 0 || *complete) && !rejections.is_empty())
                || (in_flight > 0 && *complete)
            {
                bail!("invalid web receipt session count");
            }
            if rejection.as_ref().map(|r| r.reason.as_str()) != rejections.first().map(String::as_str)
                || rejection.as_ref().is_some_and(|r| r.entity_bytes > r.received_bytes)
            {
                bail!("invalid web receipt rejection");
            }
            let is_final = |hop: &WebHop| hop.location.is_none() || hop.index == job.max_redirects;
            for (i, hop) in hops.iter().enumerate() {
                let url = if i == 0 { Some(&job.url) } else { hops[i - 1].location.as_ref() };
                let last = i + 1 == hops.len();
                if hop.index != i
                    || Some(&hop.url) != url
                    || (!last && is_final(hop))
                    || hop.body_stored != (last && *complete)
                {
                    bail!("invalid web receipt chain");
                }
                valid_web_hop(job, hop)?;
            }
            let followable = hops
                .last()
                .and_then(|hop| hop.location.as_ref())
                .filter(|_| !*complete && rejections.is_empty());
            if *complete != hops.last().is_some_and(is_final)
                || next_url.as_ref() != followable
                || (body_released_at_ms.is_some() && !*complete)
            {
                bail!("invalid web receipt completion");
            }
            if (!hops.is_empty()) != attestation.is_some()
                || attestation.as_ref().is_some_and(|a| !valid_attestation(a))
            {
                bail!("invalid web receipt attestation");
            }
            Ok(())
        }
        _ => bail!("receipt status does not match the job"),
    }
}

fn web_json_bound(job: &webpolicy::Job) -> u64 {
    verifier_store::web_json_bound(job.max_redirects)
}

fn valid_web_hop(job: &webpolicy::Job, hop: &WebHop) -> Result<()> {
    let hex = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let canonical = |url: &str| webpolicy::canonical_url(url).ok().as_deref() == Some(url);
    let redirect = webpolicy::REDIRECTS.contains(&hop.status_code);
    let head = STANDARD.decode(&hop.head_base64).ok().filter(|head| head.len() <= webpolicy::MAX_HEAD);
    let node_ok = match job.policy {
        webpolicy::Policy::Relay => {
            hop.node_user_agent.is_none() && hop.node_cookie_names.is_none() && hop.node_cookie_sha256.is_none()
        }
        webpolicy::Policy::Browser => {
            hop.node_user_agent.as_deref().is_some_and(webpolicy::browser_user_agent)
                && hop.node_cookie_names.as_deref().is_some_and(|names| {
                    webpolicy::allowed_cookie_names(names) && names.is_empty() == hop.node_cookie_sha256.is_none()
                })
                && hop.node_cookie_sha256.as_deref().is_none_or(hex)
        }
    };
    if !node_ok {
        bail!("invalid web receipt node headers");
    }
    if !canonical(&hop.url)
        || hop.server_name != webpolicy::url_host(&hop.url)
        || !(200..=999).contains(&hop.status_code)
        || hop.location.as_deref().is_some_and(|next| !redirect || !canonical(next) || hop.location_refused.is_some())
        || hop
            .location_refused
            .as_deref()
            .is_some_and(|reason| !redirect || !webpolicy::UrlError::ALL.iter().any(|e| e.code() == reason))
        || head.is_none()
        || hop.body_bytes > hop.received_bytes
        || hop.body_bytes > job.max_response_bytes
        || hop.received_bytes > webpolicy::max_wire(job.max_response_bytes)
        || !(1..=crate::relay::MAX_REQUEST).contains(&hop.sent_bytes)
        || ![&hop.body_sha256, &hop.response_sha256, &hop.cert_chain_sha256, &hop.leaf_cert_sha256]
            .into_iter()
            .all(|h| hex(h))
        || !["none", "content_length", "chunked", "close"].contains(&hop.framing.as_str())
        || hop.tls_version != WEB_TLS_VERSION
        || hop.cipher_suite != WEB_CIPHER_SUITE
    {
        bail!("invalid web receipt hop");
    }
    Ok(())
}

impl Sessions {
    fn restore(store: Store, records: Vec<Record>) -> Result<Self> {
        let mut s = Self {
            by_job: HashMap::new(),
            by_token: HashMap::new(),
            store: Some(store),
            failed: false,
            temp_bodies: None,
            purged: HashMap::new(),
        };
        let now = now_ms();
        for r in records {
            if r.expires_ms > now.saturating_add(MAX_TTL.as_millis() as u64) {
                bail!("verifier receipt expiry exceeds the session bound");
            }
            if r.in_flight == 0
                && r.status["reason"] != "execution_uncertain"
                && now > r.expires_ms.saturating_add(verifier_store::retention_ms(&r.payload))
            {
                if let Some(body) = s.store.as_mut().unwrap().remove(&r.job_id, &r.attempt)?
                    && let Err(e) = std::fs::remove_file(body)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e.into());
                }
                continue;
            }
            let (kind, _) = kind(&r.payload, true)?;
            let mut status: Status = serde_json::from_value(r.status)?;
            validate_receipt(&kind, &status, r.in_flight)?;
            let mut token = r.token;
            if r.in_flight > 0 {
                if let Status::WebRead {
                    rejections,
                    rejection,
                    next_url,
                    ..
                } = &mut status
                {
                    rejections.push("execution_uncertain".into());
                    *rejection = Some(Rejection::new("execution_uncertain", webpolicy::Counts::default()));
                    *next_url = None;
                } else {
                    status = Status::Rejected {
                        reason: "execution_uncertain".into(),
                    };
                }
                token = None;
            }
            if let (Kind::X(specs, _), Status::XRead { exchanges, .. }) = (&kind, &mut status) {
                for record in exchanges.iter_mut().filter(|r| r.fulfilled) {
                    record.cursors = specs.outcome(&record.exchange).1;
                }
            }
            let reusable = match &status {
                Status::XRead {
                    remaining_attempts: 1..,
                    complete: false,
                    ..
                } => true,
                Status::WebRead {
                    remaining_sessions,
                    complete,
                    rejections,
                    ..
                } => *remaining_sessions > 0 && !complete && rejections.is_empty(),
                _ => false,
            };
            if r.expires_ms <= now || !reusable {
                token = None;
            }
            let key = job_key(&r.job_id, &r.attempt);
            if let Some(token) = token
                && s.by_token.insert(token, key.clone()).is_some()
            {
                bail!("duplicate persisted verifier token");
            }
            s.by_job.insert(
                key.clone(),
                Entry {
                    payload: r.payload,
                    kind,
                    status,
                    expires: Instant::now() + Duration::from_millis(r.expires_ms.saturating_sub(now)),
                    expires_ms: r.expires_ms,
                    fence: r.fence,
                    in_flight: 0,
                },
            );
            s.commit(&key)?;
        }
        Ok(s)
    }

    fn commit(&mut self, key: &str) -> Result<()> {
        let Some(store) = self.store.as_mut() else {
            return Ok(());
        };
        let entry = self.by_job.get(key).context("unknown receipt")?;
        let (job_id, attempt) = key.split_once('\n').context("invalid receipt key")?;
        let record = Record {
            schema: 1,
            job_id: job_id.into(),
            attempt: attempt.into(),
            fence: entry.fence.clone(),
            payload: entry.payload.clone(),
            status: serde_json::to_value(&entry.status)?,
            expires_ms: entry.expires_ms,
            in_flight: entry.in_flight,
            token: self
                .by_token
                .iter()
                .find(|(_, k)| k.as_str() == key)
                .map(|(t, _)| t.clone()),
        };
        let result = store.save(&record);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn body_path(&self, key: &str) -> PathBuf {
        let (job, attempt) = key.split_once('\n').unwrap_or((key, ""));
        match (&self.store, &self.temp_bodies) {
            (Some(store), _) => store.body_path(job, attempt),
            (None, Some(temp)) => temp.0.join(format!("{}{}", verifier_store::hash(key.as_bytes()), crate::body::SUFFIX)),
            (None, None) => PathBuf::from("/nonexistent"),
        }
    }

    fn body(&self, key: &str) -> Result<(PathBuf, u64, String), NoBody> {
        let Some(entry) = self.by_job.get(key) else {
            return Err(if self.purged.contains_key(key) {
                NoBody::Released
            } else {
                NoBody::Unknown
            });
        };
        match &entry.status {
            Status::WebRead {
                complete: true,
                hops,
                body_released_at_ms,
                ..
            } if hops.last().is_some_and(|hop| hop.body_stored) => {
                if body_released_at_ms.is_some() {
                    return Err(NoBody::Released);
                }
                let hop = hops.last().expect("a stored body has a hop");
                Ok((self.body_path(key), hop.body_bytes as u64, hop.body_sha256.clone()))
            }
            _ => Err(NoBody::None),
        }
    }

    fn purge(&mut self) -> Result<Vec<PathBuf>> {
        let now = now_ms();
        self.purged.retain(|_, at| now.saturating_sub(*at) < verifier_store::RETENTION_MS);
        let expired: Vec<_> = self
            .by_token
            .values()
            .filter(|key| self.by_job.get(*key).is_some_and(|e| e.in_flight == 0 && e.expires_ms <= now))
            .cloned()
            .collect();
        for key in expired {
            self.by_token.retain(|_, value| value != &key);
            self.commit(&key)?;
        }
        let durable = self.store.is_some();
        let retention = |e: &Entry| {
            if durable {
                verifier_store::retention_ms(&e.payload)
            } else {
                MAX_TTL.as_millis() as u64
            }
        };
        let stale: Vec<_> = self
            .by_job
            .iter()
            .filter(|(_, e)| {
                e.in_flight == 0
                    && !matches!(&e.status, Status::Rejected { reason } if reason == "execution_uncertain")
                    && now > e.expires_ms.saturating_add(retention(e))
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut bodies = Vec::new();
        for key in stale {
            if let Some(store) = self.store.as_mut() {
                let (job, attempt) = key.split_once('\n').context("invalid receipt key")?;
                match store.remove(job, attempt) {
                    Ok(body) => bodies.extend(body),
                    Err(e) => {
                        self.failed = true;
                        return Err(e);
                    }
                }
            } else if self.by_job.get(&key).is_some_and(|e| matches!(e.kind, Kind::Web(_))) {
                bodies.push(self.body_path(&key));
            }
            if self
                .by_job
                .get(&key)
                .is_some_and(|e| matches!(&e.status, Status::WebRead { hops, .. } if hops.last().is_some_and(|h| h.body_stored)))
            {
                self.purged.insert(key.clone(), now);
            }
            self.by_job.remove(&key);
            self.by_token.retain(|_, k| k != &key);
        }
        Ok(bodies)
    }
}

type Shared = Arc<(Config, Mutex<Sessions>)>;

fn bounded_env(name: &str, default: u64, min: u64, max: u64) -> Result<u64> {
    let value = match env::var(name) {
        Ok(raw) => raw.parse::<u64>().with_context(|| format!("invalid {name}"))?,
        Err(env::VarError::NotPresent) => default,
        Err(_) => bail!("invalid {name}"),
    };
    if !(min..=max).contains(&value) {
        bail!("invalid {name}");
    }
    Ok(value)
}

pub async fn run() -> Result<()> {
    let key = env::var("SCARLETT_VERIFIER_KEY").unwrap_or_default();
    if key.len() < 32 {
        bail!("SCARLETT_VERIFIER_KEY must be at least 32 characters");
    }
    let signer = Arc::new(Signer::from_env()?);
    let listen = env::var("SCARLETT_VERIFIER_LISTEN").unwrap_or_else(|_| "0.0.0.0:7047".into());
    let api = env::var("SCARLETT_VERIFIER_API").unwrap_or_else(|_| "127.0.0.1:7070".into());
    let limit = env::var("SESSION_TIMEOUT_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    let limits = verifier_store::Limits {
        max_records: bounded_env("SCARLETT_VERIFIER_MAX_RECORDS", 1024, 1, 1_000_000)? as usize,
        max_record_bytes: bounded_env("SCARLETT_VERIFIER_MAX_RECORD_BYTES", 64 << 20, 1 << 20, 64 << 20)?,
        max_total_bytes: bounded_env("SCARLETT_VERIFIER_MAX_TOTAL_BYTES", 256 << 20, 1 << 20, 1 << 40)?,
        max_web_bytes: bounded_env("SCARLETT_VERIFIER_MAX_WEB_BYTES", verifier_store::MAX_WEB_BYTES, verifier_store::WEB_RESERVATION, 1 << 40)?,
    };
    if limits.max_web_bytes + limits.max_record_bytes > limits.max_total_bytes {
        bail!("SCARLETT_VERIFIER_MAX_WEB_BYTES must leave a full receipt (SCARLETT_VERIFIER_MAX_RECORD_BYTES) in SCARLETT_VERIFIER_MAX_TOTAL_BYTES");
    }
    let limits = limits.validate()?;
    let concurrency = bounded_env("SCARLETT_VERIFIER_CONCURRENCY", 64, 1, 256)? as usize;
    let web_concurrency = bounded_env("SCARLETT_VERIFIER_WEB_CONCURRENCY", 48, 1, (256 - READ_SLOTS) as u64)? as usize;
    if web_concurrency + READ_SLOTS > concurrency {
        bail!("SCARLETT_VERIFIER_WEB_CONCURRENCY must leave {READ_SLOTS} of SCARLETT_VERIFIER_CONCURRENCY to X and Reddit");
    }
    let sessions = if let Ok(dir) = env::var("SCARLETT_VERIFIER_STATE_DIR") {
        let (store, records) = Store::open_with_limits(std::path::Path::new(&dir), limits)?;
        Sessions::restore(store, records)?
    } else {
        Sessions::default()
    };
    if !api.parse::<std::net::SocketAddr>().is_ok_and(|a| a.ip().is_loopback()) {
        bail!("verifier API must bind loopback");
    }
    let cert = env::var("SCARLETT_VERIFIER_TLS_CERT").ok();
    let private_key = env::var("SCARLETT_VERIFIER_TLS_KEY").ok();
    let plaintext = env::var("SCARLETT_VERIFIER_PLAINTEXT_FIXTURE").as_deref() == Ok("1");
    let acceptor = match (cert, private_key) {
        (Some(cert), Some(key)) if !plaintext => Some(crate::control::acceptor(&cert, &key)?),
        (None, None) if plaintext && listen.parse::<std::net::SocketAddr>().is_ok_and(|a| a.ip().is_loopback()) => None,
        _ => bail!("verifier needs a TLS certificate/key or an explicit loopback plaintext fixture"),
    };
    let pre_token_limit = bounded_env("SCARLETT_VERIFIER_PRE_TOKEN_LIMIT", PRE_TOKEN_LIMIT as u64, 16, 65_536)? as usize;
    let pre_token_per_address = bounded_env("SCARLETT_VERIFIER_PRE_TOKEN_PER_ADDRESS", PRE_TOKEN_PER_ADDRESS as u64, 1, pre_token_limit as u64)? as usize;
    let relay_tls = crate::relay::verifier::production_tls_config()?;
    let mut config = Config::new(key, signer, Duration::from_secs(limit), limits, concurrency, web_concurrency, relay_tls);
    config.pre_token = Arc::new(PreToken::new(pre_token_limit, pre_token_per_address));
    let shared: Shared = Arc::new((config, Mutex::new(sessions)));
    let cleanup = shared.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let purged = cleanup.1.lock().unwrap().purge();
            match purged {
                Ok(bodies) => unlink_later(bodies),
                Err(_) => eprintln!("verifier state unavailable"),
            }
        }
    });

    let router = Router::new()
        .route("/v1/sessions", post(create))
        .route("/v1/sessions/{job_id}/{attempt}", get(status).delete(revoke))
        .route("/v1/sessions/{job_id}/{attempt}/body", get(get_body).delete(delete_body))
        .route("/v1/capacity", get(capacity))
        .route("/v1/events", get(events))
        .route("/v1/keys", get(keys))
        .with_state(shared.clone());
    let api_listener = TcpListener::bind(&api).await.with_context(|| format!("binding {api}"))?;
    tokio::spawn(async move {
        if let Err(e) = axum::serve(api_listener, router).await {
            eprintln!("verifier API stopped: {e}");
        }
    });

    let listener = TcpListener::bind(&listen).await.with_context(|| format!("binding {listen}"))?;
    println!("verifier: sessions on {listen} ({concurrency}, {web_concurrency} for web; {pre_token_limit} waiting, {pre_token_per_address} per address), API on {api}");
    serve(listener, shared, acceptor).await
}

async fn serve(listener: TcpListener, shared: Shared, acceptor: Option<tokio_rustls::TlsAcceptor>) -> Result<()> {
    let mut refusals_noted = None::<Instant>;
    loop {
        let (socket, peer) = listener.accept().await?;
        let Some(waiting) = shared.0.pre_token.take(peer.ip()) else {
            if refusals_noted.is_none_or(|at| at.elapsed() >= Duration::from_secs(10)) {
                refusals_noted = Some(Instant::now());
                let view = shared.0.pre_token.view();
                println!(
                    "verifier: refused a waiting connection from {} ({} waiting; refused so far: {} for its address, {} in all)",
                    peer.ip(),
                    view["connections"],
                    view["refused_per_address"],
                    view["refused_global"]
                );
            }
            continue;
        };
        let _ = socket.set_nodelay(true);
        let shared = shared.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let socket: crate::control::Socket = if let Some(acceptor) = acceptor {
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(socket)).await {
                    Ok(Ok(socket)) => Box::new(socket),
                    _ => return,
                }
            } else {
                Box::new(socket)
            };
            if let Err(e) = handle(shared, socket, waiting, peer.ip()).await {
                println!("verifier: session from {peer} ended without a result: {}", loggable(&e));
            }
        });
    }
}

struct PreToken {
    places: Arc<tokio::sync::Semaphore>,
    limit: usize,
    per_address: usize,
    by_address: Mutex<HashMap<IpAddr, usize>>,
    refused_global: AtomicU64,
    refused_per_address: AtomicU64,
}

struct Waiting {
    pre_token: Arc<PreToken>,
    address: IpAddr,
    _place: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut by_address = self.pre_token.by_address.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = by_address.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                by_address.remove(&self.address);
            }
        }
    }
}

impl PreToken {
    fn new(limit: usize, per_address: usize) -> Self {
        Self {
            places: Arc::new(tokio::sync::Semaphore::new(limit)),
            limit,
            per_address,
            by_address: Mutex::new(HashMap::new()),
            refused_global: AtomicU64::new(0),
            refused_per_address: AtomicU64::new(0),
        }
    }

    fn source(ip: IpAddr) -> IpAddr {
        match ip.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
            v4 => v4,
        }
    }

    fn take(self: &Arc<Self>, ip: IpAddr) -> Option<Waiting> {
        let Ok(place) = self.places.clone().try_acquire_owned() else {
            self.refused_global.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let address = Self::source(ip);
        let mut by_address = self.by_address.lock().unwrap_or_else(|e| e.into_inner());
        let count = by_address.entry(address).or_insert(0);
        if *count >= self.per_address {
            drop(by_address);
            self.refused_per_address.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        *count += 1;
        Some(Waiting {
            pre_token: self.clone(),
            address,
            _place: place,
        })
    }

    fn view(&self) -> Value {
        serde_json::json!({
            "connections": self.limit - self.places.available_permits(),
            "limit": self.limit,
            "per_address_limit": self.per_address,
            "refused_global": self.refused_global.load(Ordering::Relaxed),
            "refused_per_address": self.refused_per_address.load(Ordering::Relaxed),
        })
    }
}

fn authorized(config: &Config, headers: &HeaderMap) -> bool {
    let Some(given) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let given_hash = Sha256::digest(given.as_bytes());
    let expected_hash = Sha256::digest(config.key.as_bytes());
    bool::from(given_hash.as_slice().ct_eq(expected_hash.as_slice()))
}

fn job_key(job_id: &str, attempt: &str) -> String {
    format!("{job_id}\n{attempt}")
}

fn attempt_of(key: &str) -> &str {
    key.split_once('\n').map_or("", |(_, attempt)| attempt)
}

#[derive(Deserialize)]
struct CreateRequest {
    job_id: String,
    attempt: String,
    payload: Value,
    ttl_seconds: Option<u64>,
    fence: Option<String>,
    expires_at_ms: Option<u64>,
}

async fn keys(State(shared): State<Shared>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !authorized(&shared.0, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "verifier key required"})));
    }
    (StatusCode::OK, Json(shared.0.signer.keys_json()))
}

async fn create(State(shared): State<Shared>, headers: HeaderMap, Json(request): Json<CreateRequest>) -> (StatusCode, Json<Value>) {
    let (config, sessions) = &*shared;
    if !authorized(config, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "verifier key required"})));
    }
    if !verifier_store::field(&request.job_id)
        || !verifier_store::field(&request.attempt)
        || request.fence.as_ref().is_some_and(|f| !verifier_store::field(f))
    {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid job or attempt"})));
    }
    let mut sessions = sessions.lock().unwrap();
    if sessions.failed {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error":"verifier state unavailable"})));
    }
    match sessions.purge() {
        Ok(bodies) => unlink_later(bodies),
        Err(_) => {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error":"verifier state unavailable"})));
        }
    }
    let durable = sessions.store.is_some();
    if durable && (request.fence.is_none() || request.expires_at_ms.is_none()) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"durable sessions require a fence and absolute expiry"})));
    }
    let validated = kind(&request.payload, durable);
    let (kind, initial) = match validated {
        Ok(v) => v,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": e.to_string()})));
        }
    };
    if let Kind::X(ReadSpecs::Reddit(_, attempts), _) = &kind
        && durable
        && redditpolicy::receipt_bound(serde_json::to_vec(&request.payload).expect("JSON value").len(), *attempts) > config.limits.max_record_bytes
    {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error":"verifier record limit is below this Reddit job's receipt bound"})));
    }
    if let Kind::Web(job) = &kind
        && durable
        && web_json_bound(job) > config.limits.max_record_bytes
    {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error":"verifier record limit is below this web job's receipt"})));
    }
    let now = now_ms();
    let expires_ms = request
        .expires_at_ms
        .unwrap_or(now.saturating_add(request.ttl_seconds.unwrap_or(300).min(600) * 1000));
    if expires_ms <= now || expires_ms > now.saturating_add(MAX_TTL.as_millis() as u64) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"invalid session expiry"})));
    }
    let ttl = Duration::from_millis(expires_ms - now);
    let token: String = rand::random::<[u8; 32]>().iter().map(|b| format!("{b:02x}")).collect();
    let key = job_key(&request.job_id, &request.attempt);
    if let Some(existing) = sessions.by_job.get(&key) {
        if durable
            && existing.payload == request.payload
            && existing.fence == request.fence.clone().unwrap_or_default()
            && existing.expires_ms == expires_ms
            && existing.in_flight == 0
            && let Some((token, _)) = sessions.by_token.iter().find(|(_, k)| *k == &key)
        {
            return (StatusCode::CREATED, Json(serde_json::json!({"token":token,"durable":true})));
        }
        return (StatusCode::CONFLICT, Json(serde_json::json!({"error": "session already exists for this attempt"})));
    }
    if sessions.by_job.len() >= config.limits.max_records
        || sessions.store.as_ref().is_some_and(|store| !store.can_reserve(&request.payload))
    {
        let pool_full = matches!(kind, Kind::Web(_))
            && sessions.by_job.len() < config.limits.max_records
            && sessions.store.as_ref().is_some_and(|store| !store.web_pool().can_register);
        let error = if pool_full {
            "verifier web capacity reached"
        } else {
            "verifier session capacity reached"
        };
        return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error": error})));
    }
    sessions.by_job.insert(
        key.clone(),
        Entry {
            payload: request.payload,
            kind,
            expires: Instant::now() + ttl,
            expires_ms,
            fence: request.fence.unwrap_or_default(),
            status: initial,
            in_flight: 0,
        },
    );
    sessions.by_token.insert(token.clone(), key.clone());
    if sessions.commit(&key).is_err() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error":"verifier state unavailable"})));
    }
    (StatusCode::CREATED, Json(serde_json::json!({"token": token,"durable":durable})))
}

async fn capacity(State(shared): State<Shared>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !authorized(&shared.0, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error":"verifier key required"})));
    }
    let config = &shared.0;
    let sessions = shared.1.lock().unwrap();
    let storage = sessions.store.as_ref().map(Store::capacity);
    let pool = sessions
        .store
        .as_ref()
        .map(Store::web_pool)
        .unwrap_or(verifier_store::WebPool {
            can_register: true,
            reserved_bytes: 0,
            body_files: 0,
            body_bytes: 0,
            max_bytes: config.limits.max_web_bytes,
        });
    let mut web = serde_json::to_value(pool).unwrap_or_default();
    web["concurrency"] = config.web_concurrency.into();
    web["active_sessions"] = (config.web_concurrency - config.web_slots.available_permits()).into();
    web["busy_refusals"] = config.busy_refusals.load(Ordering::Relaxed).into();
    (
        if sessions.failed {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        },
        Json(serde_json::json!({
            "healthy": !sessions.failed,
            "durable": sessions.store.is_some(),
            "concurrency": config.concurrency,
            "records": sessions.by_job.len(),
            "storage": storage,
            "limits": config.limits,
            "web": web,
            "active_connections": config.concurrency - config.slots.available_permits(),
            "pre_token": config.pre_token.view(),
            "in_flight_proofs": sessions.by_job.values().map(|entry| entry.in_flight).sum::<usize>(),
            "pending_sessions": sessions.by_token.values().filter(|key| sessions.by_job.get(*key).is_some_and(|entry| entry.expires_ms > now_ms())).count()
        })),
    )
}

async fn status(State(shared): State<Shared>, headers: HeaderMap, Path((job_id, attempt)): Path<(String, String)>) -> (StatusCode, Json<Value>) {
    let (config, sessions) = &*shared;
    if !authorized(config, &headers) {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "verifier key required"})));
    }
    let sessions = sessions.lock().unwrap();
    if sessions.failed {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error":"verifier state unavailable"})));
    }
    let Some(entry) = sessions.by_job.get(&job_key(&job_id, &attempt)) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "unknown session"})));
    };
    let status = match entry.status {
        Status::XRead { complete: false, .. } if Instant::now() >= entry.expires => Status::Expired,
        Status::WebRead { ref hops, .. } if hops.is_empty() && Instant::now() >= entry.expires => Status::Expired,
        ref other => other.clone(),
    };
    let mut response = serde_json::to_value(status).unwrap_or_default();
    response["durable"] = sessions.store.is_some().into();
    response["job_id"] = job_id.into();
    response["attempt"] = attempt.into();
    response["fence"] = entry.fence.clone().into();
    response["expires_at_ms"] = entry.expires_ms.into();
    response["request_sha256"] = verifier_store::hash(&serde_json::to_vec(&entry.payload).unwrap_or_default()).into();
    (StatusCode::OK, Json(response))
}

#[derive(Deserialize)]
struct EventsQuery {
    after: Option<String>,
    wait: Option<String>,
    epoch: Option<String>,
}

async fn events(State(shared): State<Shared>, headers: HeaderMap, Query(query): Query<EventsQuery>) -> Response {
    use crate::verifier_events::{MAX_REPLY, Read};
    let (config, sessions) = &*shared;
    if !authorized(config, &headers) {
        return error_response(StatusCode::UNAUTHORIZED, "verifier key required");
    }
    if sessions.lock().unwrap().failed {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "verifier state unavailable");
    }
    let number = |value: &str| {
        (!value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit()))
            .then(|| value.parse::<u64>().ok())
            .flatten()
    };
    let Some(after) = query.after.as_deref().and_then(number) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid after");
    };
    let wait = match query.wait.as_deref().map(number) {
        None => 20,
        Some(Some(wait @ 1..=25)) => wait,
        Some(_) => return error_response(StatusCode::BAD_REQUEST, "invalid wait"),
    };
    let feed = &config.events;
    let reply = |events: Vec<crate::verifier_events::Event>, next: u64, reset: bool| {
        let mut body = serde_json::json!({"epoch": feed.epoch, "events": events, "next": next});
        if reset {
            body["reset"] = true.into();
        }
        (StatusCode::OK, Json(body)).into_response()
    };
    if query.epoch.as_deref().is_some_and(|epoch| epoch != feed.epoch) {
        return reply(Vec::new(), feed.head(), true);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
    let mut appended = feed.subscribe();
    loop {
        match feed.read(after, MAX_REPLY) {
            Read::Reset { next } => return reply(Vec::new(), next, true),
            Read::Events(events, next) if !events.is_empty() => return reply(events, next, false),
            Read::Events(..) => {}
        }
        if !matches!(tokio::time::timeout_at(deadline, appended.changed()).await, Ok(Ok(()))) {
            return StatusCode::NO_CONTENT.into_response();
        }
    }
}

fn error_response(status: StatusCode, error: &str) -> Response {
    (status, Json(serde_json::json!({ "error": error }))).into_response()
}

fn byte_range(value: &HeaderValue, len: u64) -> Result<(u64, u64), ()> {
    let spec = value.to_str().map_err(drop)?.trim().strip_prefix("bytes=").ok_or(())?;
    let (first, last) = spec.split_once('-').ok_or(())?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(first) || !(last.is_empty() || digits(last)) {
        return Err(());
    }
    let first: u64 = first.parse().map_err(drop)?;
    let last = if last.is_empty() {
        len.saturating_sub(1)
    } else {
        last.parse::<u64>().map_err(drop)?.min(len.saturating_sub(1))
    };
    if first >= len || first > last {
        return Err(());
    }
    Ok((first, last))
}

async fn get_body(State(shared): State<Shared>, headers: HeaderMap, Path((job_id, attempt)): Path<(String, String)>) -> Response {
    let (config, sessions) = &*shared;
    if !authorized(config, &headers) {
        return error_response(StatusCode::UNAUTHORIZED, "verifier key required");
    }
    let found = {
        let sessions = sessions.lock().unwrap();
        if sessions.failed {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "verifier state unavailable");
        }
        sessions.body(&job_key(&job_id, &attempt))
    };
    let (path, bytes, sha256) = match found {
        Ok(found) => found,
        Err(NoBody::Unknown) => return error_response(StatusCode::NOT_FOUND, "unknown session"),
        Err(NoBody::None) => return error_response(StatusCode::NOT_FOUND, "no body"),
        Err(NoBody::Released) => return error_response(StatusCode::GONE, "body released"),
    };
    let range = match headers.get(header::RANGE).map(|value| byte_range(value, bytes)) {
        None => None,
        Some(Ok(range)) => Some(range),
        Some(Err(())) => {
            let mut response = error_response(StatusCode::RANGE_NOT_SATISFIABLE, "invalid range");
            response
                .headers_mut()
                .insert(header::CONTENT_RANGE, HeaderValue::from_str(&format!("bytes */{bytes}")).expect("ascii"));
            return response;
        }
    };
    let mut file = match tokio::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path).await {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return error_response(StatusCode::GONE, "body released");
        }
        Err(_) => {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "verifier state unavailable");
        }
    };
    if !file.metadata().await.is_ok_and(|m| m.is_file() && m.len() == bytes) {
        eprintln!("verifier: job {job_id} page body file does not match its receipt");
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "body does not match its receipt");
    }
    let (status, start, length) = match range {
        Some((first, last)) => (StatusCode::PARTIAL_CONTENT, first, last - first + 1),
        None => (StatusCode::OK, 0, bytes),
    };
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "verifier state unavailable");
    }
    let mut response = Body::from_stream(ReaderStream::with_capacity(file.take(length), 64 << 10)).into_response();
    *response.status_mut() = status;
    let set = response.headers_mut();
    set.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    set.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    set.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    set.insert("x-body-sha256", HeaderValue::from_str(&sha256).expect("hex"));
    set.insert("x-body-bytes", HeaderValue::from(bytes));
    if let Some((first, last)) = range {
        set.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {first}-{last}/{bytes}")).expect("ascii"),
        );
    }
    response
}

async fn delete_body(State(shared): State<Shared>, headers: HeaderMap, Path((job_id, attempt)): Path<(String, String)>) -> Response {
    let (config, sessions) = &*shared;
    if !authorized(config, &headers) {
        return error_response(StatusCode::UNAUTHORIZED, "verifier key required");
    }
    let key = job_key(&job_id, &attempt);
    let path = {
        let mut guard = sessions.lock().unwrap();
        let s = &mut *guard;
        if s.failed {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "verifier state unavailable");
        }
        let path = match s.body(&key) {
            Ok((path, ..)) => path,
            Err(NoBody::Released) => return StatusCode::NO_CONTENT.into_response(),
            Err(NoBody::Unknown) => {
                return error_response(StatusCode::NOT_FOUND, "unknown session");
            }
            Err(NoBody::None) => return error_response(StatusCode::NOT_FOUND, "no body"),
        };
        if let Some(Entry {
            status: Status::WebRead { body_released_at_ms, .. },
            ..
        }) = s.by_job.get_mut(&key)
        {
            *body_released_at_ms = Some(now_ms());
        }
        if s.commit(&key).is_err() {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "verifier state unavailable");
        }
        path
    };
    let removed = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => std::fs::File::open(path.parent().unwrap_or(std::path::Path::new("/")))?.sync_all(),
        }
    })
    .await;
    if !matches!(removed, Ok(Ok(()))) {
        eprintln!("verifier: job {job_id} released page body could not be removed now");
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Debug, PartialEq, Eq)]
enum Unrevocable {
    InFlight,
    Complete,
}

impl Sessions {
    fn revoke(&mut self, key: &str) -> Result<Option<bool>, Unrevocable> {
        let Some(entry) = self.by_job.get_mut(key) else {
            return Ok(None);
        };
        if entry.in_flight > 0 {
            return Err(Unrevocable::InFlight);
        }
        if matches!(
            entry.status,
            Status::WebRead { complete: true, .. } | Status::XRead { complete: true, .. }
        ) {
            return Err(Unrevocable::Complete);
        }
        let mut changed = false;
        let now = now_ms();
        if entry.expires_ms > now {
            entry.expires_ms = now;
            entry.expires = entry.expires.min(Instant::now());
            changed = true;
        }
        let tokens = self.by_token.len();
        self.by_token.retain(|_, k| k.as_str() != key);
        Ok(Some(changed || self.by_token.len() != tokens))
    }
}

async fn revoke(State(shared): State<Shared>, headers: HeaderMap, Path((job_id, attempt)): Path<(String, String)>) -> Response {
    let (config, sessions) = &*shared;
    if !authorized(config, &headers) {
        return error_response(StatusCode::UNAUTHORIZED, "verifier key required");
    }
    let key = job_key(&job_id, &attempt);
    let mut s = sessions.lock().unwrap();
    if s.failed {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "verifier state unavailable");
    }
    match s.revoke(&key) {
        Ok(None) => error_response(StatusCode::NOT_FOUND, "unknown session"),
        Err(Unrevocable::InFlight) => error_response(StatusCode::CONFLICT, "session in flight"),
        Err(Unrevocable::Complete) => error_response(StatusCode::CONFLICT, "session complete"),
        Ok(Some(changed)) => {
            if changed {
                if s.commit(&key).is_err() {
                    return error_response(StatusCode::SERVICE_UNAVAILABLE, "verifier state unavailable");
                }
                println!("verifier: job {job_id} session revoked");
            }
            StatusCode::NO_CONTENT.into_response()
        }
    }
}

enum Job {
    X(ReadSpecs, ProofMode, Vec<(usize, Exchange, Vec<String>)>),
    Web(Arc<webpolicy::Job>, usize, String),
}

enum Admission {
    Admitted(Admitted),
    Busy(String),
    Full,
}

struct Admitted {
    key: String,
    job: Job,
    expires: Instant,
    body_path: PathBuf,
    _active: tokio::sync::OwnedSemaphorePermit,
    web_slot: Option<tokio::sync::OwnedSemaphorePermit>,
}

fn admit(shared: &Shared, token: &str, reused: bool) -> Result<Admission> {
    let (config, sessions) = &**shared;
    let mut guard = sessions.lock().unwrap();
    let s = &mut *guard;
    if s.failed {
        bail!("verifier state unavailable");
    }
    let key = s.by_token.get(token).cloned().context("unknown or used session token")?;
    let body_path = s.body_path(&key);
    let entry = s.by_job.get_mut(&key).context("session expired")?;
    if reused && !matches!(entry.kind, Kind::Web(_)) {
        bail!("a connection that served a session takes web sessions only");
    }
    if Instant::now() >= entry.expires {
        s.by_token.remove(token);
        if entry.in_flight == 0 && !matches!(entry.kind, Kind::Web(_)) && !matches!(entry.status, Status::XRead { complete: true, .. }) {
            entry.status = Status::Expired;
        }
        s.commit(&key)?;
        bail!("session expired");
    }
    let Ok(active) = config.slots.clone().try_acquire_owned() else {
        return Ok(if matches!(entry.kind, Kind::Web(_)) {
            Admission::Busy(key)
        } else {
            Admission::Full
        });
    };
    let mut web_slot = None;
    let job = match &entry.kind {
        Kind::X(specs, mode) => {
            if entry.in_flight >= 3 {
                return Ok(Admission::Full);
            }
            let Status::XRead {
                remaining_attempts,
                complete,
                exchanges,
                ..
            } = &mut entry.status
            else {
                bail!("session is in an unexpected state")
            };
            let fulfilled = exchanges
                .iter()
                .filter(|r| r.fulfilled)
                .map(|r| (r.index, r.exchange.clone(), r.cursors.clone()))
                .collect();
            if *remaining_attempts == 0 || *complete {
                s.by_token.remove(token);
                bail!("x.read session has no attempts left");
            }
            *remaining_attempts -= 1;
            if *remaining_attempts == 0 {
                s.by_token.remove(token);
            }
            Job::X(specs.clone(), *mode, fulfilled)
        }
        Kind::Web(web) => {
            let Status::WebRead {
                remaining_sessions,
                complete,
                next_url,
                hops,
                rejections,
                ..
            } = &mut entry.status
            else {
                bail!("session is in an unexpected state")
            };
            if entry.in_flight > 0 || *complete || !rejections.is_empty() || *remaining_sessions == 0 {
                bail!("web session cannot start a hop now");
            }
            let Ok(slot) = config.web_slots.clone().try_acquire_owned() else {
                return Ok(Admission::Busy(key));
            };
            web_slot = Some(slot);
            let url = if hops.is_empty() {
                web.url.clone()
            } else {
                next_url.clone().context("web session has no authorized next hop")?
            };
            *remaining_sessions -= 1;
            if *remaining_sessions == 0 {
                s.by_token.remove(token);
            }
            Job::Web(web.clone(), hops.len(), url)
        }
    };
    entry.in_flight += 1;
    let expires = entry.expires;
    s.commit(&key)?;
    Ok(Admission::Admitted(Admitted {
        key,
        job,
        expires,
        body_path,
        _active: active,
        web_slot,
    }))
}

async fn handle(shared: Shared, socket: crate::control::Socket, waiting: Waiting, peer: IpAddr) -> Result<()> {
    let (config, sessions) = &*shared;
    let mut conn = Conn::new(socket);
    let mut wait = TokenWait::fresh(config.token_wait, config.idle_wait);
    let mut waiting = Some(waiting);
    let mut reused = false;
    loop {
        let Some(token) = conn.next_token(&mut wait, reused).await? else {
            return Ok(());
        };
        let Admitted {
            key,
            job,
            expires,
            body_path,
            _active,
            web_slot,
        } = match admit(&shared, &token, reused)? {
            Admission::Admitted(admitted) => admitted,
            Admission::Busy(key) => {
                config.busy_refusals.fetch_add(1, Ordering::Relaxed);
                println!("verifier: job {} web session refused: verifier_busy", key.split('\n').next().unwrap_or_default());
                let _ = tokio::time::timeout(Duration::from_secs(5), conn.refuse("verifier_busy")).await;
                return Ok(());
            }
            Admission::Full => {
                println!("verifier: session from {peer} refused: no session slot");
                return Ok(());
            }
        };
        drop(waiting.take());

        let started = Instant::now();
        let job_id = key.split('\n').next().unwrap_or_default().to_owned();
        let limit = config.session_limit.min(expires.saturating_duration_since(Instant::now()));
        match job {
            Job::X(specs, ProofMode::Relay, fulfilled) => {
                let outcome = match tokio::time::timeout(
                    limit,
                    relay_read(&mut conn, config.relay_tls.clone(), &specs, &fulfilled),
                )
                .await
                {
                    Ok(Ok((exchange, sent_bytes, received_bytes))) => {
                        Ok((specs.outcome(&exchange), exchange, sent_bytes, received_bytes))
                    }
                    Ok(Err(e)) => {
                        println!("verifier: job {job_id} relay session failed: {}", loggable(&e));
                        Err("proof_rejected".into())
                    }
                    Err(_) => Err("session_timeout".into()),
                };
                let mut guard = sessions.lock().unwrap();
                let s = &mut *guard;
                if s.failed {
                    bail!("verifier state unavailable");
                }
                if let Some(entry) = s.by_job.get_mut(&key) {
                    entry.in_flight = entry.in_flight.saturating_sub(1);
                    if Instant::now() >= entry.expires {
                        s.by_token.retain(|_, k| *k != key);
                        if entry.in_flight == 0 && matches!(entry.status, Status::XRead { complete: false, .. }) {
                            entry.status = Status::Expired;
                        }
                        s.commit(&key)?;
                        return Ok(());
                    }
                }
                let Some(entry) = s.by_job.get_mut(&key) else {
                    return Ok(());
                };
                let req_sha = verifier_store::hash(&serde_json::to_vec(&entry.payload)?);
                let fence = entry.fence.clone();
                let expires_ms = entry.expires_ms;
                let Status::XRead {
                    complete,
                    pending,
                    exchanges,
                    rejections,
                    attestation,
                    ..
                } = &mut entry.status
                else {
                    return Ok(());
                };
                let matched = outcome.and_then(|((fulfilled, cursors), exchange, sent_bytes, received_bytes)| {
                    let done: Vec<(usize, &Exchange, &[String])> = exchanges
                        .iter()
                        .filter(|r| r.fulfilled)
                        .map(|r| (r.index, &r.exchange, r.cursors.as_slice()))
                        .collect();
                    match specs.assign(&done, &exchange) {
                        Ok(index) => Ok(XRecord {
                            index,
                            fulfilled,
                            exchange,
                            cursors,
                            sent_bytes,
                            received_bytes,
                            duration_ms: started.elapsed().as_millis() as u64,
                        }),
                        Err(_) => Err("exchange_mismatch".into()),
                    }
                });
                match matched {
                    Ok(record) => {
                        println!(
                            "verifier: job {job_id} proved {} {} for exchange {} (HTTP {})",
                            specs.provider(),
                            record.exchange.operation,
                            record.index,
                            record.exchange.http_status
                        );
                        if record.fulfilled {
                            pending.retain(|&i| i != record.index);
                        }
                        exchanges.push(record);
                        if pending.is_empty() {
                            *complete = true;
                            let (jid, att) = key.split_once('\n').context("invalid receipt key")?;
                            let inputs: Vec<XExchangeInput<'_>> = exchanges
                                .iter()
                                .map(|r| XExchangeInput {
                                    index: r.index,
                                    fulfilled: r.fulfilled,
                                    operation: &r.exchange.operation,
                                    query_id: &r.exchange.query_id,
                                    http_status: r.exchange.http_status,
                                    body: &r.exchange.body,
                                })
                                .collect();
                            *attestation = Some(config.signer.sign_x_read(
                                jid,
                                att,
                                &fence,
                                expires_ms,
                                &req_sha,
                                &inputs,
                                now_ms(),
                            )?);
                            s.by_token.retain(|_, k| *k != key);
                        }
                    }
                    Err(reason) => {
                        println!("verifier: job {job_id} rejected a {} exchange: {reason}", specs.provider());
                        rejections.push(reason);
                    }
                }
                s.commit(&key)?;
                return Ok(());
            }
            Job::Web(web, index, url) => {
                let hop = WebHopRun {
                    key: &key,
                    job_id: &job_id,
                    web: &web,
                    index,
                    url: &url,
                    body_path,
                    started,
                    limit,
                };
                match web_hop(&shared, &mut conn, hop, web_slot, _active, peer).await? {
                    Some(next) => {
                        waiting = Some(next);
                        wait = TokenWait::after_session(config.idle_wait);
                        reused = true;
                    }
                    None => return Ok(()),
                }
            }
        }
    }
}

struct WebHopRun<'a> {
    key: &'a str,
    job_id: &'a str,
    web: &'a Arc<webpolicy::Job>,
    index: usize,
    url: &'a str,
    body_path: PathBuf,
    started: Instant,
    limit: Duration,
}

async fn web_hop(
    shared: &Shared,
    conn: &mut Conn<crate::control::Socket>,
    hop: WebHopRun<'_>,
    web_slot: Option<tokio::sync::OwnedSemaphorePermit>,
    active: tokio::sync::OwnedSemaphorePermit,
    peer: IpAddr,
) -> Result<Option<Waiting>> {
    let (config, sessions) = &**shared;
    let WebHopRun {
        key,
        job_id,
        web,
        index,
        url,
        body_path,
        started,
        limit,
    } = hop;
    let host = webpolicy::url_host(url).to_owned();
    let authorize = |public: &[u8]| webpolicy::authorize(web, url, public).map(drop);
    let started_at_ms = now_ms();
    let hop_limit = limit.min(webpolicy::HOP_LIMIT);
    let mut reader = WebReader::new(Framer::for_hop(web.max_response_bytes, web.rule(url, index)), body_path);
    let mut clock = HopClock::new(config.web_timing, Instant::now() + hop_limit);
    let session = tokio::time::timeout(
        hop_limit + Duration::from_secs(10),
        web_session(conn, config.relay_tls.clone(), &host, authorize, &mut reader, &mut clock),
    )
    .await;
    let duration_ms = started.elapsed().as_millis() as u64;
    let (reason, detail) = match session {
        Ok(Ok(sealed)) => match (reader.finish().await, webpolicy::authorize(web, url, &sealed.sent)) {
            (Ok((response, stored)), Ok(node)) => {
                let is_final = !response.followable;
                let next_url = response.followable.then(|| response.location.clone()).flatten();
                let record = WebHop {
                    index,
                    url: url.to_owned(),
                    status_code: response.status,
                    location: response.location.clone(),
                    location_refused: response.location_refused.map(Into::into),
                    head_base64: STANDARD.encode(&response.head),
                    body_stored: is_final,
                    body_bytes: response.body_bytes,
                    body_sha256: hex(&response.body_sha256),
                    response_sha256: hex(&response.response_sha256),
                    framing: response.framing.name().into(),
                    sent_bytes: sealed.sent.len(),
                    received_bytes: response.received,
                    server_name: host.clone(),
                    tls_version: WEB_TLS_VERSION.into(),
                    cipher_suite: WEB_CIPHER_SUITE.into(),
                    alpn: sealed.tls.alpn.clone(),
                    cert_chain_sha256: hex(&sealed.tls.cert_chain_sha256),
                    leaf_cert_sha256: hex(&sealed.tls.leaf_cert_sha256),
                    started_at_ms,
                    duration_ms,
                    node_user_agent: node.as_ref().map(|n| n.user_agent.clone()),
                    node_cookie_names: node.as_ref().map(webpolicy::NodeHeaders::cookie_names),
                    node_cookie_sha256: node.as_ref().and_then(webpolicy::NodeHeaders::cookie_sha256),
                };
                let frame = serde_json::to_vec(&HopOutcome {
                    hop: index,
                    url,
                    status_code: response.status,
                    is_final,
                    next_url: next_url.as_deref(),
                })?;
                {
                    let mut guard = sessions.lock().unwrap();
                    let s = &mut *guard;
                    if s.failed {
                        bail!("verifier state unavailable");
                    }
                    let Some(entry) = s.by_job.get_mut(key) else {
                        bail!("web receipt is gone");
                    };
                    let req_sha = verifier_store::hash(&serde_json::to_vec(&entry.payload)?);
                    let fence = entry.fence.clone();
                    let expires_ms = entry.expires_ms;
                    let Status::WebRead {
                        complete,
                        next_url: pending,
                        hops,
                        attestation,
                        ..
                    } = &mut entry.status
                    else {
                        bail!("web receipt is gone");
                    };
                    hops.push(record);
                    *pending = next_url;
                    entry.in_flight = 0;
                    let (jid, att) = key.split_once('\n').context("invalid receipt key")?;
                    let inputs: Vec<WebHopInput<'_>> = hops
                        .iter()
                        .map(|h| WebHopInput {
                            body_bytes: h.body_bytes,
                            body_sha256: &h.body_sha256,
                            cert_chain_sha256: &h.cert_chain_sha256,
                            index: h.index,
                            leaf_cert_sha256: &h.leaf_cert_sha256,
                            response_sha256: &h.response_sha256,
                            server_name: &h.server_name,
                            status_code: h.status_code,
                            url: &h.url,
                        })
                        .collect();
                    *attestation = Some(config.signer.sign_web_read(
                        jid,
                        att,
                        &fence,
                        expires_ms,
                        &req_sha,
                        &inputs,
                        now_ms(),
                    )?);
                    if is_final {
                        *complete = true;
                        s.by_token.retain(|_, k| k != key);
                    }
                    s.commit(key)?;
                }
                if let Some(stored) = stored {
                    stored.commit();
                }
                if is_final {
                    config.events.append(job_id, attempt_of(key), "complete", now_ms());
                }
                println!(
                    "verifier: job {job_id} proved web hop {index} (HTTP {}, {} bytes, {duration_ms} ms)",
                    response.status, response.body_bytes
                );
                drop((web_slot, active));
                let next = config.pre_token.take(peer);
                return Ok(
                    match tokio::time::timeout(Duration::from_secs(10), conn.done(Some(&frame), next.is_some())).await {
                        Ok(Ok(())) => next,
                        _ => None,
                    },
                );
            }
            (Err(e), _) | (_, Err(e)) => {
                println!("verifier: job {job_id} web hop {index} could not be recorded: {}", loggable(&e));
                (Failure::ProofRejected.reason(), None)
            }
        },
        Ok(Err(e)) => (Failure::of(&e).reason(), e.downcast_ref::<TimedOut>().map(|t| t.0)),
        Err(_) => (Failure::SessionTimeout.reason(), Some("stalled")),
    };
    match detail {
        Some(detail) => println!("verifier: job {job_id} web hop {index} failed: {reason} ({detail})"),
        None => println!("verifier: job {job_id} web hop {index} failed: {reason}"),
    }
    let rejection = Rejection::new(reason, reader.counts());
    {
        let mut guard = sessions.lock().unwrap();
        let s = &mut *guard;
        if s.failed {
            bail!("verifier state unavailable");
        }
        if let Some(Entry {
            status:
                Status::WebRead {
                    next_url,
                    rejections,
                    rejection: recorded,
                    ..
                },
            in_flight,
            ..
        }) = s.by_job.get_mut(key)
        {
            *in_flight = 0;
            *next_url = None;
            rejections.push(reason.into());
            *recorded = Some(rejection);
            s.by_token.retain(|_, k| k != key);
            s.commit(key)?;
            config.events.append(job_id, attempt_of(key), "rejected", now_ms());
        }
    }
    drop((web_slot, active));
    let _ = tokio::time::timeout(Duration::from_secs(5), conn.refuse(reason)).await;
    Ok(None)
}

#[derive(Serialize)]
struct HopOutcome<'a> {
    hop: usize,
    url: &'a str,
    status_code: u16,
    #[serde(rename = "final")]
    is_final: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_url: Option<&'a str>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn loggable(error: &anyhow::Error) -> String {
    format!("{error:#}").escape_default().take(240).collect()
}

async fn relay_read(
    conn: &mut Conn<crate::control::Socket>,
    tls: Arc<rustls::ClientConfig>,
    specs: &ReadSpecs,
    fulfilled: &[(usize, Exchange, Vec<String>)],
) -> Result<(Exchange, usize, usize)> {
    let host = match specs {
        ReadSpecs::X(..) => xpolicy::HOST,
        ReadSpecs::Reddit(specs, _) => redditpolicy::specs_host(specs)?,
    };
    let authorize = |sent: &[u8], hidden: &[std::ops::Range<usize>]| {
        let done: Vec<(usize, &Exchange, &[String])> = fulfilled
            .iter()
            .map(|(index, exchange, cursors)| (*index, exchange, cursors.as_slice()))
            .collect();
        match specs {
            ReadSpecs::X(specs, _) => xpolicy::assign_request(specs, &done, xpolicy::check_request(sent, hidden)?).map(|_| ()),
            ReadSpecs::Reddit(specs, _) => {
                redditpolicy::assign_request(specs, &done, redditpolicy::check_request(sent, hidden)?).map(|_| ())
            }
        }
    };
    let max_recv = match specs {
        ReadSpecs::X(..) => MAX_RECV,
        ReadSpecs::Reddit(..) => redditpolicy::MAX_RECV,
    };
    let outcome = crate::relay::verifier::run_with_limit(conn, tls, host, max_recv, authorize).await?;
    let exchange = match specs {
        ReadSpecs::X(..) => xpolicy::check(xpolicy::HOST, &outcome.sent, &outcome.hidden, &outcome.received, &[])?,
        ReadSpecs::Reddit(..) => redditpolicy::check(host, &outcome.sent, &outcome.hidden, &outcome.received, &[])?,
    };
    Ok((exchange, outcome.sent.len(), outcome.received.len()))
}

#[cfg(test)]
const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

#[cfg(test)]
fn waiting(shared: &Shared) -> Waiting {
    shared.0.pre_token.take(LOCAL).expect("a place to wait for a token")
}

#[cfg(test)]
fn sample_attestation() -> Attestation {
    Attestation {
        kind: verifier_attest::PROOF_TYPE.into(),
        key_id: "verifier-d2f381d7b0b5f1d3".into(),
        receipt_sha256: "a".repeat(64),
        signed_at_ms: 1791400001540,
        signature: "A".repeat(86),
    }
}

#[cfg(test)]
mod durable_tests {
    use super::*;
    use serde_json::json;
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = env::temp_dir().join(format!("scarlett-verifier-api-{}", rand::random::<u128>()));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn shared(dir: &std::path::Path) -> Shared {
        let (store, records) = Store::open(dir).unwrap();
        Arc::new((
            Config::new(
                "synthetic-fixture-key-never-used-remotely".into(),
                Arc::new(Signer::test_default()),
                Duration::from_secs(30),
                verifier_store::Limits::default(),
                64,
                48,
                crate::relay::verifier::tls_config(rustls::RootCertStore::empty()).unwrap(),
            ),
            Mutex::new(Sessions::restore(store, records).unwrap()),
        ))
    }

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", "Bearer synthetic-fixture-key-never-used-remotely".parse().unwrap());
        h
    }

    fn x_payload() -> Value {
        let lease: Value = serde_json::from_str(include_str!("../../api/fixtures/lease-x.json")).unwrap();
        lease["x_payload"].clone()
    }

    fn request(expires: u64) -> CreateRequest {
        CreateRequest {
            job_id: "synthetic".into(),
            attempt: "1".into(),
            fence: Some("f1".into()),
            expires_at_ms: Some(expires),
            ttl_seconds: None,
            payload: x_payload(),
        }
    }

    #[tokio::test]
    async fn registration_acknowledgement_is_idempotent_and_binds_fence_payload_expiry() {
        let dir = Temp::new();
        let expires = now_ms() + 30_000;
        let s = shared(&dir.0);
        let (code, Json(first)) = create(State(s.clone()), headers(), Json(request(expires))).await;
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(first["durable"], true);
        drop(s);
        let s = shared(&dir.0);
        let (code, Json(retry)) = create(State(s.clone()), headers(), Json(request(expires))).await;
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(first["token"], retry["token"]);
        for change in ["fence", "payload", "expiry"] {
            let mut r = request(expires);
            match change {
                "fence" => r.fence = Some("wrong".into()),
                "payload" => r.payload["exchanges"][0]["variables"]["rawQuery"] = "changed".into(),
                _ => r.expires_at_ms = Some(expires + 1),
            }
            assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::CONFLICT);
        }
        let (code, Json(view)) = status(State(s.clone()), headers(), Path(("synthetic".into(), "1".into()))).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(view["fence"], "f1");
        assert_eq!(view["expires_at_ms"], expires);
        assert_eq!(
            view["request_sha256"],
            verifier_store::hash(&serde_json::to_vec(&request(expires).payload).unwrap())
        );
        assert!(view.get("token").is_none());

        assert_eq!(keys(State(s.clone()), HeaderMap::new()).await.0, StatusCode::UNAUTHORIZED);
        let (code, Json(k)) = keys(State(s), headers()).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(k["keys"][0]["key_id"], "verifier-d2f381d7b0b5f1d3");
        assert_eq!(k["keys"][0]["alg"], "Ed25519");
        assert_eq!(k["keys"][0]["proof_type"], verifier_attest::PROOF_TYPE);
    }

    #[tokio::test]
    async fn codex_payloads_are_rejected_and_in_flight_is_capped_at_three() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        let expires = now_ms() + 30_000;
        let mut codex = request(expires);
        codex.payload = json!({"type":"response.create","model":"synthetic-model"});
        assert_eq!(create(State(s.clone()), headers(), Json(codex)).await.0, StatusCode::BAD_REQUEST);

        let mut multi = request(expires);
        multi.payload = json!({
            "type": "reddit.read",
            "proof_mode": "relay",
            "proof_policy": "reddit-relay-v1",
            "max_attempts": 6,
            "exchanges": [
                {"operation": "search", "host": "www.reddit.com", "target": "/search.json?q=a&raw_json=1"},
                {"operation": "search", "host": "www.reddit.com", "target": "/search.json?q=b&raw_json=1"}
            ]
        });
        let (code, Json(created)) = create(State(s.clone()), headers(), Json(multi)).await;
        assert_eq!(code, StatusCode::CREATED);
        let token = created["token"].as_str().unwrap().to_owned();
        let mut permits = Vec::new();
        for _ in 0..3 {
            match admit(&s, &token, false).unwrap() {
                Admission::Admitted(a) => permits.push(a),
                _ => panic!("expected admission"),
            }
        }
        assert!(matches!(admit(&s, &token, false).unwrap(), Admission::Full));
        let remaining = match &s.1.lock().unwrap().by_job[&job_key("synthetic", "1")].status {
            Status::XRead { remaining_attempts, .. } => *remaining_attempts,
            _ => panic!("expected x_read"),
        };
        assert_eq!(remaining, 3);
        drop(permits);
        drop(s);
        let (store, records) = Store::open(&dir.0).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].in_flight, 3);
        let restored = Sessions::restore(store, records).unwrap();
        assert!(matches!(
            &restored.by_job[&job_key("synthetic", "1")].status,
            Status::Rejected { reason } if reason == "execution_uncertain"
        ));
    }

    #[tokio::test]
    async fn incomplete_x_exchange_crash_revokes_token_and_storage_failure_hides_success() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        let expires = now_ms() + 30_000;
        assert_eq!(create(State(s.clone()), headers(), Json(request(expires))).await.0, StatusCode::CREATED);
        {
            let mut sessions = s.1.lock().unwrap();
            let key = job_key("synthetic", "1");
            let e = sessions.by_job.get_mut(&key).unwrap();
            e.in_flight = 1;
            if let Status::XRead { remaining_attempts, .. } = &mut e.status {
                *remaining_attempts -= 1;
            }
            sessions.commit(&key).unwrap();
        }
        drop(s);
        let s = shared(&dir.0);
        let (_, Json(view)) = status(State(s.clone()), headers(), Path(("synthetic".into(), "1".into()))).await;
        assert_eq!(view["reason"], "execution_uncertain");
        assert!(s.1.lock().unwrap().by_token.is_empty());
        fs::rename(&dir.0, dir.0.with_extension("moved")).unwrap();
        let mut r = request(expires);
        r.attempt = "2".into();
        assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(status(State(s), headers(), Path(("synthetic".into(), "1".into()))).await.0, StatusCode::SERVICE_UNAVAILABLE);
        fs::rename(dir.0.with_extension("moved"), &dir.0).unwrap();
    }

    #[tokio::test]
    async fn durable_x_jobs_take_one_to_ten_exchanges_with_one_attempt_each() {
        let lease: Value = serde_json::from_str(include_str!("../../api/fixtures/lease-x-pages10.json")).unwrap();
        let ten = lease["x_payload"].clone();
        assert_eq!(ten["exchanges"].as_array().unwrap().len(), MAX_DURABLE_X_EXCHANGES);
        let (k, st) = kind(&ten, true).unwrap();
        assert!(validate_receipt(&k, &st, 0).is_ok());
        assert!(matches!(&st, Status::XRead { remaining_attempts: 10, pending, .. } if pending.len() == 10));
        let mut eleven = ten.clone();
        let mut extra = eleven["exchanges"][9].clone();
        extra["cursor_from"] = 9.into();
        eleven["exchanges"].as_array_mut().unwrap().push(extra);
        eleven["max_attempts"] = 11.into();
        assert!(kind(&eleven, true).is_err());
        assert!(kind(&eleven, false).is_ok());
        let mut retry = ten.clone();
        retry["max_attempts"] = 11.into();
        assert!(kind(&retry, true).is_err());

        let dir = Temp::new();
        let s = shared(&dir.0);
        let expires = now_ms() + 298_000;
        let mut r = request(expires);
        r.payload = ten;
        assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::CREATED);
        let mut r = request(expires);
        r.attempt = "2".into();
        r.payload = eleven;
        assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::BAD_REQUEST);
        let (code, Json(view)) = status(State(s), headers(), Path(("synthetic".into(), "1".into()))).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(
            (view["status"].as_str(), view["remaining_attempts"].as_u64(), view["complete"].as_bool()),
            (Some("x_read"), Some(10), Some(false))
        );
        assert_eq!(view["pending"].as_array().map(Vec::len), Some(10));
    }

    #[tokio::test]
    async fn durable_session_requires_fence_absolute_expiry_and_authorization() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        let expires = now_ms() + 30_000;
        assert_eq!(create(State(s.clone()), HeaderMap::new(), Json(request(expires))).await.0, StatusCode::UNAUTHORIZED);
        let mut missing = request(expires);
        missing.fence = None;
        assert_eq!(create(State(s.clone()), headers(), Json(missing)).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(create(State(s.clone()), headers(), Json(request(now_ms() + 601_000))).await.0, StatusCode::BAD_REQUEST);
        let mut invalid = request(expires);
        invalid.job_id = "job\nother-attempt".into();
        assert_eq!(create(State(s), headers(), Json(invalid)).await.0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn malformed_receipt_cannot_turn_partial_x_work_into_success() {
        let (kind, mut status) = kind(&x_payload(), true).unwrap();
        assert!(validate_receipt(&kind, &status, 0).is_ok());
        if let Status::XRead { complete, attestation, .. } = &mut status {
            *complete = true;
            *attestation = Some(sample_attestation());
        }
        assert!(validate_receipt(&kind, &status, 0).is_err());
    }

    #[tokio::test]
    async fn expired_incomplete_work_is_not_success_and_retention_removes_private_payloads() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        let expiry = now_ms() + 30_000;
        assert_eq!(create(State(s.clone()), headers(), Json(request(expiry))).await.0, StatusCode::CREATED);
        {
            let mut sessions = s.1.lock().unwrap();
            let key = job_key("synthetic", "1");
            let e = sessions.by_job.get_mut(&key).unwrap();
            e.expires = Instant::now();
            e.expires_ms = now_ms().saturating_sub(1);
            sessions.commit(&key).unwrap();
        }
        let (_, Json(view)) = status(State(s.clone()), headers(), Path(("synthetic".into(), "1".into()))).await;
        assert_eq!(view["status"], "expired");
        {
            let mut sessions = s.1.lock().unwrap();
            let key = job_key("synthetic", "1");
            sessions.by_job.get_mut(&key).unwrap().expires_ms = now_ms() - verifier_store::RETENTION_MS - 1;
            sessions.commit(&key).unwrap();
            sessions.purge().unwrap();
            assert!(sessions.by_job.is_empty());
            assert!(sessions.by_token.is_empty());
        }
        drop(s);
        let s = shared(&dir.0);
        assert!(s.1.lock().unwrap().by_job.is_empty());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn duplicate_x_page_cannot_restore_as_completed_work() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        let mut payload = x_payload();
        let first = payload["exchanges"][0].clone();
        let mut second = first.clone();
        second["cursor_from"] = 0.into();
        let mut third = first.clone();
        third["cursor_from"] = 1.into();
        payload["exchanges"] = json!([first, second, third]);
        payload["max_attempts"] = 3.into();
        let mut r = request(now_ms() + 30_000);
        r.payload = payload.clone();
        assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::CREATED);
        let spec = &payload["exchanges"][0];
        let first = Exchange {
            operation: spec["operation"].as_str().unwrap().into(),
            query_id: spec["query_id"].as_str().unwrap().into(),
            variables: spec["variables"].clone(),
            features: Some(spec["features"].clone()),
            field_toggles: None,
            http_status: 200,
            body: json!({"data":{"timeline":{"instructions":[{"entries":[{"content":{
                "entryType":"TimelineTimelineCursor","cursorType":"Bottom","value":"synthetic-loop"
            }}]}]}}})
            .to_string(),
        };
        let mut second = first.clone();
        second.variables["cursor"] = json!("synthetic-loop");
        {
            let mut sessions = s.1.lock().unwrap();
            let key = job_key("synthetic", "1");
            sessions.by_job.get_mut(&key).unwrap().status = Status::XRead {
                complete: true,
                remaining_attempts: 0,
                pending: vec![],
                rejections: vec![],
                exchanges: [first, second.clone(), second]
                    .into_iter()
                    .enumerate()
                    .map(|(index, exchange)| XRecord {
                        index,
                        fulfilled: true,
                        cursors: vec!["synthetic-loop".into()],
                        exchange,
                        sent_bytes: 100,
                        received_bytes: 100,
                        duration_ms: 1,
                    })
                    .collect(),
                attestation: Some(sample_attestation()),
            };
            sessions.commit(&key).unwrap();
        }
        drop(s);
        let (store, records) = Store::open(&dir.0).unwrap();
        assert!(Sessions::restore(store, records).is_err());
    }

    #[tokio::test]
    async fn persisted_x_response_restores_cursor_binding_without_counting_partial_work_complete() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        let expiry = now_ms() + 30_000;
        let mut payload = x_payload();
        let first = payload["exchanges"][0].clone();
        let mut second = first.clone();
        second["cursor_from"] = 0.into();
        let mut third = first.clone();
        third["cursor_from"] = 1.into();
        payload["exchanges"] = json!([first, second, third]);
        payload["max_attempts"] = 3.into();
        let mut r = request(expiry);
        r.payload = payload.clone();
        assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::CREATED);
        let spec = &payload["exchanges"][0];
        let exchange = Exchange {
            operation: spec["operation"].as_str().unwrap().into(),
            query_id: spec["query_id"].as_str().unwrap().into(),
            variables: spec["variables"].clone(),
            features: Some(spec["features"].clone()),
            field_toggles: None,
            http_status: 200,
            body: json!({"data":{"timeline":{"instructions":[{"type":"TimelineAddEntries","entries":[{"entryId":"cursor-bottom-0","content":{"entryType":"TimelineTimelineCursor","cursorType":"Bottom","value":"synthetic-next"}}]}]}}}).to_string(),
        };
        let (fulfilled, cursors) = xpolicy::outcome(&exchange);
        assert!(fulfilled);
        assert_eq!(cursors, vec!["synthetic-next"]);
        {
            let mut sessions = s.1.lock().unwrap();
            let key = job_key("synthetic", "1");
            let e = sessions.by_job.get_mut(&key).unwrap();
            if let Status::XRead {
                remaining_attempts,
                pending,
                exchanges,
                ..
            } = &mut e.status
            {
                *remaining_attempts -= 1;
                pending.retain(|&i| i != 0);
                exchanges.push(XRecord {
                    index: 0,
                    fulfilled,
                    exchange,
                    cursors,
                    sent_bytes: 100,
                    received_bytes: 100,
                    duration_ms: 1,
                });
            }
            sessions.commit(&key).unwrap();
        }
        drop(s);
        let s = shared(&dir.0);
        let sessions = s.1.lock().unwrap();
        if let Status::XRead {
            complete,
            remaining_attempts,
            exchanges,
            ..
        } = &sessions.by_job[&job_key("synthetic", "1")].status
        {
            assert!(!complete);
            assert_eq!(*remaining_attempts, 2);
            assert_eq!(exchanges[0].cursors, vec!["synthetic-next"]);
        } else {
            panic!("lost partial X receipt");
        }
    }

    #[tokio::test]
    async fn reddit_receipt_budget_is_checked_before_durable_admission() {
        let dir = Temp::new();
        let mut s = shared(&dir.0);
        Arc::get_mut(&mut s).unwrap().0.limits.max_record_bytes = 1 << 20;
        let mut r = request(now_ms() + 30_000);
        r.payload = json!({"type":"reddit.read","exchanges":[{"operation":"search","host":"www.reddit.com","target":"/search.json?q=rust&raw_json=1"}],"max_attempts":2,"proof_mode":"relay","proof_policy":"reddit-relay-v1"});
        assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(s.1.lock().unwrap().by_job.is_empty());
        assert_eq!(create(State(s.clone()), headers(), Json(request(now_ms() + 30_000))).await.0, StatusCode::CREATED);

        let dir3 = Temp::new();
        let s3 = shared(&dir3.0);
        let mut r3 = request(now_ms() + 30_000);
        r3.payload = json!({"type":"reddit.read","exchanges":[{"operation":"post_comments","host":"www.reddit.com","target":"/comments/abc.json?limit=20&raw_json=1&sort=confidence"}],"max_attempts":3,"proof_mode":"relay","proof_policy":"reddit-relay-v1"});
        assert_eq!(create(State(s3), headers(), Json(r3)).await.0, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn persisted_reddit_response_restores_its_cursor_and_partial_receipt() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        let target = "/search.json?limit=2&q=rust&raw_json=1";
        let payload = json!({"type":"reddit.read","exchanges":[
            {"operation":"search","host":"www.reddit.com","target":target},
            {"operation":"search","host":"www.reddit.com","target":target,"cursor_from":0}
        ],"max_attempts":4,"proof_mode":"relay","proof_policy":"reddit-relay-v1"});
        let mut r = request(now_ms() + 30_000);
        r.payload = payload;
        assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::CREATED);
        let sent = format!("GET {target} HTTP/1.1\r\nHost: www.reddit.com\r\nConnection: close\r\n\r\n");
        let body = json!({"kind":"Listing","data":{"after":"t3_next","children":[]}}).to_string();
        let received = format!(
            "HTTP/1.1 200 OK\r\nSet-Cookie: token_v2=private-marker\r\nSet-Cookie: reddit_session=do-not-save\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let exchange = redditpolicy::check("www.reddit.com", sent.as_bytes(), &[], received.as_bytes(), &[]).unwrap();
        assert_eq!(exchange.body, body);
        let (fulfilled, cursors) = redditpolicy::outcome(&exchange);
        assert!(fulfilled && cursors == vec!["t3_next"]);
        {
            let mut sessions = s.1.lock().unwrap();
            let key = job_key("synthetic", "1");
            let e = sessions.by_job.get_mut(&key).unwrap();
            if let Status::XRead {
                remaining_attempts,
                pending,
                exchanges,
                ..
            } = &mut e.status
            {
                *remaining_attempts -= 1;
                pending.retain(|&i| i != 0);
                exchanges.push(XRecord {
                    index: 0,
                    fulfilled,
                    exchange,
                    cursors,
                    sent_bytes: 100,
                    received_bytes: 100,
                    duration_ms: 1,
                });
            }
            sessions.commit(&key).unwrap();
        }
        let mut found = false;
        for file in std::fs::read_dir(&dir.0).unwrap().flatten().filter(|f| f.path().is_file()) {
            let bytes = std::fs::read(file.path()).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            found |= text.contains("t3_next");
            assert!(!text.contains("private-marker") && !text.contains("do-not-save") && !text.contains("Set-Cookie"));
        }
        assert!(found);
        drop(s);
        let s = shared(&dir.0);
        let sessions = s.1.lock().unwrap();
        let entry = &sessions.by_job[&job_key("synthetic", "1")];
        assert!(matches!(entry.kind, Kind::X(_, ProofMode::Relay)));
        if let Status::XRead {
            complete,
            remaining_attempts,
            exchanges,
            pending,
            ..
        } = &entry.status
        {
            assert!(!complete && *remaining_attempts == 3 && pending == &[1]);
            assert_eq!(exchanges[0].cursors, vec!["t3_next"]);
        } else {
            panic!("lost partial Reddit receipt");
        }
    }

    #[tokio::test]
    async fn capacity_requires_authority_and_reports_storage_health() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        assert_eq!(capacity(State(s.clone()), HeaderMap::new()).await.0, StatusCode::UNAUTHORIZED);
        let (code, Json(body)) = capacity(State(s.clone()), headers()).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["healthy"], true);
        assert_eq!(body["durable"], true);
        s.1.lock().unwrap().failed = true;
        assert_eq!(capacity(State(s), headers()).await.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn expiry_releases_reservation_without_losing_receipt() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        assert_eq!(create(State(s.clone()), headers(), Json(request(now_ms() + 10_000))).await.0, StatusCode::CREATED);
        let key = job_key("synthetic", "1");
        let mut sessions = s.1.lock().unwrap();
        assert_eq!(sessions.store.as_ref().unwrap().capacity().reserved_bytes, verifier_store::MAX_RECORD_BYTES);
        sessions.by_job.get_mut(&key).unwrap().expires_ms = now_ms() - 1;
        sessions.purge().unwrap();
        assert!(sessions.by_token.is_empty());
        assert!(sessions.by_job.contains_key(&key));
        let capacity = sessions.store.as_ref().unwrap().capacity();
        assert_eq!(capacity.reserved_bytes, capacity.bytes);
    }

    #[tokio::test]
    async fn old_interrupted_receipt_is_retained_as_uncertain() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        assert_eq!(create(State(s.clone()), headers(), Json(request(now_ms() + 1000))).await.0, StatusCode::CREATED);
        let key = job_key("synthetic", "1");
        {
            let mut sessions = s.1.lock().unwrap();
            sessions.by_token.clear();
            let e = sessions.by_job.get_mut(&key).unwrap();
            e.in_flight = 1;
            if let Status::XRead { remaining_attempts, .. } = &mut e.status {
                *remaining_attempts -= 1;
            }
            e.expires_ms = now_ms() - verifier_store::RETENTION_MS - 1000;
            sessions.commit(&key).unwrap();
        }
        drop(s);
        let s = shared(&dir.0);
        let mut sessions = s.1.lock().unwrap();
        sessions.purge().unwrap();
        assert!(matches!(&sessions.by_job[&key].status, Status::Rejected { reason } if reason == "execution_uncertain"));
        assert!(sessions.by_token.is_empty());
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use crate::relay::tests::{RESPONSE_BODY, request, response, server};
    use serde_json::json;
    use tokio::io::AsyncWriteExt;

    const KEY: &str = "synthetic-fixture-key-never-used-remotely";

    fn shared(roots: rustls::RootCertStore) -> Shared {
        Arc::new((
            Config::new(
                KEY.into(),
                Arc::new(Signer::test_default()),
                Duration::from_secs(30),
                verifier_store::Limits::default(),
                64,
                48,
                crate::relay::verifier::tls_config(roots).unwrap(),
            ),
            Mutex::new(Sessions::default()),
        ))
    }

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("Bearer {KEY}").parse().unwrap());
        h
    }

    fn job(screen_name: &str, mode: Option<(&str, Option<&str>)>) -> CreateRequest {
        let mut payload = json!({
            "type": "x.read",
            "max_attempts": 1,
            "exchanges": [{"operation": "UserByScreenName", "query_id": "qid_1", "variables": {"screen_name": screen_name}, "features": {}}]
        });
        if let Some((mode, policy)) = mode {
            payload["proof_mode"] = mode.into();
            if let Some(policy) = policy {
                payload["proof_policy"] = policy.into();
            }
        }
        CreateRequest {
            job_id: "synthetic".into(),
            attempt: "1".into(),
            fence: None,
            expires_at_ms: None,
            ttl_seconds: Some(60),
            payload,
        }
    }

    async fn prove(job: CreateRequest) -> (Result<Vec<u8>>, Value, Option<Vec<u8>>) {
        let x = server(response(), |_| {}).await;
        let s = shared(x.roots.clone());
        let (code, Json(created)) = create(State(s.clone()), headers(), Json(job)).await;
        assert_eq!(code, StatusCode::CREATED);
        let (mut node_end, verifier_end) = tokio::io::duplex(2 << 20);
        let session = tokio::spawn(handle(s.clone(), Box::new(verifier_end), waiting(&s), LOCAL));
        node_end
            .write_all(format!("{}\n", created["token"].as_str().unwrap()).as_bytes())
            .await
            .unwrap();
        let tcp = tokio::net::TcpStream::connect(x.addr).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            crate::relay::node::session(node_end, tcp, &request(), xpolicy::HOST),
        )
        .await
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(30), session).await.unwrap();
        let (_, Json(view)) = status(State(s), headers(), Path(("synthetic".into(), "1".into()))).await;
        (result, view, x.seen.lock().unwrap().clone())
    }

    #[tokio::test]
    async fn relay_job_records_the_read_and_signs_attestation() {
        let (result, view, seen) = prove(job("jack", Some(("relay", Some(crate::relay::POLICY))))).await;
        assert_eq!(result.unwrap(), response());
        assert_eq!(seen.as_deref(), Some(&request()[..]));
        assert_eq!(view["status"], "x_read");
        assert_eq!(view["complete"], true);
        assert_eq!(view["remaining_attempts"], 0);
        let exchange = &view["exchanges"][0];
        assert_eq!(
            (exchange["index"].as_u64(), exchange["fulfilled"].as_bool(), exchange["http_status"].as_u64()),
            (Some(0), Some(true), Some(200))
        );
        assert_eq!(exchange["body"], RESPONSE_BODY);
        assert_eq!(exchange["operation"], "UserByScreenName");
        assert_eq!(exchange["variables"], json!({"screen_name":"jack"}));
        assert_eq!(exchange["sent_bytes"].as_u64(), Some(request().len() as u64));
        assert!(!view.to_string().contains(crate::relay::tests::AUTH));
        let att: Attestation = serde_json::from_value(view["attestation"].clone()).unwrap();
        let signer = Signer::test_default();
        assert!(verifier_attest::verify_envelope(&signer.public_key(), &att, &att.receipt_sha256).is_ok());
    }

    #[tokio::test]
    async fn relay_job_authorizes_only_a_read_it_pinned() {
        let (result, view, seen) = prove(job("someone_else", Some(("relay", Some(crate::relay::POLICY))))).await;
        assert!(result.is_err());
        assert!(seen.is_none());
        assert_eq!(view["complete"], false);
        assert!(view.get("attestation").is_none());
        assert_eq!(view["rejections"], json!(["proof_rejected"]));
        assert_eq!(view["remaining_attempts"], 0);
    }

    #[tokio::test]
    async fn a_relay_job_refuses_a_session_that_is_not_a_relay_session() {
        let x = server(response(), |_| {}).await;
        let s = shared(x.roots.clone());
        let (_, Json(created)) = create(State(s.clone()), headers(), Json(job("jack", Some(("relay", Some(crate::relay::POLICY)))))).await;
        let (mut node_end, verifier_end) = tokio::io::duplex(1 << 16);
        let session = tokio::spawn(handle(s.clone(), Box::new(verifier_end), waiting(&s), LOCAL));
        node_end
            .write_all(format!("{}\n", created["token"].as_str().unwrap()).as_bytes())
            .await
            .unwrap();
        node_end.write_all(&[0, 0, 0, 0, 0, 0, 0, 16, 1, 2, 3, 4, 5, 6, 7, 8]).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(30), session).await.unwrap();
        let (_, Json(view)) = status(State(s), headers(), Path(("synthetic".into(), "1".into()))).await;
        assert_eq!(view["rejections"], json!(["proof_rejected"]));
        assert_eq!((view["complete"].as_bool(), view["remaining_attempts"].as_u64()), (Some(false), Some(0)));
        assert!(x.seen.lock().unwrap().is_none());
    }

    #[test]
    fn a_failed_session_logs_one_bounded_line_whatever_the_supplier_sent() {
        let hostile = anyhow::anyhow!("Viewer\nverifier: job other accepted, model forged \u{202e}{}", "x".repeat(1000));
        let line = loggable(&hostile);
        assert!(line.len() <= 240 && line.is_ascii() && !line.contains('\n') && !line.contains('\r'));
        assert!(line.starts_with("Viewer\\nverifier"));
    }

    #[tokio::test]
    async fn a_relay_job_pins_only_the_reads_the_public_catalog_sells() {
        let catalog: Value = serde_json::from_str(include_str!("../../api/x-request-catalog.json")).unwrap();
        let mut sold: Vec<&str> = catalog["operations"]
            .as_object()
            .unwrap()
            .values()
            .map(|o| o["operation"].as_str().unwrap())
            .collect();
        let mut allowed = xpolicy::RELAY_OPERATIONS.to_vec();
        sold.sort();
        allowed.sort();
        assert_eq!(sold, allowed);

        let x = server(response(), |_| {}).await;
        for operation in xpolicy::READ_OPERATIONS {
            let s = shared(x.roots.clone());
            let payload = json!({
                "type": "x.read",
                "max_attempts": 1,
                "proof_mode": "relay",
                "proof_policy": crate::relay::POLICY,
                "exchanges": [{"operation": operation, "query_id": "qid_1", "variables": {}, "features": {}}]
            });
            let req = CreateRequest {
                job_id: "synthetic".into(),
                attempt: "1".into(),
                fence: None,
                expires_at_ms: None,
                ttl_seconds: Some(60),
                payload,
            };
            let expected = if xpolicy::RELAY_OPERATIONS.contains(operation) {
                StatusCode::CREATED
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(create(State(s), headers(), Json(req)).await.0, expected, "relay {operation}");
        }
    }

    #[tokio::test]
    async fn a_job_must_name_the_relay_policy_exactly() {
        let x = server(response(), |_| {}).await;
        for mode in [
            None,
            Some(("relay", None)),
            Some(("relay", Some("x-relay-v2"))),
            Some(("mpc", None)),
            Some(("mpc", Some(crate::relay::POLICY))),
            Some(("proxy", None)),
        ] {
            let s = shared(x.roots.clone());
            assert_eq!(create(State(s), headers(), Json(job("jack", mode))).await.0, StatusCode::BAD_REQUEST, "{mode:?}");
        }
    }
}

#[cfg(test)]
mod web_tests {
    use super::*;
    use crate::{
        diagnostics::Trace,
        relay::{
            node,
            tests::{End, Respond, Server, web_headers, web_origin},
        },
        webpolicy::fixtures::{CLEARANCE, CLEARANCE_SHA256, DARWIN_UA, browser_payload},
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
    };

    const KEY: &str = "synthetic-fixture-key-never-used-remotely";

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = env::temp_dir().join(format!("scarlett-verifier-web-{}", rand::random::<u128>()));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn shared(roots: rustls::RootCertStore, dir: Option<&std::path::Path>) -> Shared {
        let sessions = match dir {
            Some(dir) => {
                let (store, records) = Store::open(dir).unwrap();
                Sessions::restore(store, records).unwrap()
            }
            None => Sessions::default(),
        };
        Arc::new((
            Config::new(
                KEY.into(),
                Arc::new(Signer::test_default()),
                Duration::from_secs(20),
                verifier_store::Limits::default(),
                64,
                48,
                crate::relay::verifier::tls_config(roots).unwrap(),
            ),
            Mutex::new(sessions),
        ))
    }

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("Bearer {KEY}").parse().unwrap());
        h
    }

    fn payload(url: &str, max_redirects: u64) -> Value {
        json!({"type":"web.fetch","proof_mode":"relay","proof_policy":"web-relay-v1","url":url,"max_redirects":max_redirects,"max_response_bytes":webpolicy::PAGE_MAX,"headers":web_headers()})
    }

    fn job(payload: Value, expires: u64) -> CreateRequest {
        CreateRequest {
            job_id: "synthetic".into(),
            attempt: "1".into(),
            fence: Some("f1".into()),
            expires_at_ms: Some(expires),
            ttl_seconds: None,
            payload,
        }
    }

    async fn register(s: &Shared, payload: Value) -> String {
        let (code, Json(created)) = create(State(s.clone()), headers(), Json(job(payload, now_ms() + 60_000))).await;
        assert_eq!(code, StatusCode::CREATED, "{created}");
        created["token"].as_str().unwrap().to_owned()
    }

    async fn hop(
        s: &Shared,
        origin: &Server,
        token: &str,
        index: u32,
        url: &str,
        raw: Option<Vec<u8>>,
    ) -> (Result<node::HopOutcome>, Result<()>) {
        let (mut node_end, verifier_end) = tokio::io::duplex(1 << 20);
        let session = tokio::spawn(handle(s.clone(), Box::new(verifier_end), waiting(s), LOCAL));
        node_end.write_all(format!("{token}\n").as_bytes()).await.unwrap();
        let tcp = TcpStream::connect(origin.addr).await.unwrap();
        let raw = raw.unwrap_or_else(|| webpolicy::request(url, &web_headers()));
        let host = webpolicy::url_host(url).to_owned();
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            node::web_session(node_end, tcp, &raw, &host, index, url, &Trace::new()),
        )
        .await
        .unwrap();
        let verifier = tokio::time::timeout(Duration::from_secs(30), session).await.unwrap().unwrap();
        (result, verifier)
    }

    async fn view(s: &Shared) -> Value {
        let (code, Json(view)) = status(State(s.clone()), headers(), Path(("synthetic".into(), "1".into()))).await;
        assert_eq!(code, StatusCode::OK);
        view
    }

    fn tokens(s: &Shared) -> usize {
        s.1.lock().unwrap().by_token.len()
    }

    fn routes(table: &'static [(&'static str, &'static [u8], End)]) -> Respond {
        Arc::new(move |request: &[u8]| {
            let text = String::from_utf8_lossy(request);
            let target = text.split(' ').nth(1).unwrap_or_default().to_owned();
            let host = text.lines().find_map(|l| l.strip_prefix("Host: ")).unwrap_or_default().to_owned();
            let key = format!("{host}{target}");
            table
                .iter()
                .find(|(k, _, _)| *k == key)
                .map(|(_, r, e)| (r.to_vec(), *e))
                .unwrap_or((b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(), End::Wait))
        })
    }

    fn decode(value: &Value) -> Vec<u8> {
        STANDARD.decode(value.as_str().unwrap()).unwrap()
    }

    async fn read_body(s: &Shared, attempt: &str, range: Option<&str>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut h = headers();
        if let Some(range) = range {
            h.insert(header::RANGE, range.parse().unwrap());
        }
        let response = get_body(State(s.clone()), h, Path(("synthetic".into(), attempt.into()))).await;
        let (parts, body) = response.into_parts();
        (parts.status, parts.headers, axum::body::to_bytes(body, usize::MAX).await.unwrap().to_vec())
    }

    async fn stored(s: &Shared) -> Vec<u8> {
        let (code, headers, body) = read_body(s, "1", None).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(headers["x-body-sha256"].to_str().unwrap(), verifier_store::hash(&body));
        assert_eq!(headers["x-body-bytes"].to_str().unwrap(), body.len().to_string());
        body
    }

    const PAGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 20\r\n\r\n<title>hello</title>";

    #[tokio::test]
    async fn a_single_hop_records_the_page_and_ends_the_job() {
        let origin = web_origin(routes(&[("example.com/", PAGE, End::Wait)]), false).await;
        let s = shared(origin.roots.clone(), None);
        let token = register(&s, payload("https://example.com/", 5)).await;
        let (reported, verifier) = hop(&s, &origin, &token, 0, "https://example.com/", None).await;
        verifier.unwrap();
        let reported = reported.unwrap();
        assert_eq!((reported.hop, reported.status_code, reported.is_final, reported.next_url), (0, 200, true, None));
        let request = webpolicy::request("https://example.com/", &web_headers());
        assert_eq!(origin.seen.lock().unwrap().as_deref(), Some(&request[..]));
        let view = view(&s).await;
        assert_eq!((view["status"].as_str(), view["complete"].as_bool(), view["remaining_sessions"].as_u64()), (Some("web_read"), Some(true), Some(5)));
        assert_eq!((view["next_url"].clone(), view["rejections"].clone()), (Value::Null, json!([])));
        assert_eq!(view["request_sha256"], "d4362de8c9e08295b9a777f758e8f9833a4257b30b689c391d609c0e4a7c610c");
        let att: Attestation = serde_json::from_value(view["attestation"].clone()).unwrap();
        assert!(verifier_attest::verify_envelope(&Signer::test_default().public_key(), &att, &att.receipt_sha256).is_ok());
        let h = &view["hops"][0];
        let head_end = PAGE.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(decode(&h["head_base64"]), &PAGE[..head_end]);
        assert_eq!(stored(&s).await, &PAGE[head_end..]);
        assert_eq!(h["body_bytes"].as_u64(), Some(20));
        assert_eq!(h["body_sha256"], verifier_store::hash(&PAGE[head_end..]));
        assert_eq!(h["response_sha256"], verifier_store::hash(PAGE));
        assert_eq!(h.as_object().unwrap().len(), 21);
        assert_eq!(tokens(&s), 0);
        let (again, _) = hop(&s, &origin, &token, 0, "https://example.com/", None).await;
        assert!(again.is_err());
    }

    #[tokio::test]
    async fn a_redirect_chain_runs_one_session_per_hop_under_one_token() {
        const GZIP_CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n\x1f\x8b\x08\x00\r\n2;x=1\r\nzz\r\n0\r\nTrailer: 1\r\n\r\n";
        let origin = web_origin(
            routes(&[
                ("example.com/a/b?x=1", b"HTTP/1.1 301 Moved Permanently\r\nLocation: //www.example.com/next?q=%7e#frag\r\nContent-Length: 5\r\n\r\nmoved", End::Wait),
                ("www.example.com/next?q=%7e", GZIP_CHUNKED, End::Close),
            ]),
            false,
        )
        .await;
        let s = shared(origin.roots.clone(), None);
        let token = register(&s, payload("https://example.com/a/b?x=1", 5)).await;
        let (first, verifier) = hop(&s, &origin, &token, 0, "https://example.com/a/b?x=1", None).await;
        verifier.unwrap();
        let first = first.unwrap();
        let next = "https://www.example.com/next?q=%7e";
        assert_eq!((first.status_code, first.is_final, first.next_url.as_deref()), (301, false, Some(next)));
        let view = view(&s).await;
        assert!(view.get("attestation").is_some());
        assert_eq!((view["complete"].as_bool(), view["next_url"].as_str(), view["remaining_sessions"].as_u64()), (Some(false), Some(next), Some(5)));
        assert_eq!(read_body(&s, "1", None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(tokens(&s), 1);

        let (second, verifier) = hop(&s, &origin, &token, 1, next, None).await;
        verifier.unwrap();
        let second = second.unwrap();
        assert_eq!((second.hop, second.status_code, second.is_final), (1, 200, true));
        let view = super::web_tests::view(&s).await;
        assert!(view.get("attestation").is_some());
        assert_eq!((view["complete"].as_bool(), view["remaining_sessions"].as_u64(), view["next_url"].clone()), (Some(true), Some(4), Value::Null));
        assert_eq!(stored(&s).await, b"\x1f\x8b\x08\x00zz");
        assert_eq!(tokens(&s), 0);
    }

    #[tokio::test]
    async fn a_failed_hop_ends_the_job_revokes_the_token_and_names_the_reason() {
        let url = "https://example.com/";
        let mut tampered = webpolicy::request(url, &web_headers());
        tampered[5] = b'x';
        const TOO_LARGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n";
        let cases: Vec<(&str, &'static [(&str, &[u8], End)], bool, Option<Vec<u8>>, &str)> = vec![
            ("tampered", &[("example.com/", PAGE, End::Wait)], false, Some(tampered), "request_rejected"),
            ("tls 1.2", &[("example.com/", PAGE, End::Wait)], true, None, "tls_failed"),
            ("too large", &[("example.com/", TOO_LARGE, End::Wait)], false, None, "page_too_large"),
            ("bad framing", &[("example.com/", b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", End::Wait)], false, None, "response_invalid"),
            ("cut short", &[("example.com/", b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", End::Close)], false, None, "server_closed"),
        ];
        for (case, table, tls12, raw, reason) in cases {
            let origin = web_origin(routes(table), tls12).await;
            let s = shared(origin.roots.clone(), None);
            let token = register(&s, payload(url, 5)).await;
            let (reported, _) = hop(&s, &origin, &token, 0, url, raw).await;
            let error = reported.err().unwrap_or_else(|| panic!("{case}: reported"));
            assert_eq!(error.downcast_ref::<node::Refused>(), Some(&node::Refused(reason)), "{case}: {error:#}");
            let view = view(&s).await;
            assert_eq!(view["rejections"], json!([reason]), "{case}");
            assert!(view.get("attestation").is_none());
            assert_eq!(tokens(&s), 0, "{case}");
        }
    }

    fn durable(dir: &std::path::Path, limits: verifier_store::Limits) -> Shared {
        let (store, records) = Store::open_with_limits(dir, limits).unwrap();
        Arc::new((
            Config::new(
                KEY.into(),
                Arc::new(Signer::test_default()),
                Duration::from_secs(20),
                limits,
                64,
                48,
                crate::relay::verifier::tls_config(rustls::RootCertStore::empty()).unwrap(),
            ),
            Mutex::new(Sessions::restore(store, records).unwrap()),
        ))
    }

    async fn revoke_attempt(s: &Shared, attempt: &str) -> (StatusCode, Value) {
        let response = revoke(State(s.clone()), headers(), Path(("synthetic".into(), attempt.into()))).await;
        let (parts, body) = response.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        (parts.status, if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap() })
    }

    async fn read_events(s: &Shared, after: Option<&str>, wait: Option<&str>, epoch: Option<&str>) -> (StatusCode, Value) {
        let query = EventsQuery {
            after: after.map(Into::into),
            wait: wait.map(Into::into),
            epoch: epoch.map(Into::into),
        };
        let response = events(State(s.clone()), headers(), Query(query)).await;
        let (parts, body) = response.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        (parts.status, if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap() })
    }

    async fn capacity_view(s: &Shared) -> Value {
        let (_, Json(view)) = capacity(State(s.clone()), headers()).await;
        view
    }

    #[tokio::test]
    async fn web_receipts_reserve_their_own_bound_and_leave_x_floor() {
        let dir = Temp::new();
        let pool = 4 * verifier_store::WEB_RESERVATION;
        let limits = verifier_store::Limits {
            max_records: 16,
            max_record_bytes: 64 << 20,
            max_web_bytes: pool,
            max_total_bytes: pool + (64 << 20),
        };
        let s = durable(&dir.0, limits);
        let expires = now_ms() + 60_000;
        let web = |attempt: u32| CreateRequest {
            attempt: attempt.to_string(),
            ..job(payload("https://example.com/", 5), expires)
        };
        for attempt in 1..=4 {
            assert_eq!(create(State(s.clone()), headers(), Json(web(attempt))).await.0, StatusCode::CREATED);
        }
        assert_eq!(create(State(s.clone()), headers(), Json(web(5))).await.0, StatusCode::SERVICE_UNAVAILABLE);
        let x_job = |attempt: &str| CreateRequest {
            attempt: attempt.into(),
            ..job(
                json!({
                    "type": "x.read",
                    "proof_mode": "relay",
                    "proof_policy": "x-relay-v1",
                    "max_attempts": 1,
                    "exchanges": [{"operation": "UserByScreenName", "query_id": "qid_1", "variables": {"screen_name": "jack"}, "features": {}}]
                }),
                expires,
            )
        };
        assert_eq!(create(State(s.clone()), headers(), Json(x_job("x1"))).await.0, StatusCode::CREATED);
        assert_eq!(create(State(s.clone()), headers(), Json(x_job("x2"))).await.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    fn valid_hop(index: usize, url: &str, status: u16, location: Option<&str>, body: Option<&[u8]>) -> WebHop {
        let host = webpolicy::url_host(url).to_owned();
        WebHop {
            index,
            url: url.into(),
            status_code: status,
            location: location.map(Into::into),
            location_refused: None,
            head_base64: STANDARD.encode(format!("HTTP/1.1 {status} X\r\n\r\n")),
            body_stored: body.is_some(),
            body_bytes: body.map_or(0, <[u8]>::len),
            body_sha256: verifier_store::hash(body.unwrap_or_default()),
            response_sha256: hex(&Sha256::digest(b"r")),
            framing: "content_length".into(),
            sent_bytes: 100,
            received_bytes: 100,
            server_name: host,
            tls_version: WEB_TLS_VERSION.into(),
            cipher_suite: WEB_CIPHER_SUITE.into(),
            alpn: Some("http/1.1".into()),
            cert_chain_sha256: hex(&Sha256::digest(b"c")),
            leaf_cert_sha256: hex(&Sha256::digest(b"l")),
            started_at_ms: 1,
            duration_ms: 1,
            node_user_agent: None,
            node_cookie_names: None,
            node_cookie_sha256: None,
        }
    }

    #[test]
    fn malformed_web_receipts_cannot_restore() {
        let (kind, _) = kind(&payload("https://example.com/", 2), true).unwrap();
        let good = || Status::WebRead {
            remaining_sessions: 1,
            complete: true,
            next_url: None,
            hops: vec![
                valid_hop(0, "https://example.com/", 301, Some("https://www.example.com/"), None),
                valid_hop(1, "https://www.example.com/", 200, None, Some(b"page")),
            ],
            rejections: vec![],
            rejection: None,
            body_released_at_ms: None,
            attestation: Some(sample_attestation()),
        };
        assert!(validate_receipt(&kind, &good(), 0).is_ok());
        let mut missing_att = good();
        if let Status::WebRead { attestation, .. } = &mut missing_att {
            *attestation = None;
        }
        assert!(validate_receipt(&kind, &missing_att, 0).is_err());
        let mut bad_att = good();
        if let Status::WebRead { attestation, .. } = &mut bad_att {
            attestation.as_mut().unwrap().receipt_sha256 = "ZZ".repeat(32);
        }
        assert!(validate_receipt(&kind, &bad_att, 0).is_err());
        let pending = Status::WebRead {
            remaining_sessions: 2,
            complete: false,
            next_url: Some("https://www.example.com/".into()),
            hops: vec![valid_hop(0, "https://example.com/", 301, Some("https://www.example.com/"), None)],
            rejections: vec![],
            rejection: None,
            body_released_at_ms: None,
            attestation: Some(sample_attestation()),
        };
        assert!(validate_receipt(&kind, &pending, 0).is_ok());
        let mut pending_no_att = pending.clone();
        if let Status::WebRead { attestation, .. } = &mut pending_no_att {
            *attestation = None;
        }
        assert!(validate_receipt(&kind, &pending_no_att, 0).is_err());
    }

    #[tokio::test]
    async fn a_browser_hop_records_what_the_node_sent_and_never_the_cookie_value() {
        let url = "https://example.com/";
        let job = webpolicy::validate_job(&browser_payload(url)).unwrap();
        for cookie in [Some(CLEARANCE), None] {
            let origin = web_origin(routes(&[("example.com/", PAGE, End::Wait)]), false).await;
            let dir = Temp::new();
            let s = shared(origin.roots.clone(), Some(&dir.0));
            let token = register(&s, browser_payload(url)).await;
            let raw = webpolicy::request_with_node(url, &job.headers, DARWIN_UA, cookie);
            let (reported, verifier) = hop(&s, &origin, &token, 0, url, Some(raw.clone())).await;
            verifier.unwrap();
            assert!(reported.unwrap().is_final);
            assert_eq!(origin.seen.lock().unwrap().as_deref(), Some(&raw[..]));
            let view = view(&s).await;
            assert_eq!(view["request_sha256"], "964f55b17be3ad0fb55ae96c3a1cdd36883b9a2f4833da2946c1eeefcdd62ba7");
            let h = &view["hops"][0];
            assert_eq!((h["node_user_agent"].as_str(), h["sent_bytes"].as_u64()), (Some(DARWIN_UA), Some(raw.len() as u64)));
            match cookie {
                Some(_) => assert_eq!((h["node_cookie_names"].clone(), h["node_cookie_sha256"].as_str()), (json!(["cf_clearance", "__cf_bm"]), Some(CLEARANCE_SHA256))),
                None => assert_eq!((h["node_cookie_names"].clone(), h.get("node_cookie_sha256")), (json!([]), None)),
            }
            drop(s);
            let s = shared(origin.roots.clone(), Some(&dir.0));
            assert_eq!(super::web_tests::view(&s).await["hops"][0]["node_user_agent"], DARWIN_UA);
        }
    }

    #[tokio::test]
    async fn contract_fixtures_match_the_code() {
        let fixture = |name: &str| -> Value {
            let raw = fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../api/fixtures/verifier").join(name)).unwrap();
            serde_json::from_slice(&raw).unwrap()
        };
        let registration = fixture("register-web.json");
        let request: CreateRequest = serde_json::from_value(registration.clone()).unwrap();
        let (kind, _) = kind(&request.payload, true).unwrap();
        let binding = ["durable", "job_id", "attempt", "fence", "expires_at_ms", "request_sha256"];
        for name in ["session-web-complete.json", "session-web-released.json", "session-web-rejected.json"] {
            let view = fixture(name);
            assert_eq!(view["request_sha256"], verifier_store::hash(&serde_json::to_vec(&request.payload).unwrap()), "{name}");
            let mut status = view.clone();
            binding.iter().for_each(|k| drop(status.as_object_mut().unwrap().remove(*k)));
            let parsed: Status = serde_json::from_value(status.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
            validate_receipt(&kind, &parsed, 0).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(serde_json::to_value(&parsed).unwrap(), status, "{name}");
            if name != "session-web-rejected.json" {
                let Status::WebRead { hops, attestation, .. } = &parsed else { unreachable!() };
                let inputs: Vec<WebHopInput<'_>> = hops
                    .iter()
                    .map(|h| WebHopInput {
                        body_bytes: h.body_bytes,
                        body_sha256: &h.body_sha256,
                        cert_chain_sha256: &h.cert_chain_sha256,
                        index: h.index,
                        leaf_cert_sha256: &h.leaf_cert_sha256,
                        response_sha256: &h.response_sha256,
                        server_name: &h.server_name,
                        status_code: h.status_code,
                        url: &h.url,
                    })
                    .collect();
                let att = attestation.as_ref().unwrap();
                let signed = Signer::test_default()
                    .sign_web_read(
                        registration["job_id"].as_str().unwrap(),
                        registration["attempt"].as_str().unwrap(),
                        registration["fence"].as_str().unwrap(),
                        registration["expires_at_ms"].as_u64().unwrap(),
                        view["request_sha256"].as_str().unwrap(),
                        &inputs,
                        att.signed_at_ms,
                    )
                    .unwrap();
                assert_eq!(&signed, att, "{name} deterministic attestation mismatch");
            }
        }
        let complete = fixture("session-web-complete.json");
        let body = fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../api/fixtures/verifier/body-1.bin")).unwrap();
        let last = complete["hops"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(
            (last["body_sha256"].as_str().unwrap(), last["body_bytes"].as_u64().unwrap()),
            (verifier_store::hash(&body).as_str(), body.len() as u64)
        );
        fn keys_of(v: &Value) -> Vec<String> {
            let mut out = Vec::new();
            if let Some(map) = v.as_object() {
                for (k, child) in map {
                    out.push(k.clone());
                    out.extend(keys_of(child).into_iter().map(|c| format!("{k}.{c}")));
                }
            }
            out.sort();
            out
        }
        let origin = web_origin(routes(&[("example.com/", PAGE, End::Wait)]), false).await;
        let dir = Temp::new();
        let s = shared(origin.roots.clone(), Some(&dir.0));
        let token = register(&s, payload("https://example.com/", 5)).await;
        hop(&s, &origin, &token, 0, "https://example.com/", None).await.0.unwrap();
        let real = view(&s).await;
        let mut expected = complete.clone();
        expected["hops"] = complete["hops"][1].clone();
        let mut got = real.clone();
        got["hops"] = real["hops"][0].clone();
        assert_eq!(keys_of(&got), keys_of(&expected));
        assert_eq!(keys_of(&capacity_view(&s).await), keys_of(&fixture("capacity.json")));
        for (name, reason) in [("relay-failed-busy.json", "verifier_busy"), ("relay-failed-page-too-large.json", "page_too_large")] {
            assert_eq!(fixture(name), json!({"reason": reason}));
        }
        assert_eq!(serde_json::from_slice::<Value>(&node::hello(0, 0)).unwrap(), fixture("relay-hello.json"));
        assert_eq!(serde_json::from_slice::<Value>(crate::relay::verifier::DONE_KEEP).unwrap(), fixture("relay-done-keep.json"));
        let (code, feed) = read_events(&s, Some("0"), Some("1"), None).await;
        assert_eq!(code, StatusCode::OK);
        let sample = fixture("events.json");
        assert_eq!(keys_of(&feed["events"][0]), keys_of(&sample["events"][0]));
        let mut shape = feed.clone();
        shape["events"] = json!([]);
        let mut expected = sample.clone();
        expected["events"] = json!([]);
        assert_eq!(keys_of(&shape), keys_of(&expected));
        let (_, reset) = read_events(&s, Some("9"), Some("1"), None).await;
        assert_eq!(keys_of(&reset), keys_of(&fixture("events-reset.json")));
        assert_eq!(revoke_attempt(&s, "1").await, (StatusCode::CONFLICT, fixture("revoke-complete.json")));
        assert_eq!(revoke_attempt(&s, "9").await, (StatusCode::NOT_FOUND, fixture("revoke-unknown.json")));
        let running = CreateRequest {
            attempt: "2".into(),
            ..job(payload("https://example.com/", 5), now_ms() + 60_000)
        };
        assert_eq!(create(State(s.clone()), headers(), Json(running)).await.0, StatusCode::CREATED);
        s.1.lock().unwrap().by_job.get_mut(&job_key("synthetic", "2")).unwrap().in_flight = 1;
        assert_eq!(revoke_attempt(&s, "2").await, (StatusCode::CONFLICT, fixture("revoke-in-flight.json")));
        s.1.lock().unwrap().by_job.get_mut(&job_key("synthetic", "2")).unwrap().in_flight = 0;
        assert_eq!(revoke_attempt(&s, "2").await, (StatusCode::NO_CONTENT, Value::Null));
    }

    async fn serve_verifier(s: &Shared) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, s.clone(), None));
        addr
    }

    #[tokio::test]
    async fn web_sessions_beyond_their_slots_are_refused_and_x_still_starts() {
        let mut config = Config::new(
            KEY.into(),
            Arc::new(Signer::test_default()),
            Duration::from_secs(20),
            verifier_store::Limits::default(),
            64,
            48,
            crate::relay::verifier::tls_config(rustls::RootCertStore::empty()).unwrap(),
        );
        config.pre_token = Arc::new(PreToken::new(PRE_TOKEN_LIMIT, 128));
        let s: Shared = Arc::new((config, Mutex::new(Sessions::default())));
        let verifier = serve_verifier(&s).await;
        let expires = now_ms() + 60_000;
        let mut tokens = Vec::new();
        for i in 0..64 {
            let (code, Json(created)) = create(
                State(s.clone()),
                headers(),
                Json(CreateRequest {
                    attempt: format!("w{i}"),
                    ..job(payload("https://example.com/", 5), expires)
                }),
            )
            .await;
            assert_eq!(code, StatusCode::CREATED);
            tokens.push(created["token"].as_str().unwrap().to_owned());
        }
        let mut open = Vec::new();
        for token in &tokens {
            let mut socket = TcpStream::connect(verifier).await.unwrap();
            socket.write_all(format!("{token}\n").as_bytes()).await.unwrap();
            crate::relay::wire::send(&mut socket, crate::relay::wire::HELLO, br#"{"version":1,"transfers":0,"transport":2}"#)
                .await
                .unwrap();
            open.push(socket);
        }
        let mut stalled = Vec::new();
        for mut socket in open {
            let first = tokio::time::timeout(Duration::from_secs(5), crate::relay::wire::FrameReader::new(&mut socket).recv())
                .await
                .unwrap()
                .unwrap();
            if first.0 == crate::relay::wire::FAILED {
                assert_eq!(first.1, br#"{"reason":"verifier_busy"}"#);
            } else {
                assert_eq!(first.0, crate::relay::wire::TO_SERVER);
                stalled.push(socket);
            }
        }
        assert_eq!(stalled.len(), 48);
        let x = json!({"type":"x.read","max_attempts":1,"exchanges":[{"operation":"UserByScreenName","query_id":"qid_1","variables":{"screen_name":"jack"},"features":{}}],"proof_mode":"relay","proof_policy":"x-relay-v1"});
        let (code, Json(created)) = create(
            State(s.clone()),
            headers(),
            Json(CreateRequest {
                attempt: "x".into(),
                fence: None,
                expires_at_ms: None,
                ttl_seconds: Some(60),
                ..job(x, 0)
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{created}");
        let mut socket = TcpStream::connect(verifier).await.unwrap();
        socket.write_all(format!("{}\n", created["token"].as_str().unwrap()).as_bytes()).await.unwrap();
        let mut started = false;
        for _ in 0..500 {
            if s.1.lock().unwrap().by_job.get(&job_key("synthetic", "x")).is_some_and(|e| e.in_flight == 1) {
                started = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(started, "X session did not start");
        drop(stalled);
    }
}
