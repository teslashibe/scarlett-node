use std::{
    net::IpAddr,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    net::TcpStream,
    sync::mpsc,
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    MAX_REQUEST, TRANSPORT, VERSION,
    ot::{DualBlock, FORWARD_WIRE, FerretReceiverChannel, FerretSenderChannel, REVERSE_WIRE, derive_dual_rot_receiver},
    record,
    sealing_zk::{self, PublicStatement, SealingZkProof, TranscriptTracker},
    tag,
    wire::{self, CHUNK, FrameReader},
};
use crate::{
    byte_zk,
    diagnostics::{Outcome, Phase, Run, Snapshot, Trace},
    dial, redditpolicy,
    serve::{Step, Steps},
    webpolicy,
    xpolicy::{self, HOST, MAX_RECV, find},
};

const FINISHED_INNER_LEN: usize = 53;

#[derive(Deserialize)]
pub struct Request {
    pub verifier: String,
    pub verifier_ca_file: Option<String>,
    #[serde(default)]
    pub plaintext_fixture: bool,
    pub token: String,
    pub request: String,
    pub max_recv: Option<usize>,
    pub proxy: Option<dial::Proxy>,
}

#[derive(Default)]
struct Handshake {
    buffer: Vec<u8>,
    hellos: usize,
    change_cipher_spec: bool,
    finished: bool,
    quiet: bool,
    tracker: TranscriptTracker,
}

impl Handshake {
    fn admit(&mut self, bytes: &[u8], host: &str) -> Result<Vec<u8>> {
        self.buffer.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some((kind, record)) = record::take(&mut self.buffer)? {
            match kind {
                record::HANDSHAKE if self.hellos < 2 && !self.finished => {
                    if !validate_client_hello(&record[5..], host.as_bytes()) {
                        if self.quiet {
                            bail!("verifier's handshake is not a valid TLS 1.3 ClientHello for this hop's host");
                        }
                        bail!("verifier's handshake is not a valid TLS 1.3 ClientHello for {host}");
                    }
                    self.tracker.on_client_plaintext(&record[5..])?;
                    self.hellos += 1;
                }
                record::CHANGE_CIPHER_SPEC if !self.change_cipher_spec && record[5..] == [1] => {
                    self.change_cipher_spec = true;
                }
                record::APPLICATION_DATA if self.hellos > 0 && !self.finished && record.len() == 5 + FINISHED_INNER_LEN => {
                    self.tracker.set_client_finished(&record)?;
                    self.finished = true;
                }
                _ => bail!("verifier tried to send more than its handshake"),
            }
            out.extend_from_slice(&record);
        }
        Ok(out)
    }
}

fn is_grease_u16(hi: u8, lo: u8) -> bool {
    hi == lo && (hi & 0x0f) == 0x0a
}

fn validate_client_hello(message: &[u8], expected_host: &[u8]) -> bool {
    fn take<'a>(at: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, rest) = at.split_at_checked(n)?;
        *at = rest;
        Some(head)
    }
    fn vector<'a>(at: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
        let len = take(at, width)?.iter().fold(0usize, |n, &b| n << 8 | b as usize);
        take(at, len)
    }
    let mut at = message;
    if take(&mut at, 1) != Some(&[1]) {
        return false;
    }
    let Some(mut body) = vector(&mut at, 3) else { return false };
    if !at.is_empty() {
        return false;
    }
    if take(&mut body, 2) != Some(&[0x03, 0x03]) {
        return false;
    }
    if take(&mut body, 32).is_none() {
        return false;
    }
    let Some(session_id) = vector(&mut body, 1) else { return false };
    if session_id.len() > 32 {
        return false;
    }
    let Some(suites) = vector(&mut body, 2) else { return false };
    if suites.is_empty() || !suites.len().is_multiple_of(2) {
        return false;
    }
    let mut saw_aes128_gcm = false;
    for pair in suites.chunks_exact(2) {
        if is_grease_u16(pair[0], pair[1]) || pair == [0x00, 0xff] {
            continue;
        }
        if pair == [0x13, 0x01] {
            saw_aes128_gcm = true;
        } else {
            return false;
        }
    }
    if !saw_aes128_gcm {
        return false;
    }
    if vector(&mut body, 1) != Some(&[0x00]) {
        return false;
    }
    let Some(mut extensions) = vector(&mut body, 2) else { return false };
    if !body.is_empty() {
        return false;
    }
    let mut name = None;
    let mut saw_supported_versions = false;
    while !extensions.is_empty() {
        let Some(kind) = take(&mut extensions, 2) else { return false };
        let Some(mut data) = vector(&mut extensions, 2) else { return false };
        match kind {
            [0x00, 0x2a] | [0x00, 0x29] => return false,
            [0x00, 0x00] => {
                let Some(mut list) = vector(&mut data, 2) else { return false };
                if name.is_some() || !data.is_empty() || take(&mut list, 1) != Some(&[0]) {
                    return false;
                }
                let Some(host_bytes) = vector(&mut list, 2) else { return false };
                if !list.is_empty() {
                    return false;
                }
                name = Some(host_bytes);
            }
            [0x00, 0x2b] => {
                if saw_supported_versions {
                    return false;
                }
                let Some(vers) = vector(&mut data, 1) else { return false };
                if !data.is_empty() || vers.is_empty() || !vers.len().is_multiple_of(2) {
                    return false;
                }
                let mut saw_tls13 = false;
                for v in vers.chunks_exact(2) {
                    if is_grease_u16(v[0], v[1]) {
                        continue;
                    }
                    if v == [0x03, 0x04] {
                        saw_tls13 = true;
                    } else {
                        return false;
                    }
                }
                if !saw_tls13 {
                    return false;
                }
                saw_supported_versions = true;
            }
            _ => {}
        }
    }
    saw_supported_versions && name == Some(expected_host)
}

#[derive(Serialize)]
pub struct Summary {
    #[serde(flatten)]
    pub verifier_transport: crate::control::TrafficSnapshot,
    pub status: &'static str,
    pub response: String,
    pub sent_bytes: usize,
    pub received_bytes: usize,
    pub duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Snapshot>,
}

pub async fn run(request: Request) -> Result<Summary> {
    let diagnostics = Run::new();
    let mut summary = run_observed(request, &diagnostics.trace()).await?;
    summary.diagnostics = Some(diagnostics.success());
    Ok(summary)
}

async fn run_observed(request: Request, trace: &Trace) -> Result<Summary> {
    run_read(request, trace, ReadKind::X).await
}

pub async fn run_reddit(request: Request) -> Result<Summary> {
    let diagnostics = Run::new();
    let mut summary = run_read(request, &diagnostics.trace(), ReadKind::Reddit).await?;
    summary.diagnostics = Some(diagnostics.success());
    Ok(summary)
}

#[derive(Clone, Copy)]
enum ReadKind {
    X,
    Reddit,
}

async fn run_read(request: Request, trace: &Trace, kind: ReadKind) -> Result<Summary> {
    let raw = Zeroizing::new(STANDARD.decode(request.request.as_bytes()).context("request is not base64")?);
    let host = match kind {
        ReadKind::X if raw.len() <= MAX_REQUEST && raw.starts_with(b"GET /i/api/graphql/") => HOST.to_owned(),
        ReadKind::X => bail!("request must be an X GraphQL GET of at most {MAX_REQUEST} bytes"),
        ReadKind::Reddit if raw.len() <= MAX_REQUEST => redditpolicy::request_host(&raw)?,
        ReadKind::Reddit => bail!("request must be a Reddit public GET of at most {MAX_REQUEST} bytes"),
    };
    if request.token.len() != 64 || !request.token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("verifier token must be 64 hex characters");
    }
    let started = Instant::now();
    let server = trace
        .measure(Phase::XTcpConnect, async {
            dial::hostname(&host, 443, request.proxy.as_ref())
                .await
                .map_err(dial::Error::into_inner)
                .context("public read host unreachable")
        })
        .await?;
    server.set_nodelay(true)?;
    let (socket, traffic) = crate::control::connect_observed(
        &request.verifier,
        request.verifier_ca_file.as_deref(),
        request.plaintext_fixture,
        Some(trace),
    )
    .await?;
    let mut conn = RelayConn::new(socket);
    conn.present(&request.token).await?;
    let mode = match kind {
        ReadKind::X => Mode::X,
        ReadKind::Reddit => Mode::Reddit,
    };
    let response = trace
        .measure(Phase::RelaySession, read_session(&mut conn, server, &raw, &host, X_SESSION_LIMIT, mode, trace))
        .await?;
    Ok(Summary {
        verifier_transport: traffic.snapshot(),
        status: "proof_sent",
        received_bytes: response.len(),
        response: STANDARD.encode(&response),
        sent_bytes: raw.len(),
        duration_ms: started.elapsed().as_millis(),
        diagnostics: None,
    })
}

const X_SESSION_LIMIT: Duration = Duration::from_secs(120);

#[cfg(test)]
pub(crate) async fn x_session<V, X>(conn: &mut RelayConn<V>, server: X, raw: &[u8], host: &str, limit: Duration, trace: &Trace) -> Result<Vec<u8>>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    read_session(conn, server, raw, host, limit, Mode::X, trace).await
}

async fn read_session<V, X>(conn: &mut RelayConn<V>, server: X, raw: &[u8], host: &str, limit: Duration, mode: Mode<'_>, trace: &Trace) -> Result<Vec<u8>>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let sealing = Sealing::default();
    match tokio::time::timeout(limit, exchange(conn, server, raw, host, mode, &sealing, trace)).await {
        Ok(result) => result.map(|(response, ..)| response),
        Err(_) => Err(sealing.timed_out()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebRequest {
    pub verifier: String,
    pub verifier_ca_file: Option<String>,
    #[serde(default)]
    pub plaintext_fixture: bool,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub predial: bool,
    pub hop: u32,
    pub url: String,
    pub ip: String,
    pub port: u16,
    pub proxy: Option<dial::Proxy>,
    #[serde(default)]
    pub proxy_hostname: bool,
    pub payload: serde_json::Value,
    #[serde(default, deserialize_with = "webpolicy::present")]
    pub node_headers: Option<webpolicy::NodeHeaders>,
    pub timeout_ms: u64,
}

#[derive(Serialize)]
pub struct WebSummary {
    #[serde(flatten)]
    pub verifier_transport: crate::control::TrafficSnapshot,
    pub status: &'static str,
    pub hop: u32,
    pub url: String,
    pub status_code: u16,
    #[serde(rename = "final")]
    pub is_final: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_url: Option<String>,
    pub target_sent_bytes: u64,
    pub target_received_bytes: u64,
    pub duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Snapshot>,
}

pub struct WebError {
    pub class: &'static str,
    pub error: anyhow::Error,
}

pub fn loggable_cause(error: &anyhow::Error) -> String {
    format!("{error:#}").chars().map(|c| if c.is_control() { ' ' } else { c }).take(2048).collect()
}

impl WebError {
    pub fn fetch(error: anyhow::Error) -> Self {
        Self { class: "fetch_failed", error }
    }

    fn session(error: anyhow::Error) -> Self {
        let class = match error.downcast_ref::<Refused>() {
            Some(Refused("verifier_busy")) => "verifier_busy",
            Some(Refused("page_too_large")) => "page_too_large",
            _ => "fetch_failed",
        };
        Self { class, error }
    }
}

const REFUSALS: [&str; 9] = [
    "verifier_busy",
    "tls_failed",
    "request_rejected",
    "page_too_large",
    "response_invalid",
    "server_closed",
    "session_timeout",
    "execution_uncertain",
    "proof_rejected",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused(pub &'static str);

impl Refused {
    fn parse(payload: &[u8]) -> Self {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Frame {
            reason: String,
        }
        let reason = serde_json::from_slice::<Frame>(payload).ok().map(|f| f.reason);
        Self(REFUSALS.into_iter().find(|r| reason.as_deref() == Some(*r)).unwrap_or("other"))
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "verifier ended the hop: {}", self.0)
    }
}

impl std::error::Error for Refused {}

pub(crate) fn public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_private()
                || v4.is_broadcast()
                || a == 0
                || a >= 240
                || (a == 100 && (b & 0xc0) == 64)
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_nat64 = (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0)
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001);
            let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8;
            let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
            let is_ietf_protocol = seg[0] == 0x2001 && seg[1] < 0x0200;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || is_nat64
                || is_doc
                || is_discard
                || is_ietf_protocol)
        }
    }
}

fn validate_hop(request: &WebRequest) -> Result<(Zeroizing<Vec<u8>>, IpAddr, Duration)> {
    if request.token.as_deref().is_some_and(|token| !valid_token(token)) {
        bail!("verifier token must be 64 lowercase hex characters");
    }
    let job = webpolicy::validate_job(&request.payload)?;
    if webpolicy::canonical_url(&request.url).ok().as_deref() != Some(request.url.as_str()) {
        bail!("hop URL must be a canonical public https URL");
    }
    if request.hop as usize > job.max_redirects || (request.hop == 0 && request.url != job.url) {
        bail!("hop does not belong to this job");
    }
    let raw = Zeroizing::new(job.hop_request(&request.url, request.node_headers.as_ref())?);
    let ip: IpAddr = request.ip.parse().ok().context("target must be an IP address literal")?;
    if !public_address(ip) {
        bail!("target address is not public");
    }
    if request.proxy_hostname {
        let gateway = request.proxy.as_ref().context("hostname mode requires a web proxy")?;
        if !matches!(gateway.scheme.as_deref(), None | Some("http")) || !gateway.host.parse::<IpAddr>().is_ok_and(public_address) {
            bail!("hostname mode requires a checked public HTTP gateway");
        }
    }
    if request.port != 443 {
        bail!("target port must be 443");
    }
    if !(1000..=webpolicy::HOP_LIMIT.as_millis() as u64).contains(&request.timeout_ms) {
        bail!("timeout_ms must be 1000-{}", webpolicy::HOP_LIMIT.as_millis());
    }
    Ok((raw, ip, Duration::from_millis(request.timeout_ms)))
}

pub fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub struct Hop {
    request: WebRequest,
    raw: Zeroizing<Vec<u8>>,
    ip: IpAddr,
    started: Instant,
    deadline: tokio::time::Instant,
    log: Option<(String, Arc<Steps>)>,
}

impl Hop {
    pub fn prepare(request: WebRequest) -> Result<Self, WebError> {
        let (raw, ip, timeout) = validate_hop(&request).map_err(WebError::fetch)?;
        Ok(Self {
            request,
            raw,
            ip,
            started: Instant::now(),
            deadline: tokio::time::Instant::now() + timeout,
            log: None,
        })
    }

    pub fn logged(mut self, id: &str, steps: Arc<Steps>) -> Self {
        self.log = Some((id.to_owned(), steps));
        self
    }

    fn detail(&self, line: std::fmt::Arguments) {
        if let Some((id, _)) = &self.log {
            crate::serve::detail(format_args!("hop {id}: {line}"));
        }
    }

    fn step(&self, step: Step) {
        if let Some((id, steps)) = &self.log {
            steps.set(id, step);
        }
    }

    fn ms(&self) -> u128 {
        self.started.elapsed().as_millis()
    }

    pub fn deadline(&self) -> tokio::time::Instant {
        self.deadline
    }

    pub fn token(&self) -> Option<&str> {
        self.request.token.as_deref()
    }

    pub fn verifier(&self) -> VerifierAddress {
        VerifierAddress {
            address: self.request.verifier.clone(),
            ca_file: self.request.verifier_ca_file.clone(),
            plaintext_fixture: self.request.plaintext_fixture,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierAddress {
    pub address: String,
    pub ca_file: Option<String>,
    pub plaintext_fixture: bool,
}

const SHORT_WAIT: Duration = Duration::from_secs(8);
const LONG_WAIT: Duration = Duration::from_secs(55);
pub const PONG_WAIT: Duration = Duration::from_secs(5);

pub struct Link {
    conn: RelayConn<crate::control::Socket>,
    traffic: crate::control::Traffic,
    taken_at: (u64, u64),
    waiting_since: Instant,
    long_wait: bool,
}

impl Link {
    pub async fn dial(verifier: &VerifierAddress, trace: Option<&Trace>) -> Result<Self> {
        let (socket, traffic) = crate::control::connect_observed(&verifier.address, verifier.ca_file.as_deref(), verifier.plaintext_fixture, trace).await?;
        Ok(Self {
            conn: RelayConn::new(socket),
            traffic,
            taken_at: (0, 0),
            waiting_since: Instant::now(),
            long_wait: false,
        })
    }

    pub async fn ping(&mut self) -> Result<()> {
        self.conn.ping(PONG_WAIT).await?;
        self.long_wait = true;
        Ok(())
    }

    pub fn usable(&mut self) -> bool {
        Instant::now() < self.usable_until() && self.conn.check_idle().is_ok()
    }

    pub fn usable_until(&self) -> Instant {
        self.waiting_since + if self.long_wait { LONG_WAIT } else { SHORT_WAIT }
    }

    pub fn idle(&self) -> Duration {
        self.waiting_since.elapsed()
    }

    pub fn long_wait(&self) -> bool {
        self.long_wait
    }

    pub fn take(&mut self) {
        self.taken_at = self.traffic.bytes();
    }

    fn used(&self) -> crate::control::TrafficSnapshot {
        let mut snapshot = self.traffic.snapshot();
        snapshot.verifier_sent_bytes -= self.taken_at.0.min(snapshot.verifier_sent_bytes);
        snapshot.verifier_received_bytes -= self.taken_at.1.min(snapshot.verifier_received_bytes);
        snapshot
    }
}

pub enum Source {
    None,
    Ready(Link),
    Dialing(tokio::task::JoinHandle<Result<Link>>),
}

impl Source {
    async fn resolve(self) -> Option<Link> {
        match self {
            Source::None => None,
            Source::Ready(link) => Some(link),
            Source::Dialing(dial) => dial.await.ok().and_then(Result::ok),
        }
    }
}

pub struct Failed {
    pub error: WebError,
    pub presented: bool,
    pub link: Option<Link>,
}

impl From<WebError> for Failed {
    fn from(error: WebError) -> Self {
        Self {
            error,
            presented: false,
            link: None,
        }
    }
}

pub async fn finish(
    hop: &Hop,
    token: &str,
    source: Source,
    trace: &Trace,
    presenting: impl Future<Output = Result<()>>,
) -> Result<(WebSummary, Option<Link>), Failed> {
    if !valid_token(token) {
        return Err(WebError::fetch(anyhow::anyhow!("verifier token must be 64 lowercase hex characters")).into());
    }
    let request = &hop.request;
    hop.step(Step::Connecting);
    let (server, link) = tokio::join!(connect_target(hop, trace), source.resolve());
    hop.detail(format_args!(
        "target {} at {} ms, verifier connection {}",
        if server.is_ok() { "connected" } else { "failed" },
        hop.ms(),
        if link.is_some() { "in hand" } else { "to dial" }
    ));
    let server = match server {
        Ok(server) => server,
        Err(error) => {
            return Err(Failed {
                error,
                presented: false,
                link,
            });
        }
    };
    let (server, target) = crate::control::metered(server);
    let host = webpolicy::url_host(&request.url);
    let sealing = Sealing::default();
    let session = async {
        let mut link = match link.and_then(|mut link| link.usable().then_some(link)) {
            Some(link) => link,
            None => {
                hop.step(Step::Dialing);
                let mut link = dial_for_token(hop, trace).await.map_err(|e| (e, false))?;
                link.take();
                link
            }
        };
        hop.step(Step::Presenting);
        presenting.await.map_err(|e| (e, false))?;
        link.conn.present(token).await.map_err(|e| (e, true))?;
        hop.step(Step::InSession);
        hop.detail(format_args!("token presented at {} ms", hop.ms()));
        let (outcome, keep) = trace
            .measure(Phase::RelaySession, web_session_on(&mut link.conn, server, &hop.raw, host, request.hop, &request.url, &sealing, trace))
            .await
            .map_err(|e| (e, true))?;
        Ok::<_, (anyhow::Error, bool)>((outcome, keep, link))
    };
    let (outcome, keep, mut link) = match tokio::time::timeout_at(hop.deadline, session).await {
        Ok(Ok(done)) => done,
        Ok(Err((error, presented))) => {
            hop.detail(format_args!("session failed at {} ms (presented {presented}): {}", hop.ms(), loggable_cause(&error)));
            return Err(Failed {
                error: WebError::session(error),
                presented,
                link: None,
            });
        }
        Err(_) => {
            hop.detail(format_args!("session timed out at {} ms", hop.ms()));
            return Err(Failed {
                error: WebError::fetch(sealing.timed_out()),
                presented: true,
                link: None,
            });
        }
    };
    hop.detail(format_args!("session done at {} ms (keep {keep})", hop.ms()));
    let (target_sent_bytes, target_received_bytes) = target.bytes();
    let summary = WebSummary {
        verifier_transport: link.used(),
        status: "proof_sent",
        hop: outcome.hop,
        url: outcome.url,
        status_code: outcome.status_code,
        is_final: outcome.is_final,
        next_url: outcome.next_url,
        target_sent_bytes,
        target_received_bytes,
        duration_ms: hop.started.elapsed().as_millis(),
        diagnostics: None,
    };
    let kept = keep.then(|| {
        link.waiting_since = Instant::now();
        link.long_wait = true;
        link
    });
    Ok((summary, kept))
}

const CONNECT_ATTEMPTS: [Duration; 3] = if cfg!(test) {
    [Duration::from_secs(1), Duration::from_secs(1), Duration::from_secs(1)]
} else {
    [Duration::from_secs(5), Duration::from_secs(10), Duration::from_secs(10)]
};

async fn connect_target(hop: &Hop, trace: &Trace) -> Result<TcpStream, WebError> {
    let request = &hop.request;
    let class = if request.proxy.is_some() { "proxy_failed" } else { "connect_failed" };
    trace
        .measure(Phase::XTcpConnect, async {
            for (attempt, limit) in CONNECT_ATTEMPTS.into_iter().enumerate() {
                let until = (tokio::time::Instant::now() + limit).min(hop.deadline);
                let connect = async {
                    if request.proxy_hostname {
                        let proxy = request.proxy.as_ref().expect("validated gateway");
                        dial::hostname(webpolicy::url_host(&request.url), request.port, Some(proxy)).await
                    } else {
                        dial::target(hop.ip, request.port, request.proxy.as_ref()).await
                    }
                };
                match tokio::time::timeout_at(until, connect).await {
                    Ok(Ok(server)) => return Ok(server),
                    Ok(Err(dial::Error::Connect(error))) => {
                        return Err(WebError { class: "connect_failed", error });
                    }
                    Ok(Err(dial::Error::Proxy(error))) => {
                        return Err(WebError { class: "proxy_failed", error });
                    }
                    Err(_) if tokio::time::Instant::now() >= hop.deadline => break,
                    Err(_) => hop.detail(format_args!("target connection attempt {} had no answer in {} ms", attempt + 1, limit.as_millis())),
                }
            }
            Err(WebError {
                class,
                error: anyhow::anyhow!("target connection timed out"),
            })
        })
        .await
}

async fn dial_for_token(hop: &Hop, trace: &Trace) -> Result<Link> {
    let mut pause = Duration::from_millis(50);
    let mut tries = 1;
    loop {
        let started = Instant::now();
        match Link::dial(&hop.verifier(), Some(trace)).await {
            Ok(link) => {
                hop.detail(format_args!("dialed for the token (try {tries}) at {} ms", hop.ms()));
                return Ok(link);
            }
            Err(e) if tries >= DIAL_TRIES || started.elapsed() > FAST_FAILURE || tokio::time::Instant::now() + pause >= hop.deadline => {
                hop.detail(format_args!("dial for the token failed (try {tries}) at {} ms: {}", hop.ms(), loggable_cause(&e)));
                return Err(e);
            }
            Err(e) => {
                hop.detail(format_args!("dial for the token failed fast (try {tries}): {}", loggable_cause(&e)));
                tokio::time::sleep(pause).await;
                pause *= 3;
                tries += 1;
            }
        }
    }
}

const DIAL_TRIES: u32 = 3;
const FAST_FAILURE: Duration = Duration::from_secs(1);

pub enum RelayWeb {
    Hop(WebSummary),
    Aborted(Aborted),
}

#[derive(Serialize)]
pub struct Aborted {
    #[serde(flatten)]
    pub verifier_transport: crate::control::TrafficSnapshot,
    pub status: &'static str,
    pub duration_ms: u128,
    pub diagnostics: Option<Snapshot>,
}

async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(input: &mut R, max: usize) -> Result<Option<Vec<u8>>> {
    use tokio::io::AsyncBufReadExt;
    let mut line = Vec::new();
    let read = (&mut *input).take(max as u64 + 1).read_until(b'\n', &mut line).await?;
    if read == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.len() > max {
        bail!("input line is too long");
    }
    Ok(Some(line))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenLine {
    token: String,
}

pub async fn relay_web<R: tokio::io::AsyncBufRead + Unpin>(input: &mut R) -> Result<RelayWeb, WebError> {
    let diagnostics = Run::new();
    let trace = diagnostics.trace();
    let line = read_line(input, 1 << 20)
        .await
        .context("reading relay-web input")
        .map_err(WebError::fetch)?
        .unwrap_or_default();
    let request: WebRequest = serde_json::from_slice(&line).context("invalid relay-web input").map_err(WebError::fetch)?;
    if request.predial == request.token.is_some() {
        return Err(WebError::fetch(anyhow::anyhow!("relay-web takes a token, or pre-dials without one")));
    }
    let hop = Hop::prepare(request)?;
    let (token, source) = match hop.token() {
        Some(token) => (token.to_owned(), Source::None),
        None => {
            let verifier = hop.verifier();
            let dial_trace = trace.clone();
            let dial = tokio::spawn(async move { Link::dial(&verifier, Some(&dial_trace)).await });
            let next = async {
                read_line(input, 1 << 10)
                    .await
                    .ok()
                    .flatten()
                    .map(|line| serde_json::from_slice::<TokenLine>(&line).map(|line| line.token).unwrap_or_default())
            };
            match wait_for_token(&hop, Source::Dialing(dial), next, &trace).await {
                Waited::Token(token, source) => (token, source),
                Waited::Ended(link) => {
                    let verifier_transport = link.map(|link| link.used()).unwrap_or_else(|| crate::control::Traffic::default().snapshot());
                    return Ok(RelayWeb::Aborted(Aborted {
                        verifier_transport,
                        status: "predial_aborted",
                        duration_ms: hop.started.elapsed().as_millis(),
                        diagnostics: Some(diagnostics.success()),
                    }));
                }
                Waited::TimedOut(_) => {
                    return Err(WebError::fetch(anyhow::anyhow!("no token before the hop deadline")));
                }
                Waited::Invalid(_) => {
                    return Err(WebError::fetch(anyhow::anyhow!("invalid pre-dial token line")));
                }
            }
        }
    };
    let (mut summary, _) = finish(&hop, &token, source, &trace, async { Ok(()) }).await.map_err(|failed| failed.error)?;
    summary.diagnostics = Some(diagnostics.success());
    Ok(RelayWeb::Hop(summary))
}

#[cfg(test)]
pub async fn run_web(input: &[u8]) -> Result<WebSummary, WebError> {
    match relay_web(&mut &input[..]).await? {
        RelayWeb::Hop(summary) => Ok(summary),
        RelayWeb::Aborted(_) => Err(WebError::fetch(anyhow::anyhow!("pre-dial aborted"))),
    }
}

pub enum Waited {
    Token(String, Source),
    Ended(Option<Link>),
    TimedOut(Option<Link>),
    Invalid(Option<Link>),
}

pub async fn wait_for_token(hop: &Hop, source: Source, next: impl Future<Output = Option<String>>, trace: &Trace) -> Waited {
    let (mut link, mut dialing) = match source {
        Source::None => (None, None),
        Source::Ready(link) => (Some(link), None),
        Source::Dialing(dial) => (None, Some(dial)),
    };
    let waiting = trace.span(Phase::PredialWait);
    tokio::pin!(next);
    let ended = loop {
        let ping_at = link
            .as_ref()
            .filter(|link| !link.long_wait())
            .map(|link| tokio::time::Instant::now() + KEEPALIVE_AFTER.saturating_sub(link.idle()));
        let expires_at = link.as_ref().map(|link| tokio::time::Instant::from_std(link.usable_until()));
        tokio::select! {
            token = &mut next => {
                let Some(token) = token else { break Outcome::Cancelled };
                if !valid_token(&token) {
                    break Outcome::Error;
                }
                waiting.finish(Outcome::Success);
                let source = match (link, dialing) {
                    (Some(link), _) => Source::Ready(link),
                    (None, Some(dial)) => Source::Dialing(dial),
                    (None, None) => Source::None,
                };
                return Waited::Token(token, source);
            }
            dialed = async { dialing.as_mut().expect("guarded").await }, if dialing.is_some() => {
                dialing = None;
                link = dialed.ok().and_then(Result::ok);
                hop.detail(format_args!("dial while waiting {} at {} ms", if link.is_some() { "done" } else { "failed" }, hop.ms()));
            }
            _ = tokio::time::sleep_until(ping_at.unwrap_or(hop.deadline)), if ping_at.is_some() => {
                if let Some(mut pinged) = link.take() && pinged.ping().await.is_ok() {
                    link = Some(pinged);
                }
                hop.detail(format_args!("ping while waiting {} at {} ms", if link.is_some() { "answered" } else { "failed" }, hop.ms()));
            }
            _ = tokio::time::sleep_until(expires_at.unwrap_or(hop.deadline)), if expires_at.is_some() => {
                link = None;
                hop.detail(format_args!("closed its connection, whose wait was nearly over, at {} ms", hop.ms()));
            }
            _ = tokio::time::sleep_until(hop.deadline) => break Outcome::Error,
        }
    };
    if let Some(dial) = dialing {
        dial.abort();
    }
    let timed_out = tokio::time::Instant::now() >= hop.deadline;
    waiting.finish(ended);
    match ended {
        Outcome::Cancelled => Waited::Ended(link),
        _ if timed_out => Waited::TimedOut(link),
        _ => Waited::Invalid(link),
    }
}

pub const KEEPALIVE_AFTER: Duration = if cfg!(test) { Duration::from_millis(300) } else { Duration::from_secs(5) };

fn secrets(raw: &[u8], mode: Mode<'_>) -> Result<(Vec<Range<usize>>, Zeroizing<Vec<u8>>)> {
    let head_end = find(raw, b"\r\n\r\n").context("request has no header terminator")?;
    let hidden = match mode {
        Mode::X => xpolicy::secret_spans(raw, head_end)?,
        Mode::Reddit => redditpolicy::secret_spans(raw, head_end)?,
        Mode::Web { .. } => Vec::new(),
    };
    let hidden = hidden.into_iter().filter(|range| !range.is_empty()).collect::<Vec<_>>();
    let secret: Vec<u8> = hidden.iter().flat_map(|range| raw[range.clone()].to_vec()).collect();
    Ok((hidden, Zeroizing::new(secret)))
}

enum Event {
    Frame(u8, Vec<u8>),
    Server(Vec<u8>),
    ServerEof,
    Failed(anyhow::Error),
}

pub struct RelayConn<V> {
    reader: FrameReader<ReadHalf<V>>,
    writer: WriteHalf<V>,
}

impl<V: AsyncRead + AsyncWrite + Unpin> RelayConn<V> {
    pub fn new(verifier: V) -> Self {
        let (reader, writer) = tokio::io::split(verifier);
        Self {
            reader: FrameReader::new(reader),
            writer,
        }
    }

    pub async fn present(&mut self, token: &str) -> Result<()> {
        self.writer.write_all(format!("{token}\n").as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    pub async fn ping(&mut self, within: Duration) -> Result<()> {
        wire::send(&mut self.writer, wire::PING, &[]).await?;
        match tokio::time::timeout(within, self.reader.recv()).await {
            Ok(Ok((wire::PONG, _))) => Ok(()),
            Ok(Ok((kind, _))) => bail!("verifier sent frame {kind} to a connection without a session"),
            Ok(Err(e)) => Err(e.context("verifier connection ended")),
            Err(_) => bail!("verifier did not answer a ping"),
        }
    }

    pub fn check_idle(&mut self) -> Result<()> {
        use futures::FutureExt;
        match self.reader.recv().now_or_never() {
            None => Ok(()),
            Some(Ok((kind, _))) => bail!("verifier sent frame {kind} to a connection without a session"),
            Some(Err(e)) => Err(e.context("verifier connection ended")),
        }
    }
}

#[cfg(test)]
pub async fn session<V, X>(verifier: V, server: X, raw: &[u8], host: &str) -> Result<Vec<u8>>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    session_observed(verifier, server, raw, host, &Trace::new()).await
}

#[cfg(test)]
pub(crate) async fn session_observed<V, X>(verifier: V, server: X, raw: &[u8], host: &str, trace: &Trace) -> Result<Vec<u8>>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mode = if redditpolicy::valid_host(host) { Mode::Reddit } else { Mode::X };
    exchange(&mut RelayConn::new(verifier), server, raw, host, mode, &Sealing::default(), trace)
        .await
        .map(|(response, ..)| response)
}

#[cfg(test)]
pub(crate) async fn web_session<V, X>(verifier: V, server: X, raw: &[u8], host: &str, hop: u32, url: &str, trace: &Trace) -> Result<HopOutcome>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    web_session_on(&mut RelayConn::new(verifier), server, raw, host, hop, url, &Sealing::default(), trace)
        .await
        .map(|(outcome, _)| outcome)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn web_session_on<V, X>(
    conn: &mut RelayConn<V>,
    server: X,
    raw: &[u8],
    host: &str,
    hop: u32,
    url: &str,
    sealing: &Sealing,
    trace: &Trace,
) -> Result<(HopOutcome, bool)>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_, outcome, keep) = exchange(conn, server, raw, host, Mode::Web { hop, url }, sealing, trace).await?;
    Ok((outcome.context("verifier finished without reporting the hop")?, keep))
}

#[derive(Clone, Copy)]
enum Mode<'a> {
    X,
    Reddit,
    Web { hop: u32, url: &'a str },
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HopOutcome {
    pub hop: u32,
    pub url: String,
    pub status_code: u16,
    #[serde(rename = "final")]
    pub is_final: bool,
    pub next_url: Option<String>,
}

pub(crate) fn hello(bits: usize, request_bytes: usize) -> Vec<u8> {
    if bits == 0 {
        format!("{{\"version\":{VERSION},\"transfers\":0,\"transport\":{TRANSPORT}}}").into_bytes()
    } else {
        format!("{{\"version\":{VERSION},\"transfers\":{bits},\"transport\":{TRANSPORT},\"request_bytes\":{request_bytes}}}").into_bytes()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Done {
    status: String,
    #[serde(default)]
    keep: bool,
}

struct ReceivedBlocks(Vec<DualBlock>);

impl Drop for ReceivedBlocks {
    fn drop(&mut self) {
        for (a, b) in &mut self.0 {
            a.zeroize();
            b.zeroize();
        }
    }
}

async fn exchange<V, X>(conn: &mut RelayConn<V>, server: X, raw: &[u8], host: &str, mode: Mode<'_>, sealing: &Sealing, trace: &Trace) -> Result<(Vec<u8>, Option<HopOutcome>, bool)>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_exchange(conn, server, raw, host, mode, sealing, trace).await.map_err(|e| sealing.ended(e))
}

async fn run_exchange<V, X>(conn: &mut RelayConn<V>, server: X, raw: &[u8], host: &str, mode: Mode<'_>, sealing: &Sealing, trace: &Trace) -> Result<(Vec<u8>, Option<HopOutcome>, bool)>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let web = matches!(mode, Mode::Web { .. });
    let recv_limit = match mode {
        Mode::Reddit => redditpolicy::MAX_RECV,
        _ => MAX_RECV,
    };
    let mut authorization = Some(trace.span(Phase::RelayAuthorization));
    let mut tls_ready = Some(trace.span(Phase::XTlsReady));
    let mut ot_ready = Some(trace.span(Phase::OtReady));
    let (hidden, secret) = if web { (Vec::new(), Zeroizing::new(Vec::new())) } else { secrets(raw, mode)? };
    let bits = tag::hidden_bits(raw.len(), &hidden)?;
    let mut public = raw.to_vec();
    hidden.iter().for_each(|range| public[range.clone()].fill(0));

    let byte_zk_needed = if bits > 0 { byte_zk::zk_rcot_count(secret.len())? } else { 0 };
    let forward_budget = bits + byte_zk_needed;
    let reverse_budget = if bits > 0 { sealing_zk::rcot_budget(public.len()) } else { 0 };

    let RelayConn {
        reader: from_verifier,
        writer: to_verifier,
    } = conn;
    let (mut from_server, mut to_server) = tokio::io::split(server);
    let (events, mut inbox) = mpsc::channel(16);
    let server_reader = tokio::spawn(async move {
        let mut chunk = vec![0u8; CHUNK];
        loop {
            let event = match from_server.read(&mut chunk).await {
                Ok(0) | Err(_) => Event::ServerEof,
                Ok(n) => Event::Server(chunk[..n].to_vec()),
            };
            let stop = matches!(event, Event::ServerEof);
            if events.send(event).await.is_err() || stop {
                break;
            }
        }
    });
    let _readers = Abort(vec![server_reader.abort_handle()]);

    wire::send(to_verifier, wire::HELLO, &hello(bits, public.len())).await?;
    let mut forward_ot = None;
    let mut reverse_ot = None;
    let mut received: Option<ReceivedBlocks> = None;
    if bits > 0 {
        let (state, (kind, setup)) = FerretReceiverChannel::start(forward_budget, FORWARD_WIRE)?;
        wire::send(to_verifier, kind, &setup).await?;
        forward_ot = Some(state);
        reverse_ot = Some(FerretSenderChannel::new(reverse_budget, REVERSE_WIRE));
    } else {
        send_request(to_verifier, &public, &hidden, &[], None).await?;
        ot_ready.take().expect("OT readiness is pending").finish(Outcome::Success);
        received = Some(ReceivedBlocks(Vec::new()));
    }

    let mut handshake = Handshake {
        quiet: web,
        ..Handshake::default()
    };
    let mut server_hs_buf = Vec::new();
    let mut pending_sealing_zk: Option<SealingZkProof> = None;
    let mut record_sent = false;
    let mut sealed: Option<Vec<u8>> = None;
    let mut checked = false;
    let mut response = Vec::new();
    let mut response_last_byte = None;
    let mut outcome: Option<HopOutcome> = None;
    let mut server_open = true;
    loop {
        let event = tokio::select! {
            frame = from_verifier.recv() => match frame {
                Ok((kind, payload)) => Event::Frame(kind, payload),
                Err(e) => Event::Failed(e.context("verifier connection ended")),
            },
            server = inbox.recv(), if server_open => match server {
                Some(event) => event,
                None => {
                    server_open = false;
                    continue;
                }
            },
        };
        match event {
            Event::Failed(e) => {
                if record_sent && !checked {
                    return Err(e.context(format!("{UNOPENED}: the verifier connection ended first")));
                }
                return Err(e);
            }
            Event::Server(bytes) => {
                if !web && handshake.tracker.sh_hash().is_none() {
                    server_hs_buf.extend_from_slice(&bytes);
                    while handshake.tracker.sh_hash().is_none() {
                        let Some((outer, rec)) = record::take(&mut server_hs_buf)? else {
                            break;
                        };
                        if outer == record::HANDSHAKE {
                            handshake.tracker.on_server_plaintext(&rec[5..])?;
                        }
                    }
                    if handshake.tracker.sh_hash().is_some() {
                        server_hs_buf.clear();
                    }
                }
                if web && record_sent && !bytes.is_empty() && response_last_byte.is_none() {
                    trace.milestone(Phase::ResponseFirstByte);
                    response_last_byte = Some(Instant::now());
                }
                let sent = wire::send(to_verifier, wire::FROM_SERVER, &bytes).await;
                if !record_sent {
                    sent?;
                }
            }
            Event::ServerEof => {
                let sent = wire::send(to_verifier, wire::SERVER_EOF, &[]).await;
                if !record_sent {
                    sent?;
                }
            }
            Event::Frame(wire::CO_CHOOSE, payload) => {
                for (kind, frame) in forward_ot.as_mut().context("unexpected base-OT choice")?.on_choose(&payload)? {
                    wire::send(to_verifier, kind, &frame).await?;
                }
            }
            Event::Frame(wire::KOS_CHI, payload) => {
                for (kind, frame) in forward_ot.as_mut().context("unexpected KOS challenge")?.on_kos_chi(&payload)? {
                    wire::send(to_verifier, kind, &frame).await?;
                }
            }
            Event::Frame(wire::FERRET_SEND_EXTEND, payload) => {
                let (kind, chk) = forward_ot.as_mut().context("unexpected Ferret extend")?.on_ferret_send_extend(&payload)?;
                wire::send(to_verifier, kind, &chk).await?;
            }
            Event::Frame(wire::FERRET_SEND_CHECK, payload) => {
                let ot = forward_ot.as_mut().context("unexpected Ferret check")?;
                if let Some((kind, more)) = ot.on_ferret_send_check(&payload)? {
                    wire::send(to_verifier, kind, &more).await?;
                } else {
                    let (mut rot_choices, mut rot_macs) = ot.take_rcot(bits)?;
                    let (mut zk_choices, mut zk_macs) = ot.take_rcot(byte_zk_needed)?;
                    let corr = tag::corrections(&secret, &rot_choices)?;
                    let byte_proof = byte_zk::prove(&secret, &rot_macs, &zk_choices, &zk_macs)?;
                    let dual = derive_dual_rot_receiver(&rot_macs);
                    rot_choices.zeroize();
                    zk_choices.zeroize();
                    for b in &mut rot_macs {
                        let mut r = b.to_bytes();
                        r.zeroize();
                        *b = mpz_core::Block::from(r);
                    }
                    for b in &mut zk_macs {
                        let mut r = b.to_bytes();
                        r.zeroize();
                        *b = mpz_core::Block::from(r);
                    }
                    if let Some(span) = ot_ready.take() {
                        span.finish(Outcome::Success);
                    }
                    let encoded_zk = wire::encode(&byte_proof)?;
                    send_request(to_verifier, &public, &hidden, &corr, Some(&encoded_zk)).await?;
                    received = Some(ReceivedBlocks(dual));
                }
            }
            Event::Frame(wire::REV_CO_SETUP, payload) => {
                let (kind, reply) = reverse_ot.as_mut().context("unexpected reverse OT setup")?.on_setup(&payload)?;
                wire::send(to_verifier, kind, &reply).await?;
            }
            Event::Frame(wire::REV_CO_PAYLOAD, payload) => {
                reverse_ot.as_mut().context("unexpected reverse OT payload")?.on_payload(&payload)?;
            }
            Event::Frame(wire::REV_KOS_EXTEND, payload) => {
                if let Some((kind, chi)) = reverse_ot.as_mut().context("unexpected reverse KOS extend")?.on_kos_extend(&payload)? {
                    wire::send(to_verifier, kind, &chi).await?;
                }
            }
            Event::Frame(wire::REV_KOS_CHECK, payload) => {
                reverse_ot.as_mut().context("unexpected reverse KOS check")?.on_kos_check(&payload)?;
            }
            Event::Frame(wire::REV_FERRET_INIT, payload) => {
                reverse_ot.as_mut().context("unexpected reverse Ferret init")?.on_ferret_init(&payload)?;
            }
            Event::Frame(wire::REV_FERRET_RECV_EXTEND, payload) => {
                let (kind, ext) = reverse_ot.as_mut().context("unexpected reverse Ferret extend")?.on_ferret_recv_extend(&payload)?;
                wire::send(to_verifier, kind, &ext).await?;
            }
            Event::Frame(wire::REV_FERRET_RECV_CHECK, payload) => {
                let (kind, chk) = reverse_ot.as_mut().context("unexpected reverse Ferret check")?.on_ferret_recv_check(&payload)?;
                wire::send(to_verifier, kind, &chk).await?;
            }
            Event::Frame(wire::TO_SERVER, payload) => {
                if record_sent {
                    bail!("verifier tried to send more than its handshake");
                }
                to_server.write_all(&handshake.admit(&payload, host)?).await?;
                if handshake.finished
                    && let Some(span) = tls_ready.take()
                {
                    span.finish(Outcome::Success);
                }
            }
            Event::Frame(wire::SEALING_ZK, payload) => {
                if bits == 0 || pending_sealing_zk.is_some() || record_sent {
                    bail!("unexpected sealing ZK frame");
                }
                let decoded: SealingZkProof = wire::decode(&payload).map_err(|e| anyhow::anyhow!("{MISUSE}: malformed sealing ZK proof: {e}"))?;
                pending_sealing_zk = Some(decoded);
            }
            Event::Frame(wire::MATERIAL, payload) => {
                if !handshake.finished {
                    bail!("verifier sent request material before finishing its handshake");
                }
                let blocks = received.take().context("verifier sent request material twice or before the request")?;
                let material = parse_material(&payload, public.len(), bits)?;
                let (record, completed_tag, completed_tag_mac) = tag::node_record(&material, &hidden, &secret, &blocks.0)?;
                if bits > 0 {
                    let proof = pending_sealing_zk.take().ok_or_else(|| anyhow::anyhow!("{MISUSE}: verifier omitted VOLE-ZK sealing proof"))?;
                    let sh_hash = handshake.tracker.sh_hash().ok_or_else(|| anyhow::anyhow!("missing ServerHello transcript hash"))?;
                    let fin_rec = handshake.tracker.client_finished().ok_or_else(|| anyhow::anyhow!("missing ClientFinished record"))?;
                    let rev = reverse_ot.as_mut().context("missing reverse OT channel")?;
                    if !rev.ready() {
                        bail!("{MISUSE}: verifier sent material before completing VOLE-ZK OT");
                    }
                    let rev_delta = rev.delta();
                    let mut rev_keys = rev.take_rcot(reverse_budget)?;
                    let stmt = PublicStatement {
                        sh_transcript_hash: sh_hash,
                        client_finished_record: fin_rec,
                        public_request: &public,
                        hidden: &hidden,
                        c_pub: &material.ciphertext,
                    };
                    let v_out = sealing_zk::verify(&stmt, rev_delta, &rev_keys, proof).map_err(|e| anyhow::anyhow!("{MISUSE}: {e}"))?;
                    for b in &mut rev_keys {
                        let mut r = b.to_bytes();
                        r.zeroize();
                        *b = mpz_core::Block::from(r);
                    }
                    sealing_zk::verify_completed_tag(rev_delta, &v_out, &secret, &completed_tag, &completed_tag_mac)
                        .map_err(|e| anyhow::anyhow!("{MISUSE}: {e}"))?;
                }
                if let Some(span) = authorization.take() {
                    span.finish(Outcome::Success);
                }
                to_server.write_all(&record).await?;
                record_sent = true;
                sealing.sent();
                to_server.flush().await?;
                trace.milestone(Phase::RequestSent);
                sealed = Some(record);
            }
            Event::Frame(wire::PLAIN, payload) => {
                if web {
                    bail!("verifier sent page plaintext in a web session");
                }
                if !record_sent || response.len() + payload.len() > recv_limit {
                    bail!("verifier returned an unexpected or oversized response");
                }
                if response.is_empty() && !payload.is_empty() {
                    trace.milestone(Phase::ResponseFirstByte);
                }
                response.extend_from_slice(&payload);
                if !payload.is_empty() {
                    response_last_byte = Some(Instant::now());
                }
            }
            Event::Frame(wire::OPENING, mut payload) => {
                if !web
                    && xpolicy::response_complete_limit(&response, recv_limit)
                    && let Some(at) = response_last_byte.take()
                {
                    trace.milestone_at(Phase::ResponseComplete, at);
                }
                let record = sealed.take().context("verifier opened a record that was not sent")?;
                let opened = trace.measure_sync(Phase::OpeningCheck, || opened_as(&payload, &record, raw));
                record::wipe(&mut payload);
                opened?;
                checked = true;
                sealing.opened();
            }
            Event::Frame(wire::FAILED, payload) if web => {
                if record_sent && !checked {
                    bail!("{UNOPENED}: it ended the hop first ({})", Refused::parse(&payload).0);
                }
                return Err(Refused::parse(&payload).into());
            }
            Event::Frame(wire::OUTCOME, payload) if web => {
                let Mode::Web { hop, url } = mode else { unreachable!("web mode") };
                if !checked || outcome.is_some() {
                    bail!("verifier reported a hop before opening its request record, or twice");
                }
                let reported: HopOutcome = serde_json::from_slice(&payload).context("invalid hop outcome")?;
                if reported.hop != hop || reported.url != url {
                    bail!("outcome mismatch");
                }
                let next_ok = reported.next_url.as_deref().is_none_or(|next| webpolicy::canonical_url(next).ok().as_deref() == Some(next));
                if !(100..=999).contains(&reported.status_code) || reported.is_final != reported.next_url.is_none() || !next_ok {
                    bail!("verifier reported an invalid hop outcome");
                }
                trace.milestone(Phase::ResponseComplete);
                outcome = Some(reported);
            }
            Event::Frame(wire::DONE, payload) => {
                if !record_sent {
                    bail!("verifier finished before the request was sent");
                }
                if !checked {
                    bail!("{UNOPENED}: it finished the session without opening it");
                }
                if web && outcome.is_none() {
                    bail!("verifier finished without reporting the hop");
                }
                let keep = web && serde_json::from_slice::<Done>(&payload).is_ok_and(|done| done.status == "complete" && done.keep);
                return Ok((response, outcome, keep));
            }
            Event::Frame(kind, _) => bail!("unexpected relay frame {kind}"),
        }
    }
}

pub const MISUSE: &str = "verifier sealed a request this node did not authorize";
pub const UNOPENED: &str = "verifier did not open this node's request record";

#[derive(Default)]
pub(crate) struct Sealing(AtomicU8);

impl Sealing {
    const SENT: u8 = 1;
    const OPENED: u8 = 2;

    fn sent(&self) {
        self.0.store(Self::SENT, Ordering::SeqCst);
    }

    fn opened(&self) {
        self.0.store(Self::OPENED, Ordering::SeqCst);
    }

    pub(crate) fn ended(&self, error: anyhow::Error) -> anyhow::Error {
        let text = format!("{error:#}");
        if self.0.load(Ordering::SeqCst) != Self::SENT || text.contains(MISUSE) || text.contains(UNOPENED) {
            return error;
        }
        error.context(format!("{UNOPENED}: the session ended first"))
    }

    pub(crate) fn timed_out(&self) -> anyhow::Error {
        self.ended(anyhow::anyhow!("relay session timed out"))
    }
}

fn opened_as(opening: &[u8], record: &[u8], raw: &[u8]) -> Result<()> {
    let (Some(key), Some(iv), Some(seq)) = (opening.get(..16), opening.get(16..28), opening.get(28..36)) else {
        bail!("{MISUSE}: malformed record opening")
    };
    if opening.len() != 36 {
        bail!("{MISUSE}: malformed record opening");
    }
    let mut key_arr: [u8; 16] = key.try_into().expect("sixteen bytes");
    let mut iv_arr: [u8; 12] = iv.try_into().expect("twelve bytes");
    let keys_res = record::Keys::new(&key_arr, iv_arr, u64::from_be_bytes(seq.try_into().expect("eight bytes")));
    key_arr.zeroize();
    iv_arr.zeroize();
    let mut keys = keys_res?;
    match keys.open(record) {
        Ok((record::APPLICATION_DATA, mut sent)) => {
            let ok = sent == raw;
            sent.zeroize();
            if ok {
                Ok(())
            } else {
                bail!("{MISUSE}: the record it sealed was not this node's request")
            }
        }
        Ok(_) => bail!("{MISUSE}: the record it sealed was not this node's request"),
        Err(_) => bail!("{MISUSE}: its key does not open the request record"),
    }
}

struct Abort(Vec<tokio::task::AbortHandle>);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.iter().for_each(tokio::task::AbortHandle::abort);
    }
}

async fn send_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    public: &[u8],
    hidden: &[Range<usize>],
    corrections: &[bool],
    byte_zk: Option<&[u8]>,
) -> Result<()> {
    let zk_extra = byte_zk.map_or(0, |b| 4 + b.len());
    let mut payload = Vec::with_capacity(public.len() + 64 + corrections.len().div_ceil(8) + zk_extra);
    payload.extend_from_slice(&(public.len() as u32).to_be_bytes());
    payload.extend_from_slice(public);
    payload.extend_from_slice(&(hidden.len() as u16).to_be_bytes());
    for range in hidden {
        payload.extend_from_slice(&(range.start as u32).to_be_bytes());
        payload.extend_from_slice(&(range.end as u32).to_be_bytes());
    }
    let mut packed = vec![0u8; corrections.len().div_ceil(8)];
    for (k, _) in corrections.iter().enumerate().filter(|(_, bit)| **bit) {
        packed[k / 8] |= 0x80 >> (k % 8);
    }
    payload.extend_from_slice(&packed);
    if let Some(zk_bytes) = byte_zk {
        payload.extend_from_slice(&(zk_bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(zk_bytes);
    }
    wire::send(writer, wire::REQUEST, &payload).await
}

fn parse_material(payload: &[u8], request_len: usize, bits: usize) -> Result<tag::Material> {
    let len = payload
        .get(..4)
        .map(|b| u32::from_be_bytes(b.try_into().expect("four bytes")) as usize)
        .context("truncated request material")?;
    if bits == 0 {
        if len != request_len + 1 || payload.len() != 4 + len + 16 {
            bail!("verifier material does not match the request");
        }
        let ciphertext = payload[4..4 + len].to_vec();
        let tag_share = payload[4 + len..4 + len + 16].try_into().expect("sixteen bytes");
        return Ok(tag::Material {
            ciphertext,
            masked: Vec::new(),
            tag_share,
            masked_mac: Vec::new(),
            tag_mac_share: [0u8; 16],
        });
    }
    if len != request_len + 1 || payload.len() != 4 + len + 32 + 32 * bits {
        bail!("verifier material does not match the request");
    }
    let ciphertext = payload[4..4 + len].to_vec();
    let tag_share = payload[4 + len..4 + len + 16].try_into().expect("sixteen bytes");
    let tag_mac_share = payload[4 + len + 16..4 + len + 32].try_into().expect("sixteen bytes");
    let masked_end = 4 + len + 32 + 16 * bits;
    let masked = payload[4 + len + 32..masked_end]
        .chunks_exact(16)
        .map(|block| block.try_into().expect("sixteen bytes"))
        .collect();
    let masked_mac = payload[masked_end..]
        .chunks_exact(16)
        .map(|block| block.try_into().expect("sixteen bytes"))
        .collect();
    Ok(tag::Material {
        ciphertext,
        masked,
        tag_share,
        masked_mac,
        tag_mac_share,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn hello_record(name: &str) -> Vec<u8> {
        let config = crate::relay::verifier::tls_config(rustls::RootCertStore::empty()).unwrap();
        let mut conn = rustls::ClientConnection::new(config, rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap()).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }
    const CCS: [u8; 6] = [20, 3, 3, 0, 1, 1];
    fn protected(len: usize) -> Vec<u8> {
        [&[23, 3, 3, (len >> 8) as u8, len as u8][..], &vec![7; len]].concat()
    }

    #[test]
    fn only_a_strict_tls13_client_handshake_for_the_host_is_forwarded() {
        let hello = hello_record("x.com");
        assert!(validate_client_hello(&hello[5..], b"x.com"));
        let mut ok = Handshake::default();
        let flight = [&hello[..], &CCS, &protected(53)].concat();
        let (a, b) = flight.split_at(hello.len() - 3);
        let mut forwarded = ok.admit(a, "x.com").unwrap();
        assert!(forwarded.is_empty());
        forwarded.extend(ok.admit(b, "x.com").unwrap());
        assert_eq!(forwarded, flight);
        assert!(ok.finished);

        let refuses = |records: &[&[u8]]| {
            let mut state = Handshake::default();
            records.iter().any(|record| state.admit(record, "x.com").is_err())
        };
        assert!(refuses(&[&hello_record("other.example")]));
        let mut longer = hello.clone();
        longer.push(0);
        longer[4] += 1;
        assert!(refuses(&[&longer]));
        assert!(refuses(&[&protected(53)]));
        assert!(refuses(&[&hello, &CCS, &protected(53), &protected(53)]));
        assert!(refuses(&[&hello, &protected(52)]));
        assert!(refuses(&[&hello, &protected(54)]));
        assert!(refuses(&[&hello, &protected(200)]));
        assert!(refuses(&[&hello, &hello, &hello]));
        assert!(refuses(&[&hello, &CCS, &CCS]));
        assert!(refuses(&[&hello, &protected(53), &hello]));
        assert!(!refuses(&[&hello, &CCS, &hello, &protected(53)]));
        assert!(refuses(&[&hello, &[21, 3, 3, 0, 2, 1, 0]]));

        let inject_ext = |ext_type: [u8; 2], ext_body: &[u8]| -> Vec<u8> {
            let mut msg = hello[5..].to_vec();
            let add = 4 + ext_body.len();
            let total_len = (((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | (msg[3] as usize)) + add;
            msg[1] = (total_len >> 16) as u8;
            msg[2] = (total_len >> 8) as u8;
            msg[3] = total_len as u8;
            let sid_len = msg[38] as usize;
            let cs_pos = 39 + sid_len;
            let cs_len = u16::from_be_bytes([msg[cs_pos], msg[cs_pos + 1]]) as usize;
            let comp_pos = cs_pos + 2 + cs_len;
            let comp_len = msg[comp_pos] as usize;
            let ext_len_pos = comp_pos + 1 + comp_len;
            let ext_len = u16::from_be_bytes([msg[ext_len_pos], msg[ext_len_pos + 1]]) as usize + add;
            msg[ext_len_pos] = (ext_len >> 8) as u8;
            msg[ext_len_pos + 1] = ext_len as u8;
            msg.extend_from_slice(&ext_type);
            msg.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
            msg.extend_from_slice(ext_body);
            msg
        };
        assert!(!validate_client_hello(&inject_ext([0x00, 0x2a], &[]), b"x.com"));
        assert!(!validate_client_hello(&inject_ext([0x00, 0x29], &[0; 4]), b"x.com"));
    }

    #[test]
    fn public_address_blocks_special_purpose_ipv4_and_ipv6_ranges() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::1",
            "2001:db8::1",
            "100::1",
            "2001::1",
        ] {
            assert!(!public_address(blocked.parse().unwrap()), "{blocked} was allowed");
        }
        for allowed in ["93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"] {
            assert!(public_address(allowed.parse().unwrap()), "{allowed} was blocked");
        }
    }

    #[test]
    fn only_a_session_that_ends_between_the_record_and_its_opening_is_unopened() {
        let ended = |sealing: &Sealing, error: &str| format!("{:#}", sealing.ended(anyhow::anyhow!("{error}")));
        let sealing = Sealing::default();
        assert_eq!(ended(&sealing, "verifier sent frame 9"), "verifier sent frame 9");
        assert_eq!(format!("{:#}", sealing.timed_out()), "relay session timed out");
        sealing.sent();
        assert_eq!(ended(&sealing, "verifier sent frame 9"), format!("{UNOPENED}: the session ended first: verifier sent frame 9"));
        assert!(format!("{:#}", sealing.timed_out()).starts_with(UNOPENED));
        let misuse = format!("{MISUSE}: its key does not open the request record");
        assert_eq!(ended(&sealing, &misuse), misuse);
        sealing.opened();
        assert_eq!(ended(&sealing, "verifier sent frame 9"), "verifier sent frame 9");
    }
}
