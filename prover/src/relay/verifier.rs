use std::{
    collections::VecDeque,
    fmt, io,
    ops::Range,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use rustls::{ClientConfig, ClientConnection, ConnectionTrafficSecrets, RootCertStore, pki_types::ServerName};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use zeroize::Zeroize;

use super::{
    MAX_HIDDEN_BITS, MAX_REQUEST, TRANSPORT, VERSION,
    ot::{FORWARD_WIRE, FerretReceiverChannel, FerretSenderChannel, REVERSE_WIRE, derive_dual_rot_sender},
    record::{self, Keys},
    sealing_zk::{self, PublicStatement, TranscriptTracker},
    tag,
    wire::{self, CHUNK, FrameReader},
};
use crate::{
    body::{Sink, Stored},
    byte_zk::{self, ByteZkProof},
    ct::CtEnforcingVerifier,
    webpolicy::{Counts, FrameError, Framer, Response},
    xpolicy,
};

const MAX_HANDSHAKE: usize = 64 << 10;

#[derive(Debug)]
pub struct Outcome {
    pub sent: Vec<u8>,
    pub hidden: Vec<Range<usize>>,
    pub received: Vec<u8>,
}

#[derive(Clone)]
pub struct TlsInfo {
    pub alpn: Option<String>,
    pub cert_chain_sha256: [u8; 32],
    pub leaf_cert_sha256: [u8; 32],
}

#[cfg(test)]
pub struct WebOutcome {
    pub sent: Vec<u8>,
    pub response: Response,
    pub tls: TlsInfo,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    TlsFailed,
    RequestRejected,
    PageTooLarge,
    ResponseInvalid,
    ServerClosed,
    SessionTimeout,
    ProofRejected,
}

impl Failure {
    pub fn reason(self) -> &'static str {
        match self {
            Self::TlsFailed => "tls_failed",
            Self::RequestRejected => "request_rejected",
            Self::PageTooLarge => "page_too_large",
            Self::ResponseInvalid => "response_invalid",
            Self::ServerClosed => "server_closed",
            Self::SessionTimeout => "session_timeout",
            Self::ProofRejected => "proof_rejected",
        }
    }

    pub fn of(error: &anyhow::Error) -> Self {
        error.downcast_ref::<Self>().copied().unwrap_or(Self::ProofRejected)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for Failure {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimedOut(pub &'static str);

impl fmt::Display for TimedOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TimedOut {}

#[derive(Clone, Copy, Debug)]
pub struct Timing {
    pub ttfb: Duration,
    pub idle: Duration,
    pub floor_after: Duration,
    pub floor_window: Duration,
    pub floor_rate: u64,
}

impl Timing {
    pub const WEB: Self = Self {
        ttfb: Duration::from_secs(60),
        idle: Duration::from_secs(20),
        floor_after: Duration::from_secs(30),
        floor_window: Duration::from_secs(30),
        floor_rate: 64 << 10,
    };

    pub fn floor_bytes(&self) -> u64 {
        (u128::from(self.floor_rate) * self.floor_window.as_millis() / 1000) as u64
    }
}

pub struct HopClock {
    timing: Timing,
    deadline: Instant,
    sent: Option<Instant>,
    first: Option<Instant>,
    last: Option<Instant>,
    total: u64,
    samples: VecDeque<(Instant, u64)>,
    next_floor: Option<Instant>,
}

impl HopClock {
    pub fn new(timing: Timing, deadline: Instant) -> Self {
        Self {
            timing,
            deadline,
            sent: None,
            first: None,
            last: None,
            total: 0,
            samples: VecDeque::new(),
            next_floor: None,
        }
    }

    pub fn request_sent(&mut self, now: Instant) {
        self.sent.get_or_insert(now);
    }

    pub fn target(&mut self, now: Instant, bytes: usize) {
        self.total += bytes as u64;
        self.samples.push_back((now, self.total));
        if self.first.is_some() {
            self.last = Some(now);
        }
    }

    pub fn first_byte(&mut self, now: Instant) {
        if self.first.is_none() {
            self.first = Some(now);
            self.last = Some(now);
            self.next_floor = Some(now + self.timing.floor_after);
        }
    }

    pub fn wake(&self) -> Instant {
        let mut wake = self.deadline;
        if let (Some(sent), None) = (self.sent, self.first) {
            wake = wake.min(sent + self.timing.ttfb);
        }
        if let Some(last) = self.last {
            wake = wake.min(last + self.timing.idle);
        }
        if let Some(floor) = self.next_floor {
            wake = wake.min(floor);
        }
        wake
    }

    pub fn check(&mut self, now: Instant) -> Result<(), TimedOut> {
        if now >= self.deadline {
            return Err(TimedOut("hop_limit"));
        }
        if let (Some(sent), None) = (self.sent, self.first)
            && now >= sent + self.timing.ttfb
        {
            return Err(TimedOut("ttfb_timeout"));
        }
        if let Some(last) = self.last
            && now >= last + self.timing.idle
        {
            return Err(TimedOut("idle_timeout"));
        }
        if let Some(floor) = self.next_floor
            && now >= floor
        {
            let start = now.checked_sub(self.timing.floor_window).unwrap_or(now);
            while self.samples.len() > 1 && self.samples[1].0 <= start {
                self.samples.pop_front();
            }
            let before = self.samples.front().filter(|(at, _)| *at <= start).map_or(0, |(_, total)| *total);
            if self.total - before < self.timing.floor_bytes() {
                return Err(TimedOut("throughput_floor"));
            }
            self.next_floor = Some(now + Duration::from_secs(1));
        }
        Ok(())
    }
}

trait Reader {
    const PLAIN: bool;
    const HIDDEN: bool;
    fn push(&mut self, data: &[u8]) -> Result<bool>;
    fn flush(&mut self) -> impl Future<Output = Result<()>> + Send;
    fn close_notify(&mut self) -> Result<()>;
    fn complete(&self) -> bool;
    fn tag(error: anyhow::Error, failure: Failure) -> anyhow::Error;
}

struct XReader(Vec<u8>, usize);

impl Reader for XReader {
    const PLAIN: bool = true;
    const HIDDEN: bool = true;
    fn push(&mut self, data: &[u8]) -> Result<bool> {
        if self.0.len() + data.len() > self.1 {
            bail!("response exceeds {} bytes", self.1);
        }
        self.0.extend_from_slice(data);
        Ok(xpolicy::response_complete_limit(&self.0, self.1))
    }
    async fn flush(&mut self) -> Result<()> {
        Ok(())
    }
    fn close_notify(&mut self) -> Result<()> {
        bail!("server closed before the response was complete")
    }
    fn complete(&self) -> bool {
        xpolicy::response_complete_limit(&self.0, self.1)
    }
    fn tag(error: anyhow::Error, _: Failure) -> anyhow::Error {
        error
    }
}

pub struct WebReader {
    framer: Framer,
    path: PathBuf,
    sink: Option<Sink>,
}

impl WebReader {
    pub fn new(framer: Framer, path: PathBuf) -> Self {
        Self { framer, path, sink: None }
    }

    pub fn counts(&self) -> Counts {
        self.framer.counts()
    }

    pub async fn finish(&mut self) -> Result<(Response, Option<Stored>)> {
        let response = self.framer.finish();
        if response.followable {
            return Ok((response, None));
        }
        let sink = self.sink.take().unwrap_or_else(|| Sink::open(self.path.clone()));
        let stored = sink.finish(response.body_bytes as u64).await?;
        Ok((response, Some(stored)))
    }
}

impl Reader for WebReader {
    const PLAIN: bool = false;
    const HIDDEN: bool = false;
    fn push(&mut self, data: &[u8]) -> Result<bool> {
        self.framer.push(data).map_err(frame_failure)
    }
    async fn flush(&mut self) -> Result<()> {
        if !self.framer.stores_body() {
            return Ok(());
        }
        let entity = self.framer.take_entity();
        if entity.is_empty() {
            return Ok(());
        }
        let path = &self.path;
        self.sink
            .get_or_insert_with(|| Sink::open(path.clone()))
            .write(&entity)
            .await
            .map_err(|e| e.context(Failure::ProofRejected))
    }
    fn close_notify(&mut self) -> Result<()> {
        self.framer.close_notify().map_err(frame_failure)
    }
    fn complete(&self) -> bool {
        self.framer.complete()
    }
    fn tag(error: anyhow::Error, failure: Failure) -> anyhow::Error {
        if error.downcast_ref::<Failure>().is_some() { error } else { error.context(failure) }
    }
}

fn frame_failure(error: FrameError) -> anyhow::Error {
    let failure = match error {
        FrameError::TooLarge => Failure::PageTooLarge,
        FrameError::Invalid => Failure::ResponseInvalid,
        FrameError::Closed => Failure::ServerClosed,
    };
    anyhow::Error::new(error).context(failure)
}

pub struct Sealed {
    pub sent: Vec<u8>,
    pub hidden: Vec<Range<usize>>,
    pub tls: TlsInfo,
}

pub const DONE_KEEP: &[u8] = br#"{"status":"complete","keep":true}"#;
pub const DONE_CLOSE: &[u8] = br#"{"status":"complete","keep":false}"#;

const MAX_PINGS: u32 = 16;
const MAX_STRAGGLING: usize = 256 << 10;

pub struct TokenWait {
    began: Instant,
    deadline: Instant,
    long: Duration,
    extended: bool,
    pings: u32,
    straggling: usize,
}

impl TokenWait {
    pub fn fresh(short: Duration, long: Duration) -> Self {
        let began = Instant::now();
        Self {
            began,
            deadline: began + short,
            long,
            extended: false,
            pings: 0,
            straggling: 0,
        }
    }

    pub fn after_session(long: Duration) -> Self {
        let began = Instant::now();
        Self {
            began,
            deadline: began + long,
            long,
            extended: true,
            pings: 0,
            straggling: 0,
        }
    }

    fn ping(&mut self) -> Result<()> {
        self.pings += 1;
        if self.pings > MAX_PINGS {
            bail!("too many pings while waiting for a token");
        }
        if !self.extended {
            self.extended = true;
            self.deadline = self.began + self.long;
        }
        Ok(())
    }
}

async fn exact<R: AsyncRead + Unpin>(reader: &mut FrameReader<R>, out: &mut [u8], deadline: Instant) -> Result<bool> {
    tokio::time::timeout_at(deadline.into(), reader.read_exact(out))
        .await
        .map_err(|_| anyhow::anyhow!("no session token in time"))?
}

pub struct Conn<S> {
    reader: FrameReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    pub fn new(socket: S) -> Self {
        let (reader, writer) = tokio::io::split(socket);
        Self {
            reader: FrameReader::new(reader),
            writer,
        }
    }

    pub async fn next_token(&mut self, wait: &mut TokenWait, after_session: bool) -> Result<Option<String>> {
        loop {
            let mut first = [0u8; 1];
            if !exact(&mut self.reader, &mut first, wait.deadline).await? {
                return Ok(None);
            }
            match first[0] {
                b'0'..=b'9' | b'a'..=b'f' => {
                    let mut rest = [0u8; 64];
                    if !exact(&mut self.reader, &mut rest, wait.deadline).await? {
                        bail!("malformed session token");
                    }
                    let lower_hex = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
                    if rest[63] != b'\n' || !rest[..63].iter().all(lower_hex) {
                        bail!("malformed session token");
                    }
                    let mut token = String::with_capacity(64);
                    token.push(first[0] as char);
                    token.push_str(std::str::from_utf8(&rest[..63])?);
                    return Ok(Some(token));
                }
                kind @ (wire::PING | wire::FROM_SERVER | wire::SERVER_EOF) => {
                    let mut len = [0u8; 4];
                    if !exact(&mut self.reader, &mut len, wait.deadline).await? {
                        bail!("relay connection closed mid-frame");
                    }
                    let len = u32::from_be_bytes(len) as usize;
                    if kind == wire::PING {
                        if len != 0 {
                            bail!("a ping carries nothing");
                        }
                        wait.ping()?;
                        wire::send(&mut self.writer, wire::PONG, &[]).await?;
                        continue;
                    }
                    wait.straggling += len;
                    if !after_session || len > CHUNK || (kind == wire::SERVER_EOF && len != 0) || wait.straggling > MAX_STRAGGLING {
                        bail!("unexpected frame while waiting for a token");
                    }
                    let mut discarded = vec![0u8; len];
                    if len > 0 && !exact(&mut self.reader, &mut discarded, wait.deadline).await? {
                        bail!("relay connection closed mid-frame");
                    }
                }
                _ => bail!("expected a session token"),
            }
        }
    }

    pub async fn done(&mut self, outcome: Option<&[u8]>, keep: bool) -> Result<()> {
        if let Some(frame) = outcome {
            wire::send(&mut self.writer, wire::OUTCOME, frame).await?;
        }
        wire::send(&mut self.writer, wire::DONE, if keep { DONE_KEEP } else { DONE_CLOSE }).await?;
        if !keep {
            self.close().await;
        }
        Ok(())
    }

    pub async fn refuse(&mut self, reason: &str) -> Result<()> {
        wire::send(&mut self.writer, wire::FAILED, &serde_json::to_vec(&serde_json::json!({ "reason": reason }))?).await?;
        self.close().await;
        Ok(())
    }

    async fn close(&mut self) {
        let _ = self.writer.shutdown().await;
        let reader = self.reader.get_mut();
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            let mut sink = [0u8; 4096];
            while matches!(reader.read(&mut sink).await, Ok(n) if n > 0) {}
        })
        .await;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    version: u8,
    transfers: usize,
    transport: u8,
    #[serde(default)]
    request_bytes: usize,
}

struct Request {
    public: Vec<u8>,
    hidden: Vec<Range<usize>>,
    corrections: Vec<bool>,
    byte_zk: Option<ByteZkProof>,
}

fn build_tls_config(roots: RootCertStore, enforce_ct: bool) -> Result<Arc<ClientConfig>> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites.retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    provider.kx_groups = sealing_zk::capturing_kx_groups();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut config = if enforce_ct {
        let verifier = CtEnforcingVerifier::new(roots, true)?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_secret_extraction = true;
    Ok(Arc::new(config))
}

pub fn tls_config(roots: RootCertStore) -> Result<Arc<ClientConfig>> {
    build_tls_config(roots, false)
}

pub fn production_tls_config() -> Result<Arc<ClientConfig>> {
    build_tls_config(mozilla_roots()?, true)
}

pub fn mozilla_roots() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(roots)
}

fn parse_request(payload: &[u8], transfers: usize, expected_request_bytes: usize) -> Result<Request> {
    let take = |at: &mut usize, n: usize| -> Result<&[u8]> {
        let slice = payload.get(*at..*at + n).context("truncated relay request")?;
        *at += n;
        Ok(slice)
    };
    let mut at = 0;
    let len = u32::from_be_bytes(take(&mut at, 4)?.try_into()?) as usize;
    if len == 0 || len > MAX_REQUEST {
        bail!("request must be 1-{MAX_REQUEST} bytes");
    }
    if transfers > 0 && len != expected_request_bytes {
        bail!("request length does not match hello commitment");
    }
    let public = take(&mut at, len)?.to_vec();
    let ranges = u16::from_be_bytes(take(&mut at, 2)?.try_into()?) as usize;
    let mut hidden = Vec::with_capacity(ranges.min(8));
    for _ in 0..ranges {
        let start = u32::from_be_bytes(take(&mut at, 4)?.try_into()?) as usize;
        let end = u32::from_be_bytes(take(&mut at, 4)?.try_into()?) as usize;
        hidden.push(start..end);
    }
    let bits = tag::hidden_bits(public.len(), &hidden)?;
    if bits != transfers {
        bail!("request hides {bits} bits but the session prepared {transfers} transfers");
    }
    let packed = take(&mut at, bits.div_ceil(8))?;
    let byte_zk = if bits > 0 {
        let zk_len = u32::from_be_bytes(take(&mut at, 4)?.try_into()?) as usize;
        let zk_raw = take(&mut at, zk_len)?;
        Some(wire::decode::<ByteZkProof>(zk_raw).context("invalid hidden-byte ZK proof")?)
    } else {
        None
    };
    if at != payload.len() {
        bail!("trailing bytes after relay request");
    }
    if hidden.iter().flat_map(|range| &public[range.clone()]).any(|&byte| byte != 0) {
        bail!("hidden request bytes must be zero in the public view");
    }
    let corrections = (0..bits).map(|k| packed[k / 8] & (0x80 >> (k % 8)) != 0).collect();
    Ok(Request {
        public,
        hidden,
        corrections,
        byte_zk,
    })
}

#[cfg(test)]
pub async fn run<S>(conn: &mut Conn<S>, config: Arc<ClientConfig>, server_name: &str, authorize: impl Fn(&[u8], &[Range<usize>]) -> Result<()>) -> Result<Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    run_with_limit(conn, config, server_name, xpolicy::MAX_RECV, authorize).await
}

pub async fn run_with_limit<S>(
    conn: &mut Conn<S>,
    config: Arc<ClientConfig>,
    server_name: &str,
    max_recv: usize,
    authorize: impl Fn(&[u8], &[Range<usize>]) -> Result<()>,
) -> Result<Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut received = XReader(Vec::new(), max_recv);
    let sealed = session(conn, config, server_name, authorize, &mut received, None).await?;
    conn.done(None, false).await?;
    Ok(Outcome {
        sent: sealed.sent,
        hidden: sealed.hidden,
        received: received.0,
    })
}

pub async fn web_session<S>(
    conn: &mut Conn<S>,
    config: Arc<ClientConfig>,
    server_name: &str,
    authorize: impl Fn(&[u8]) -> Result<()>,
    reader: &mut WebReader,
    clock: &mut HopClock,
) -> Result<Sealed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authorize = |public: &[u8], hidden: &[Range<usize>]| {
        if !hidden.is_empty() {
            return Err(anyhow::Error::new(Failure::RequestRejected).context("a web request hides nothing"));
        }
        authorize(public).map_err(|e| e.context(Failure::RequestRejected))
    };
    session(conn, config, server_name, authorize, reader, Some(clock)).await
}

#[cfg(test)]
pub async fn run_web<S>(
    socket: S,
    config: Arc<ClientConfig>,
    server_name: &str,
    authorize: impl Fn(&[u8]) -> Result<()>,
    framer: Framer,
    body: PathBuf,
    conclude: impl FnOnce(&WebOutcome) -> Result<Vec<u8>>,
) -> Result<WebOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut conn = Conn::new(socket);
    let mut reader = WebReader::new(framer, body.clone());
    let mut clock = HopClock::new(Timing::WEB, Instant::now() + crate::webpolicy::HOP_LIMIT);
    let sealed = web_session(&mut conn, config, server_name, authorize, &mut reader, &mut clock).await?;
    let (response, stored) = reader.finish().await?;
    let body = match stored {
        Some(stored) => {
            stored.commit();
            std::fs::read(&body)?
        }
        None => Vec::new(),
    };
    let outcome = WebOutcome {
        sent: sealed.sent,
        response,
        tls: sealed.tls,
        body,
    };
    let frame = conclude(&outcome)?;
    conn.done(Some(&frame), false).await?;
    Ok(outcome)
}

async fn next_frame<T: AsyncRead + Unpin>(reader: &mut FrameReader<T>, clock: &mut Option<&mut HopClock>) -> Result<(u8, Vec<u8>)> {
    let Some(clock) = clock.as_deref_mut() else {
        return reader.recv().await;
    };
    loop {
        tokio::select! {
            frame = reader.recv() => return frame,
            _ = tokio::time::sleep_until(clock.wake().into()) => clock.check(Instant::now())?,
        }
    }
}

fn timed<R: Reader>(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<TimedOut>().is_some() {
        R::tag(error, Failure::SessionTimeout)
    } else {
        error
    }
}

async fn session<S, R: Reader>(
    conn: &mut Conn<S>,
    config: Arc<ClientConfig>,
    server_name: &str,
    authorize: impl Fn(&[u8], &[Range<usize>]) -> Result<()>,
    response: &mut R,
    mut clock: Option<&mut HopClock>,
) -> Result<Sealed>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Conn { reader, writer } = conn;
    let (kind, payload) = next_frame(reader, &mut clock).await.map_err(timed::<R>)?;
    if kind != wire::HELLO {
        bail!("relay session must start with a hello");
    }
    let hello: Hello = serde_json::from_slice(&payload).context("invalid relay hello")?;
    if hello.version != VERSION || hello.transfers > MAX_HIDDEN_BITS || !hello.transfers.is_multiple_of(8) || hello.transport != TRANSPORT {
        bail!("unsupported relay hello");
    }
    if !R::HIDDEN && (hello.transfers > 0 || hello.request_bytes > 0) {
        return Err(R::tag(anyhow::anyhow!("this session hides nothing from the verifier"), Failure::RequestRejected));
    }
    if hello.transfers > 0 && !(1..=MAX_REQUEST).contains(&hello.request_bytes) {
        bail!("hello with hidden bits must commit a valid request_bytes");
    }

    let byte_zk_needed = if hello.transfers > 0 {
        byte_zk::zk_rcot_count(hello.transfers / 8)?
    } else {
        0
    };
    let forward_budget = hello.transfers + byte_zk_needed;
    let reverse_budget = if hello.transfers > 0 {
        sealing_zk::rcot_budget(hello.request_bytes)
    } else {
        0
    };

    let mut forward_ot = (hello.transfers > 0).then(|| FerretSenderChannel::new(forward_budget, FORWARD_WIRE));
    let mut reverse_ot = if hello.transfers > 0 {
        let (ch, (rk, rp)) = FerretReceiverChannel::start(reverse_budget, REVERSE_WIRE)?;
        wire::send(writer, rk, &rp).await?;
        Some(ch)
    } else {
        None
    };

    let mut tls = Some(ClientConnection::new(config, ServerName::try_from(server_name.to_owned())?).map_err(|e| R::tag(e.into(), Failure::TlsFailed))?);
    let mut tracker = Some(TranscriptTracker::default());
    let mut to_server = 0usize;
    let mut from_server = 0usize;
    let mut keys: Option<(ClientKey, Keys)> = None;
    let mut server_tls: Option<TlsInfo> = None;
    let mut inbound = Vec::new();
    let mut request: Option<Request> = None;
    let mut sent: Option<(Vec<u8>, Vec<Range<usize>>)> = None;

    flush_handshake(
        tls.as_mut().expect("handshake is in progress"),
        writer,
        &mut to_server,
        tracker.as_mut(),
    )
    .await
    .map_err(|e| R::tag(e, Failure::TlsFailed))?;

    let outcome: Result<()> = async {
        loop {
            let (kind, payload) = next_frame(reader, &mut clock).await.map_err(timed::<R>)?;
            match kind {
                wire::CO_SETUP => {
                    let (rk, reply) = forward_ot.as_mut().context("session prepared no transfers")?.on_setup(&payload)?;
                    wire::send(writer, rk, &reply).await?;
                }
                wire::CO_PAYLOAD => forward_ot.as_mut().context("session prepared no transfers")?.on_payload(&payload)?,
                wire::KOS_EXTEND => {
                    if let Some((rk, chi)) = forward_ot.as_mut().context("session prepared no transfers")?.on_kos_extend(&payload)? {
                        wire::send(writer, rk, &chi).await?;
                    }
                }
                wire::KOS_CHECK => forward_ot.as_mut().context("session prepared no transfers")?.on_kos_check(&payload)?,
                wire::FERRET_INIT => forward_ot.as_mut().context("session prepared no transfers")?.on_ferret_init(&payload)?,
                wire::FERRET_RECV_EXTEND => {
                    let (rk, ext) = forward_ot.as_mut().context("session prepared no transfers")?.on_ferret_recv_extend(&payload)?;
                    wire::send(writer, rk, &ext).await?;
                }
                wire::FERRET_RECV_CHECK => {
                    let (rk, chk) = forward_ot.as_mut().context("session prepared no transfers")?.on_ferret_recv_check(&payload)?;
                    wire::send(writer, rk, &chk).await?;
                }
                wire::REV_CO_CHOOSE => {
                    for (rk, frame) in reverse_ot.as_mut().context("session prepared no reverse OT")?.on_choose(&payload)? {
                        wire::send(writer, rk, &frame).await?;
                    }
                }
                wire::REV_KOS_CHI => {
                    for (rk, frame) in reverse_ot.as_mut().context("session prepared no reverse OT")?.on_kos_chi(&payload)? {
                        wire::send(writer, rk, &frame).await?;
                    }
                }
                wire::REV_FERRET_SEND_EXTEND => {
                    let (rk, chk) = reverse_ot.as_mut().context("session prepared no reverse OT")?.on_ferret_send_extend(&payload)?;
                    wire::send(writer, rk, &chk).await?;
                }
                wire::REV_FERRET_SEND_CHECK => {
                    if let Some((rk, more)) = reverse_ot.as_mut().context("session prepared no reverse OT")?.on_ferret_send_check(&payload)? {
                        wire::send(writer, rk, &more).await?;
                    }
                }
                wire::REQUEST => {
                    if request.is_some() || sent.is_some() {
                        bail!("a relay session authorizes one request");
                    }
                    let parsed = parse_request(&payload, hello.transfers, hello.request_bytes).map_err(|e| R::tag(e, Failure::RequestRejected))?;
                    authorize(&parsed.public, &parsed.hidden).map_err(|e| R::tag(e, Failure::RequestRejected))?;
                    request = Some(parsed);
                }
                wire::FROM_SERVER => {
                    if let Some(clock) = clock.as_deref_mut() {
                        clock.target(Instant::now(), payload.len());
                    }
                    inbound.extend_from_slice(&payload);
                    while let Some((outer, record)) = record::take(&mut inbound)? {
                        if let Some(conn) = tls.as_mut() {
                            let failed = |e: anyhow::Error| R::tag(e, Failure::TlsFailed);
                            from_server += record.len();
                            if from_server > MAX_HANDSHAKE {
                                return Err(failed(anyhow::anyhow!("server handshake is too large")));
                            }
                            if let Some(tr) = tracker.as_mut() {
                                if outer == record::HANDSHAKE {
                                    tr.on_server_plaintext(&record[5..]).map_err(failed)?;
                                } else if outer == record::APPLICATION_DATA {
                                    tr.on_server_encrypted_record(&record).map_err(failed)?;
                                }
                            }
                            let mut cursor = io::Cursor::new(&record);
                            while (cursor.position() as usize) < record.len() {
                                if conn.read_tls(&mut cursor).map_err(|e| failed(e.into()))? == 0 {
                                    return Err(failed(anyhow::anyhow!("TLS library refused handshake bytes")));
                                }
                                let (res, captured) = sealing_zk::with_ecdhe_capture(|| conn.process_new_packets());
                                res.context("TLS handshake with the server failed").map_err(failed)?;
                                if let (Some(secret), Some(tr)) = (captured, tracker.as_mut()) {
                                    tr.set_ecdhe(secret).map_err(failed)?;
                                }
                            }
                            flush_handshake(conn, writer, &mut to_server, tracker.as_mut()).await.map_err(failed)?;
                            if !conn.is_handshaking() {
                                let conn = tls.take().expect("handshake just completed");
                                server_tls = Some(tls_info(&conn));
                                keys = Some(traffic_keys(conn).map_err(failed)?);
                            }
                            continue;
                        }
                        let (_, server) = keys.as_mut().expect("keys exist once the handshake is done");
                        if outer != record::APPLICATION_DATA {
                            bail!("server sent an unprotected record after the handshake");
                        }
                        match server.open(&record)? {
                            (record::APPLICATION_DATA, data) => {
                                if sent.is_none() {
                                    bail!("server sent application data before the request");
                                }
                                if !data.is_empty()
                                    && let Some(clock) = clock.as_deref_mut()
                                {
                                    clock.first_byte(Instant::now());
                                }
                                let complete = response.push(&data)?;
                                response.flush().await?;
                                if R::PLAIN {
                                    for chunk in data.chunks(CHUNK) {
                                        wire::send(writer, wire::PLAIN, chunk).await?;
                                    }
                                }
                                if complete {
                                    break;
                                }
                            }
                            (record::HANDSHAKE, message) if message.first() == Some(&4) => {}
                            (record::HANDSHAKE, _) => bail!("unsupported post-handshake message"),
                            (record::ALERT, alert) if alert == [1, 0] => {
                                if sent.is_none() {
                                    return Err(R::tag(anyhow::anyhow!("server closed before the response was complete"), Failure::ServerClosed));
                                }
                                response.close_notify()?;
                                break;
                            }
                            (record::ALERT, _) => return Err(R::tag(anyhow::anyhow!("server sent a TLS alert"), Failure::ServerClosed)),
                            _ => bail!("unexpected TLS content type"),
                        }
                    }
                }
                wire::SERVER_EOF => {
                    let failure = if tls.is_some() { Failure::TlsFailed } else { Failure::ServerClosed };
                    return Err(R::tag(anyhow::anyhow!("server connection ended before the response was complete"), failure));
                }
                _ => bail!("unexpected relay frame {kind}"),
            }

            if sent.is_none()
                && request.is_some()
                && keys.is_some()
                && forward_ot.as_ref().is_none_or(FerretSenderChannel::ready)
                && reverse_ot.as_ref().is_none_or(FerretReceiverChannel::ready)
            {
                let parsed = request.take().expect("request is present");
                let (client, _) = keys.as_ref().expect("keys are present");
                if hello.transfers == 0 {
                    let material = tag::verifier_material(&client.key, &client.iv, client.seq, &parsed.public, &[], &[], &[], [0u8; 16], &[])?;
                    sent = Some((parsed.public, parsed.hidden));
                    let mut payload = Vec::with_capacity(4 + material.ciphertext.len() + 16);
                    payload.extend_from_slice(&(material.ciphertext.len() as u32).to_be_bytes());
                    payload.extend_from_slice(&material.ciphertext);
                    payload.extend_from_slice(&material.tag_share);
                    wire::send(writer, wire::MATERIAL, &payload).await?;
                } else {
                    let fwd = forward_ot.as_mut().expect("forward OT present");
                    let rev = reverse_ot.as_mut().expect("reverse OT present");
                    let forward_delta = fwd.delta();
                    let mut rot_keys = fwd.take_rcot(hello.transfers)?;
                    let mut zk_keys = fwd.take_rcot(byte_zk_needed)?;
                    let byte_proof = parsed.byte_zk.context("missing hidden-byte ZK proof").map_err(|e| R::tag(e, Failure::RequestRejected))?;
                    byte_zk::verify(hello.transfers / 8, forward_delta, &rot_keys, &parsed.corrections, &zk_keys, byte_proof)
                        .map_err(|e| R::tag(e, Failure::RequestRejected))?;
                    for b in &mut zk_keys {
                        let mut raw = b.to_bytes();
                        raw.zeroize();
                        *b = mpz_core::Block::from(raw);
                    }

                    let mut c_pub_preview = parsed.public.clone();
                    c_pub_preview.push(record::APPLICATION_DATA);
                    let preview_nonce = record::nonce(&client.iv, client.seq);
                    let _ = record::aes128_gcm_seal_in_place(&client.key, &preview_nonce, &record::aad(c_pub_preview.len()), &mut c_pub_preview);

                    let (sh_hash, fin_rec, witness) = tracker
                        .take()
                        .context("handshake transcript unavailable")?
                        .into_verifier_witness()?;
                    let stmt = PublicStatement {
                        sh_transcript_hash: sh_hash,
                        client_finished_record: fin_rec,
                        public_request: &parsed.public,
                        hidden: &parsed.hidden,
                        c_pub: &c_pub_preview,
                    };
                    let (mut rev_choices, mut rev_macs) = rev.take_rcot(reverse_budget)?;
                    let p_out = sealing_zk::prove(&stmt, &witness, &rev_choices, &rev_macs)?;
                    rev_choices.zeroize();
                    for b in &mut rev_macs {
                        let mut raw = b.to_bytes();
                        raw.zeroize();
                        *b = mpz_core::Block::from(raw);
                    }

                    let mut transfers = derive_dual_rot_sender(forward_delta, &rot_keys);
                    for b in &mut rot_keys {
                        let mut raw = b.to_bytes();
                        raw.zeroize();
                        *b = mpz_core::Block::from(raw);
                    }
                    let material = tag::verifier_material(
                        &client.key,
                        &client.iv,
                        client.seq,
                        &parsed.public,
                        &parsed.hidden,
                        &parsed.corrections,
                        &transfers,
                        p_out.t_pub_vole_mac,
                        &p_out.corr_vole_macs,
                    )?;
                    for pair in &mut transfers {
                        for (a, b) in pair {
                            a.zeroize();
                            b.zeroize();
                        }
                    }

                    sent = Some((parsed.public, parsed.hidden));
                    let zk_bytes = wire::encode(&p_out.proof)?;
                    wire::send(writer, wire::SEALING_ZK, &zk_bytes).await?;

                    let mut payload = Vec::with_capacity(4 + material.ciphertext.len() + 32 + 32 * material.masked.len());
                    payload.extend_from_slice(&(material.ciphertext.len() as u32).to_be_bytes());
                    payload.extend_from_slice(&material.ciphertext);
                    payload.extend_from_slice(&material.tag_share);
                    payload.extend_from_slice(&material.tag_mac_share);
                    material.masked.iter().for_each(|block| payload.extend_from_slice(block));
                    material.masked_mac.iter().for_each(|block| payload.extend_from_slice(block));
                    wire::send(writer, wire::MATERIAL, &payload).await?;
                }
                if let Some(clock) = clock.as_deref_mut() {
                    clock.request_sent(Instant::now());
                }
            }
            if sent.is_some() && response.complete() {
                break;
            }
            if let Some(clock) = clock.as_deref_mut() {
                let now = Instant::now();
                if now >= clock.wake() {
                    clock.check(now).map_err(|e| timed::<R>(e.into()))?;
                }
            }
        }
        Ok(())
    }
    .await;

    if sent.is_some()
        && let Some((client, _)) = keys.as_ref()
    {
        let mut payload = [&client.key[..], &client.iv[..], &client.seq.to_be_bytes()[..]].concat();
        let opening = wire::send(writer, wire::OPENING, &payload).await;
        record::wipe(&mut payload);
        if outcome.is_ok() {
            opening?;
        }
    }
    drop(keys);
    outcome?;
    let (sent, hidden) = sent.expect("loop ends only after a request was sent");
    Ok(Sealed {
        sent,
        hidden,
        tls: server_tls.expect("a request is sent only after the handshake"),
    })
}

fn tls_info(conn: &ClientConnection) -> TlsInfo {
    let chain = conn.peer_certificates().unwrap_or_default();
    let mut digest = Sha256::new();
    for der in chain {
        digest.update((der.len() as u32).to_be_bytes());
        digest.update(der.as_ref());
    }
    TlsInfo {
        alpn: conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned()),
        cert_chain_sha256: digest.finalize().into(),
        leaf_cert_sha256: chain.first().map(|leaf| Sha256::digest(leaf.as_ref()).into()).unwrap_or_default(),
    }
}

async fn flush_handshake<W: AsyncWrite + Unpin>(
    conn: &mut ClientConnection,
    writer: &mut W,
    total: &mut usize,
    mut tracker: Option<&mut TranscriptTracker>,
) -> Result<()> {
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out)?;
    }
    *total += out.len();
    if *total > MAX_HANDSHAKE {
        bail!("client handshake is too large");
    }
    if let Some(tr) = tracker.as_deref_mut() {
        let mut inspect = out.clone();
        while let Some((outer, rec)) = record::take(&mut inspect)? {
            if outer == record::HANDSHAKE {
                tr.on_client_plaintext(&rec[5..])?;
            } else if outer == record::APPLICATION_DATA {
                tr.set_client_finished(&rec)?;
            }
        }
    }
    for chunk in out.chunks(CHUNK) {
        wire::send(writer, wire::TO_SERVER, chunk).await?;
    }
    Ok(())
}

struct ClientKey {
    key: [u8; 16],
    iv: [u8; 12],
    seq: u64,
}

impl Drop for ClientKey {
    fn drop(&mut self) {
        record::wipe(&mut self.key);
        record::wipe(&mut self.iv);
        self.seq = 0;
    }
}

fn traffic_keys(conn: ClientConnection) -> Result<(ClientKey, Keys)> {
    if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        bail!("server did not negotiate TLS 1.3");
    }
    let secrets = conn.dangerous_extract_secrets().context("extracting TLS traffic keys")?;
    let part = |(seq, secrets): (u64, ConnectionTrafficSecrets)| -> Result<ClientKey> {
        let ConnectionTrafficSecrets::Aes128Gcm { key, iv } = secrets else {
            bail!("server did not negotiate AES-128-GCM")
        };
        Ok(ClientKey {
            key: key.as_ref().try_into().context("unexpected traffic key length")?,
            iv: iv.as_ref().try_into().context("unexpected traffic IV length")?,
            seq,
        })
    };
    let client = part(secrets.tx)?;
    let server = part(secrets.rx)?;
    Ok((client, Keys::new(&server.key, server.iv, server.seq)?))
}

#[cfg(test)]
pub fn authorize_x(public: &[u8], hidden: &[Range<usize>]) -> Result<()> {
    xpolicy::check_request(public, hidden).map(|_| ())
}

#[cfg(test)]
pub fn authorize_reddit(public: &[u8], hidden: &[Range<usize>]) -> Result<()> {
    crate::redditpolicy::check_request(public, hidden).map(|_| ())
}
