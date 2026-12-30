use std::{
    net::SocketAddr,
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
};

use super::{
    node,
    ot::{FORWARD_WIRE, FerretReceiverChannel, FerretSenderChannel, REVERSE_WIRE},
    record, sealing_zk, tag,
    verifier::{self, Failure},
    wire,
};
use crate::{byte_zk, redditpolicy, xpolicy};

pub(crate) const AUTH: &str = "0123456789abcdef0123456789abcdef01234567";

pub(crate) struct BodyDir(pub std::path::PathBuf);

impl BodyDir {
    pub fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("scarlett-relay-bodies-{:032x}", rand::random::<u128>()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    pub fn file(&self) -> std::path::PathBuf {
        self.0.join(format!("{:032x}.body", rand::random::<u128>()))
    }
}

impl Drop for BodyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) const RESPONSE_BODY: &str = r#"{"data":{"user":{"result":{"rest_id":"12","legacy":{"screen_name":"jack"}}}}}"#;

fn csrf() -> String {
    "c0ffee1234".repeat(16)
}

pub(crate) fn request() -> Vec<u8> {
    format!(
        "GET /i/api/graphql/qid_1/UserByScreenName?features=%7B%7D&variables=%7B%22screen_name%22%3A%22jack%22%7D HTTP/1.1\r\nHost: x.com\r\nAuthorization: Bearer PUBLIC\r\nX-Csrf-Token: {csrf}\r\nCookie: auth_token={AUTH}; ct0={csrf}; twid=u%3D1\r\nConnection: close\r\n\r\n",
        csrf = csrf()
    )
    .into_bytes()
}

pub(crate) fn response() -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{RESPONSE_BODY}",
        RESPONSE_BODY.len()
    )
    .into_bytes()
}

pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    pub(crate) roots: RootCertStore,
    pub(crate) seen: Arc<Mutex<Option<Vec<u8>>>>,
}

pub(crate) async fn server(response: Vec<u8>, config: impl FnMut(&mut rustls::ServerConfig) + Send + 'static) -> Server {
    server_closing(response, config, false).await
}

async fn server_closing(
    response: Vec<u8>,
    mut config: impl FnMut(&mut rustls::ServerConfig) + Send + 'static,
    close: bool,
) -> Server {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let names = [xpolicy::HOST, redditpolicy::WWW_HOST, redditpolicy::OAUTH_HOST]
        .into_iter()
        .map(str::to_owned)
        .chain((0..160).map(|i| format!("alternate-name-{i:03}.fixture.example")))
        .collect::<Vec<_>>();
    let leaf = CertificateParams::new(names).unwrap().signed_by(&leaf_key, &ca, &ca_key).unwrap();
    assert!(leaf.der().len() > 5000);
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into())
        .unwrap();
    config(&mut tls);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(None));
    let record = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, response, record) = (acceptor.clone(), response.clone(), record.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut chunk).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                *record.lock().unwrap() = Some(request);
                let _ = tls.write_all(&response).await;
                let _ = tls.flush().await;
                if close {
                    let _ = tls.shutdown().await;
                    return;
                }
                let _ = tls.read(&mut chunk).await;
            });
        }
    });
    Server { addr, roots, seen }
}

enum Verdict {
    Pass,
    Replace(Vec<u8>),
    Last(Vec<u8>),
    Also(Vec<(u8, Vec<u8>)>),
    Skip,
}

fn path<F>(server: TcpStream, mut tamper: F) -> DuplexStream
where
    F: FnMut(bool, usize, &[u8]) -> Verdict + Send + 'static,
{
    let (near, far) = tokio::io::duplex(2 << 20);
    tokio::spawn(async move {
        let (mut from_node, mut to_node) = tokio::io::split(far);
        let (mut from_server, mut to_server) = server.into_split();
        let (mut up, mut down) = (Vec::new(), Vec::new());
        let (mut up_count, mut down_count) = (0, 0);
        let (mut a, mut b) = ([0u8; 8192], [0u8; 8192]);
        let (mut up_open, mut down_open) = (true, true);
        while up_open || down_open {
            tokio::select! {
                n = from_node.read(&mut a), if up_open => {
                    let n = n.unwrap_or(0);
                    if n == 0 { up_open = false; let _ = to_server.shutdown().await; continue; }
                    up.extend_from_slice(&a[..n]);
                    while let Ok(Some((_, record))) = record::take(&mut up) {
                        let verdict = tamper(true, up_count, &record);
                        up_count += 1;
                        match verdict {
                            Verdict::Skip => {}
                            Verdict::Pass | Verdict::Also(_) => { let _ = to_server.write_all(&record).await; }
                            Verdict::Replace(bytes) => { let _ = to_server.write_all(&bytes).await; }
                            Verdict::Last(bytes) => { let _ = to_server.write_all(&bytes).await; let _ = to_server.shutdown().await; up_open = false; }
                        }
                    }
                }
                n = from_server.read(&mut b), if down_open => {
                    let n = n.unwrap_or(0);
                    if n == 0 { down_open = false; let _ = to_node.shutdown().await; continue; }
                    down.extend_from_slice(&b[..n]);
                    while let Ok(Some((_, record))) = record::take(&mut down) {
                        let verdict = tamper(false, down_count, &record);
                        down_count += 1;
                        match verdict {
                            Verdict::Skip => {}
                            Verdict::Pass | Verdict::Also(_) => { let _ = to_node.write_all(&record).await; }
                            Verdict::Replace(bytes) => { let _ = to_node.write_all(&bytes).await; }
                            Verdict::Last(bytes) => { let _ = to_node.write_all(&bytes).await; let _ = to_node.shutdown().await; down_open = false; }
                        }
                    }
                }
            }
        }
    });
    near
}

fn link<F>(mut tamper: F) -> (DuplexStream, DuplexStream)
where
    F: FnMut(bool, u8, &[u8]) -> Verdict + Send + 'static,
{
    let (node_end, node_far) = tokio::io::duplex(2 << 20);
    let (verifier_end, verifier_far) = tokio::io::duplex(2 << 20);
    tokio::spawn(async move {
        let (mut from_node, mut to_node) = tokio::io::split(node_far);
        let (mut from_verifier, mut to_verifier) = tokio::io::split(verifier_far);
        loop {
            tokio::select! {
                frame = wire::recv(&mut from_node) => {
                    let Ok((kind, payload)) = frame else { let _ = to_verifier.shutdown().await; break };
                    match tamper(true, kind, &payload) {
                        Verdict::Also(extra) => {
                            let _ = wire::send(&mut to_verifier, kind, &payload).await;
                            for (kind, payload) in extra { let _ = wire::send(&mut to_verifier, kind, &payload).await; }
                        }
                        Verdict::Skip => {}
                        Verdict::Pass => { let _ = wire::send(&mut to_verifier, kind, &payload).await; }
                        Verdict::Replace(bytes) | Verdict::Last(bytes) => { let _ = wire::send(&mut to_verifier, kind, &bytes).await; }
                    }
                }
                frame = wire::recv(&mut from_verifier) => {
                    let Ok((kind, payload)) = frame else { let _ = to_node.shutdown().await; break };
                    match tamper(false, kind, &payload) {
                        Verdict::Also(extra) => {
                            let _ = wire::send(&mut to_node, kind, &payload).await;
                            for (kind, payload) in extra { let _ = wire::send(&mut to_node, kind, &payload).await; }
                        }
                        Verdict::Skip => {}
                        Verdict::Pass => { let _ = wire::send(&mut to_node, kind, &payload).await; }
                        Verdict::Replace(bytes) => { let _ = wire::send(&mut to_node, kind, &bytes).await; }
                        Verdict::Last(bytes) => { let _ = wire::send(&mut to_node, kind, &bytes).await; let _ = to_node.shutdown().await; break; }
                    }
                }
            }
        }
    });
    (node_end, verifier_end)
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), future).await.expect("session hung")
}

async fn run<V, X>(
    roots: RootCertStore,
    node_end: V,
    verifier_end: DuplexStream,
    to_server: X,
) -> (Result<Vec<u8>>, Result<verifier::Outcome>)
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = verifier::tls_config(roots).unwrap();
    let raw = request();
    let node = tokio::spawn(async move { node::session(node_end, to_server, &raw, xpolicy::HOST).await });
    let outcome = within(verifier::run(&mut verifier::Conn::new(verifier_end), config, xpolicy::HOST, verifier::authorize_x)).await;
    let response = within(node).await.unwrap();
    (response, outcome)
}

fn hidden_values(raw: &[u8]) -> Vec<Range<usize>> {
    let text = String::from_utf8_lossy(raw);
    let csrf = csrf();
    let first = text.find(&csrf).unwrap();
    let second = first + csrf.len() + text[first + csrf.len()..].find(&csrf).unwrap();
    let auth = text.find(AUTH).unwrap();
    vec![first..first + csrf.len(), auth..auth + AUTH.len(), second..second + csrf.len()]
}

#[tokio::test]
async fn honest_session_proves_the_read_and_the_verifier_never_sees_a_secret() {
    let server = server(response(), |_| {}).await;
    let seen_by_verifier = Arc::new(Mutex::new(Vec::new()));
    let log = seen_by_verifier.clone();
    let sent_counter = Arc::new(Mutex::new((0usize, 0usize)));
    let counter_clone = sent_counter.clone();
    let (node_end, verifier_end) = link(move |from_node, _, payload| {
        if from_node {
            log.lock().unwrap().extend_from_slice(payload);
            counter_clone.lock().unwrap().0 += 5 + payload.len();
        } else {
            counter_clone.lock().unwrap().1 += 5 + payload.len();
        }
        Verdict::Pass
    });
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let (response_at_node, outcome) = run(server.roots.clone(), node_end, verifier_end, tcp).await;
    let outcome = outcome.unwrap();
    let (node_sent, verifier_sent) = *sent_counter.lock().unwrap();
    assert!(node_sent < 3 << 20 && verifier_sent < 3 << 20, "node={node_sent} verifier={verifier_sent}");

    assert_eq!(server.seen.lock().unwrap().as_deref(), Some(&request()[..]));
    assert_eq!(outcome.received, response());
    assert_eq!(response_at_node.unwrap(), response());
    let raw = request();
    assert_eq!(outcome.hidden, hidden_values(&raw));
    let mut blank = raw.clone();
    outcome.hidden.iter().for_each(|r| blank[r.clone()].fill(0));
    assert_eq!(outcome.sent, blank);
    let exchange = xpolicy::check(xpolicy::HOST, &outcome.sent, &outcome.hidden, &outcome.received, &[]).unwrap();
    assert_eq!(
        (exchange.operation.as_str(), exchange.http_status, exchange.body.as_str()),
        ("UserByScreenName", 200, RESPONSE_BODY)
    );
    let seen = seen_by_verifier.lock().unwrap();
    for secret in [AUTH.as_bytes(), csrf().as_bytes(), &AUTH.as_bytes()[..8], &csrf().as_bytes()[..8]] {
        assert!(!seen.windows(secret.len()).any(|w| w == secret), "a secret reached the verifier");
    }
}

#[tokio::test]
async fn honest_reddit_session_binds_the_public_read_and_hides_all_session_secrets() {
    let raw = b"GET /search.json?limit=2&q=rust&raw_json=1 HTTP/1.1\r\nHost: www.reddit.com\r\nAuthorization: Bearer OAUTH_SECRET\r\nCookie: token_v2=TOKEN_SECRET; edgebucket=PUBLIC; reddit_session=SESSION_SECRET\r\nConnection: close\r\n\r\n".to_vec();
    let body = r#"{"kind":"Listing","data":{"after":"t3_next","children":[]}}"#;
    let reddit_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    let server = server(reddit_response.clone(), |_| {}).await;
    let seen_by_verifier = Arc::new(Mutex::new(Vec::new()));
    let log = seen_by_verifier.clone();
    let (node_end, verifier_end) = link(move |from_node, _, payload| {
        if from_node {
            log.lock().unwrap().extend_from_slice(payload);
        }
        Verdict::Pass
    });
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let raw_at_node = raw.clone();
    let node = tokio::spawn(async move { node::session(node_end, tcp, &raw_at_node, redditpolicy::WWW_HOST).await });
    let outcome = within(verifier::run(
        &mut verifier::Conn::new(verifier_end),
        verifier::tls_config(server.roots).unwrap(),
        redditpolicy::WWW_HOST,
        verifier::authorize_reddit,
    ))
    .await
    .unwrap();
    assert_eq!(server.seen.lock().unwrap().as_deref(), Some(&raw[..]));
    assert_eq!(outcome.received, reddit_response);
    assert_eq!(within(node).await.unwrap().unwrap(), reddit_response);
    assert_eq!(outcome.hidden.len(), 3);
    let exchange = redditpolicy::check(redditpolicy::WWW_HOST, &outcome.sent, &outcome.hidden, &outcome.received, &[]).unwrap();
    assert_eq!(redditpolicy::outcome(&exchange), (true, vec!["t3_next".into()]));
    let seen = seen_by_verifier.lock().unwrap();
    for secret in ["OAUTH_SECRET", "TOKEN_SECRET", "SESSION_SECRET"] {
        assert!(
            !seen.windows(secret.len()).any(|window| window == secret.as_bytes()),
            "{secret} reached the verifier"
        );
    }
    assert!(seen.windows(b"edgebucket=PUBLIC".len()).any(|window| window == b"edgebucket=PUBLIC"));
}

#[tokio::test]
async fn local_timings_preserve_relay_results_and_failed_opening_prefixes() {
    use crate::diagnostics::{Phase, Trace};

    for corrupt_opening in [false, true] {
        let server = server(response(), |_| {}).await;
        let (node_end, verifier_end) = link(move |from_node, kind, payload| {
            if corrupt_opening && !from_node && kind == wire::OPENING {
                let mut changed = payload.to_vec();
                changed[0] ^= 1;
                Verdict::Replace(changed)
            } else {
                Verdict::Pass
            }
        });
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let trace = Trace::new();
        let supplier_trace = trace.clone();
        let raw = request();
        let supplier = tokio::spawn(async move {
            supplier_trace
                .measure(Phase::RelaySession, node::session_observed(node_end, tcp, &raw, xpolicy::HOST, &supplier_trace))
                .await
        });
        let outcome = within(verifier::run(
            &mut verifier::Conn::new(verifier_end),
            verifier::tls_config(server.roots).unwrap(),
            xpolicy::HOST,
            verifier::authorize_x,
        ))
        .await
        .unwrap();
        assert_eq!(outcome.received, response());
        let received = within(supplier).await.unwrap();
        if corrupt_opening {
            assert!(received.unwrap_err().to_string().starts_with(node::MISUSE));
        } else {
            assert_eq!(received.unwrap(), response());
        }
        let diagnostics = serde_json::to_value(trace.snapshot()).unwrap();
        let spans = diagnostics["spans"].as_array().unwrap();
        let phase = |name: &str| spans.iter().find(|span| span["phase"] == name).unwrap();
        assert!(phase("x_tls_ready")["start_ms"].as_u64().unwrap() <= phase("ot_ready")["start_ms"].as_u64().unwrap());
        assert_eq!(phase("response_complete")["outcome"], "success");
        assert_eq!(phase("opening_check")["outcome"], if corrupt_opening { "error" } else { "success" });
        assert_eq!(phase("relay_session")["outcome"], if corrupt_opening { "error" } else { "success" });
        assert!(phase("request_sent")["start_ms"].as_u64().unwrap() <= phase("response_first_byte")["start_ms"].as_u64().unwrap());
        assert!(phase("response_first_byte")["start_ms"].as_u64().unwrap() <= phase("response_complete")["start_ms"].as_u64().unwrap());
        let json = diagnostics.to_string();
        for secret in [AUTH, &csrf(), RESPONSE_BODY, "/i/api/graphql/"] {
            assert!(!json.contains(secret), "content leaked into timings");
        }
    }
}

#[tokio::test]
async fn a_close_that_arrives_with_the_last_data_record_still_completes() {
    let server = server_closing(response(), |_| {}, true).await;
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let (mut request_seen, mut held) = (false, Vec::new());
    let to_server = path(tcp, move |from_node, index, record| {
        if from_node {
            request_seen |= index >= 3;
            return Verdict::Pass;
        }
        if !request_seen {
            return Verdict::Pass;
        }
        if held.is_empty() {
            held = record.to_vec();
            return Verdict::Replace(Vec::new());
        }
        Verdict::Replace([std::mem::take(&mut held), record.to_vec()].concat())
    });
    let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
    let (response_at_node, outcome) = run(server.roots.clone(), node_end, verifier_end, to_server).await;
    assert_eq!(outcome.unwrap().received, response());
    assert_eq!(response_at_node.unwrap(), response());
}

#[tokio::test]
async fn a_close_before_the_response_is_whole_is_rejected() {
    let mut short = response();
    short.truncate(short.len() - 5);
    let server = server_closing(short, |_| {}, true).await;
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
    let (response_at_node, outcome) = run(server.roots.clone(), node_end, verifier_end, tcp).await;
    assert!(outcome.is_err() && response_at_node.is_err());
}

#[tokio::test]
async fn altered_dropped_or_truncated_server_records_are_rejected() {
    for attack in ["flip", "truncate", "drop", "garbage"] {
        let server = server(response(), |_| {}).await;
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let mut request_seen = false;
        let to_server = path(tcp, move |from_node, index, record| {
            if from_node {
                request_seen |= index >= 3;
                return Verdict::Pass;
            }
            if !request_seen || record[0] != record::APPLICATION_DATA {
                return Verdict::Pass;
            }
            let mut bytes = record.to_vec();
            match attack {
                "flip" => {
                    bytes[7] ^= 1;
                    Verdict::Replace(bytes)
                }
                "truncate" => Verdict::Last(bytes[..bytes.len() / 2].to_vec()),
                "drop" => Verdict::Last(Vec::new()),
                _ => Verdict::Replace([&record::aad(40)[..], &[0x5a; 56]].concat()),
            }
        });
        let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
        let (response_at_node, outcome) = run(server.roots.clone(), node_end, verifier_end, to_server).await;
        assert!(outcome.is_err(), "{attack}: verifier accepted a tampered response");
        let error = response_at_node.expect_err(attack);
        assert!(!format!("{error:#}").contains(node::MISUSE), "{attack}: honest failure reported as misuse: {error:#}");
        assert!(!format!("{error:#}").contains(node::UNOPENED), "{attack}: honest failure reported unopened: {error:#}");
    }
}

#[tokio::test]
async fn altering_the_sealed_request_on_the_wire_gets_no_response() {
    let server = server(response(), |_| {}).await;
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let to_server = path(tcp, |from_node, index, record| {
        if from_node && index == 3 {
            let mut bytes = record.to_vec();
            bytes[5 + 4] ^= 0x20;
            return Verdict::Replace(bytes);
        }
        Verdict::Pass
    });
    let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
    let (response_at_node, outcome) = run(server.roots.clone(), node_end, verifier_end, to_server).await;
    assert!(outcome.is_err() && response_at_node.is_err());
    assert!(server.seen.lock().unwrap().is_none(), "server accepted an altered request");
}

#[tokio::test]
async fn a_server_without_the_pinned_identity_or_cipher_is_refused() {
    let server_a = server(response(), |_| {}).await;
    let other = server(response(), |_| {}).await;
    let tcp = TcpStream::connect(server_a.addr).await.unwrap();
    let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
    let (response_at_node, outcome) = run(other.roots.clone(), node_end, verifier_end, tcp).await;
    assert!(outcome.is_err() && response_at_node.is_err());
    assert!(server_a.seen.lock().unwrap().is_none());

    let old = server(response(), |tls| {
        *tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(tls.cert_resolver.clone());
    })
    .await;
    let tcp = TcpStream::connect(old.addr).await.unwrap();
    let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
    let (response_at_node, outcome) = run(old.roots.clone(), node_end, verifier_end, tcp).await;
    assert!(outcome.is_err() && response_at_node.is_err());
    assert!(old.seen.lock().unwrap().is_none());
}

#[derive(Clone)]
struct RogueRequest {
    public: Vec<u8>,
    hidden: Vec<Range<usize>>,
    secret_fill: u8,
    override_corrections: Option<Vec<bool>>,
}

fn encode_rogue_request(
    req: &RogueRequest,
    forward_ot: Option<&mut FerretReceiverChannel>,
    transfers: usize,
) -> Vec<u8> {
    let bits = req.hidden.iter().map(|r| r.len() * 8).sum::<usize>();
    let mut payload = (req.public.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(&req.public);
    payload.extend_from_slice(&(req.hidden.len() as u16).to_be_bytes());
    for r in &req.hidden {
        payload.extend_from_slice(&(r.start as u32).to_be_bytes());
        payload.extend_from_slice(&(r.end as u32).to_be_bytes());
    }
    if bits == 0 {
        return payload;
    }
    let (corrections, zk_raw) = if bits == transfers
        && let Some(fwd) = forward_ot
        && fwd.ready()
    {
        let secret = vec![req.secret_fill; bits / 8];
        let zk_needed = byte_zk::zk_rcot_count(secret.len()).unwrap();
        if let Ok((rot_choices, rot_macs)) = fwd.take_rcot(bits)
            && let Ok((zk_choices, zk_macs)) = fwd.take_rcot(zk_needed)
        {
            let corr = req
                .override_corrections
                .clone()
                .unwrap_or_else(|| tag::corrections(&secret, &rot_choices).unwrap());
            let prf = byte_zk::prove_unchecked(&secret, &rot_macs, &zk_choices, &zk_macs).unwrap();
            (corr, wire::encode(&prf).unwrap())
        } else {
            (vec![false; bits], Vec::new())
        }
    } else {
        (vec![false; bits], Vec::new())
    };
    let mut packed = vec![0u8; bits.div_ceil(8)];
    for (k, _) in corrections.iter().enumerate().filter(|(_, b)| **b) {
        packed[k / 8] |= 0x80 >> (k % 8);
    }
    payload.extend_from_slice(&packed);
    payload.extend_from_slice(&(zk_raw.len() as u32).to_be_bytes());
    payload.extend_from_slice(&zk_raw);
    payload
}

async fn rogue_supplier(
    server: SocketAddr,
    mut verifier: DuplexStream,
    transfers: usize,
    request_bytes: usize,
    requests: Vec<RogueRequest>,
) -> usize {
    let mut tcp = TcpStream::connect(server).await.unwrap();
    wire::send(&mut verifier, wire::HELLO, &node::hello(transfers, request_bytes))
        .await
        .unwrap();
    let mut forward_ot = None;
    let mut reverse_ot = None;
    let mut pending = Some(requests);
    if transfers > 0 {
        let forward_budget = transfers + byte_zk::zk_rcot_count(transfers / 8).unwrap();
        let reverse_budget = sealing_zk::rcot_budget(request_bytes.max(1));
        let (state, (kind, setup)) = FerretReceiverChannel::start(forward_budget, FORWARD_WIRE).unwrap();
        wire::send(&mut verifier, kind, &setup).await.unwrap();
        forward_ot = Some(state);
        reverse_ot = Some(FerretSenderChannel::new(reverse_budget, REVERSE_WIRE));
    }
    let (mut released, mut chunk, mut handshake_done) = (0, [0u8; 8192], false);
    loop {
        if handshake_done
            && forward_ot.as_ref().is_none_or(FerretReceiverChannel::ready)
            && reverse_ot.as_ref().is_none_or(FerretSenderChannel::ready)
            && let Some(reqs) = pending.take()
        {
            for req in reqs {
                let payload = encode_rogue_request(&req, forward_ot.as_mut(), transfers);
                let _ = wire::send(&mut verifier, wire::REQUEST, &payload).await;
            }
        }
        tokio::select! {
            frame = wire::recv(&mut verifier) => {
                let Ok((kind, payload)) = frame else { return released };
                match kind {
                    wire::CO_CHOOSE => {
                        for (rk, frame) in forward_ot.as_mut().unwrap().on_choose(&payload).unwrap() {
                            wire::send(&mut verifier, rk, &frame).await.unwrap();
                        }
                    }
                    wire::KOS_CHI => {
                        for (rk, frame) in forward_ot.as_mut().unwrap().on_kos_chi(&payload).unwrap() {
                            wire::send(&mut verifier, rk, &frame).await.unwrap();
                        }
                    }
                    wire::FERRET_SEND_EXTEND => {
                        let (rk, chk) = forward_ot.as_mut().unwrap().on_ferret_send_extend(&payload).unwrap();
                        wire::send(&mut verifier, rk, &chk).await.unwrap();
                    }
                    wire::FERRET_SEND_CHECK => {
                        if let Some((rk, more)) = forward_ot.as_mut().unwrap().on_ferret_send_check(&payload).unwrap() {
                            wire::send(&mut verifier, rk, &more).await.unwrap();
                        }
                    }
                    wire::REV_CO_SETUP => {
                        let (rk, reply) = reverse_ot.as_mut().unwrap().on_setup(&payload).unwrap();
                        wire::send(&mut verifier, rk, &reply).await.unwrap();
                    }
                    wire::REV_CO_PAYLOAD => reverse_ot.as_mut().unwrap().on_payload(&payload).unwrap(),
                    wire::REV_KOS_EXTEND => {
                        if let Some((rk, chi)) = reverse_ot.as_mut().unwrap().on_kos_extend(&payload).unwrap() {
                            wire::send(&mut verifier, rk, &chi).await.unwrap();
                        }
                    }
                    wire::REV_KOS_CHECK => reverse_ot.as_mut().unwrap().on_kos_check(&payload).unwrap(),
                    wire::REV_FERRET_INIT => reverse_ot.as_mut().unwrap().on_ferret_init(&payload).unwrap(),
                    wire::REV_FERRET_RECV_EXTEND => {
                        let (rk, ext) = reverse_ot.as_mut().unwrap().on_ferret_recv_extend(&payload).unwrap();
                        wire::send(&mut verifier, rk, &ext).await.unwrap();
                    }
                    wire::REV_FERRET_RECV_CHECK => {
                        let (rk, chk) = reverse_ot.as_mut().unwrap().on_ferret_recv_check(&payload).unwrap();
                        wire::send(&mut verifier, rk, &chk).await.unwrap();
                    }
                    wire::TO_SERVER => {
                        let mut records = payload.clone();
                        while let Ok(Some((outer, _))) = record::take(&mut records) {
                            handshake_done |= outer == record::APPLICATION_DATA;
                        }
                        tcp.write_all(&payload).await.unwrap();
                    }
                    wire::MATERIAL => released += 1,
                    _ => {}
                }
            }
            n = tcp.read(&mut chunk) => {
                let n = n.unwrap_or(0);
                if n == 0 { continue; }
                let _ = wire::send(&mut verifier, wire::FROM_SERVER, &chunk[..n]).await;
            }
        }
    }
}

#[tokio::test]
async fn a_request_outside_policy_gets_no_key_material() {
    let raw = request();
    let all = hidden_values(&raw);
    let mut blank = raw.clone();
    all.iter().for_each(|r| blank[r.clone()].fill(0));
    let bits = |hidden: &[Range<usize>]| hidden.iter().map(|r| r.len() * 8).sum::<usize>();
    let req = |public: Vec<u8>, hidden: Vec<Range<usize>>| RogueRequest {
        public,
        hidden,
        secret_fill: b'a',
        override_corrections: None,
    };
    let post_pub = String::from_utf8(raw.clone()).unwrap().replacen("GET ", "POST ", 1).into_bytes();
    let mut hide_path_pub = blank.clone();
    hide_path_pub[20..28].fill(0);
    let cases: Vec<(&str, usize, usize, Vec<RogueRequest>, &str, usize)> = vec![
        ("post", 0, 0, vec![req(post_pub, vec![])], "not an HTTP/1.1 GET", 0),
        (
            "hide_path",
            64,
            hide_path_pub.len(),
            vec![req(hide_path_pub, vec![20..28])],
            "outside the session cookie values",
            0,
        ),
        (
            "nonzero_hidden",
            bits(&all[..1]),
            raw.len(),
            vec![req(raw.clone(), all[..1].to_vec())],
            "must be zero",
            0,
        ),
        (
            "wrong_transfers",
            bits(&all) - 8,
            blank.len(),
            vec![req(blank.clone(), all.clone())],
            "prepared",
            0,
        ),
        (
            "two_requests",
            bits(&all),
            blank.len(),
            vec![req(blank.clone(), all.clone()), req(blank.clone(), all.clone())],
            "one request",
            1,
        ),
    ];
    for (case, transfers, req_bytes, requests, refusal, allowed) in cases {
        let server = server(response(), |_| {}).await;
        let (node_end, verifier_end) = tokio::io::duplex(2 << 20);
        let config = verifier::tls_config(server.roots.clone()).unwrap();
        let supplier = tokio::spawn(rogue_supplier(server.addr, node_end, transfers, req_bytes, requests));
        let error = within(verifier::run(
            &mut verifier::Conn::new(verifier_end),
            config,
            xpolicy::HOST,
            verifier::authorize_x,
        ))
        .await
        .err()
        .unwrap_or_else(|| panic!("{case}: verifier accepted"));
        assert!(
            format!("{error:#}").contains(refusal),
            "{case}: refused for another reason: {error:#}"
        );
        assert!(within(supplier).await.unwrap() <= allowed, "{case}: verifier released key material");
        assert!(server.seen.lock().unwrap().is_none(), "{case}: a request reached the server");
    }
}

#[tokio::test]
async fn hidden_secret_bytes_with_forbidden_characters_or_unbound_corrections_are_rejected_by_byte_zk() {
    let raw = request();
    let all = hidden_values(&raw);
    let mut blank = raw.clone();
    all.iter().for_each(|r| blank[r.clone()].fill(0));
    let total_bits = all.iter().map(|r| r.len() * 8).sum::<usize>();

    for bad_byte in [b'\r', b'\n', b'\0', b' ', b';', 0x7fu8] {
        let server = server(response(), |_| {}).await;
        let (node_end, verifier_end) = tokio::io::duplex(2 << 20);
        let config = verifier::tls_config(server.roots.clone()).unwrap();
        let reqs = vec![RogueRequest {
            public: blank.clone(),
            hidden: all.clone(),
            secret_fill: bad_byte,
            override_corrections: None,
        }];
        let supplier = tokio::spawn(rogue_supplier(server.addr, node_end, total_bits, blank.len(), reqs));
        let error = within(verifier::run(
            &mut verifier::Conn::new(verifier_end),
            config,
            xpolicy::HOST,
            verifier::authorize_x,
        ))
        .await
        .expect_err("verifier accepted forbidden byte in hidden cookie");
        assert!(format!("{error:#}").contains("hidden-byte"), "byte {bad_byte:#x}: {error:#}");
        assert_eq!(within(supplier).await.unwrap(), 0);
        assert!(server.seen.lock().unwrap().is_none());
    }

    let server = server(response(), |_| {}).await;
    let (node_end, verifier_end) = tokio::io::duplex(2 << 20);
    let config = verifier::tls_config(server.roots.clone()).unwrap();
    let reqs = vec![RogueRequest {
        public: blank.clone(),
        hidden: all,
        secret_fill: b'a',
        override_corrections: Some(vec![true; total_bits]),
    }];
    let supplier = tokio::spawn(rogue_supplier(server.addr, node_end, total_bits, blank.len(), reqs));
    let error = within(verifier::run(
        &mut verifier::Conn::new(verifier_end),
        config,
        xpolicy::HOST,
        verifier::authorize_x,
    ))
    .await
    .expect_err("verifier accepted corrections unbound from byte_zk witness");
    assert!(format!("{error:#}").contains("hidden-byte"), "{error:#}");
    assert_eq!(within(supplier).await.unwrap(), 0);
    assert!(server.seen.lock().unwrap().is_none());
}

#[tokio::test]
async fn a_verifier_that_cheats_on_the_tag_or_sealing_zk_is_caught_locally_as_misuse() {
    assert_eq!(csrf().as_bytes()[0], 0x63);
    for attack in [
        "masked_clear_bit",
        "masked_set_bit",
        "share",
        "tag_mac_share",
        "ciphertext",
        "sealing_zk",
    ] {
        let server = server(response(), |_| {}).await;
        let (node_end, verifier_end) = link(move |from_node, kind, payload| {
            if from_node {
                return Verdict::Pass;
            }
            if attack == "sealing_zk" && kind == wire::SEALING_ZK {
                let mut bytes = payload.to_vec();
                let mid = bytes.len() / 2;
                bytes[mid] ^= 0x80;
                return Verdict::Replace(bytes);
            }
            if attack != "sealing_zk" && kind == wire::MATERIAL {
                let mut bytes = payload.to_vec();
                let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
                let masked = 4 + len + 32;
                match attack {
                    "masked_clear_bit" => bytes[masked] ^= 1,
                    "masked_set_bit" => bytes[masked + 16] ^= 1,
                    "share" => bytes[4 + len] ^= 1,
                    "tag_mac_share" => bytes[4 + len + 16] ^= 1,
                    _ => bytes[4 + 2] ^= 1,
                }
                return Verdict::Replace(bytes);
            }
            Verdict::Pass
        });
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let (response_at_node, outcome) = run(server.roots.clone(), node_end, verifier_end, tcp).await;
        if attack == "masked_clear_bit" {
            assert_eq!(server.seen.lock().unwrap().as_deref(), Some(&request()[..]));
            assert!(response_at_node.is_ok() && outcome.is_ok());
        } else {
            assert!(server.seen.lock().unwrap().is_none(), "{attack}: server saw a request");
            let err = format!("{:#}", response_at_node.expect_err(attack));
            assert!(err.contains(node::MISUSE), "{attack}: expected MISUSE, got {err}");
            assert!(outcome.is_err(), "{attack}");
        }
    }
}

fn client_hello(name: &str) -> Vec<u8> {
    let config = verifier::tls_config(RootCertStore::empty()).unwrap();
    let mut conn = rustls::ClientConnection::new(config, rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut out = Vec::new();
    conn.write_tls(&mut out).unwrap();
    out
}

#[tokio::test]
async fn the_verifier_can_send_only_its_handshake_and_gets_one_record() {
    let own_record = [&record::aad(60)[..], &[0x42; 76]].concat();
    for attack in [
        "own_request_before",
        "own_request_after",
        "second_material",
        "other_host",
        "second_finished",
    ] {
        let server = server(response(), |_| {}).await;
        let other = client_hello("other.example");
        let own = own_record.clone();
        let mut to_server_frames = 0;
        let (node_end, verifier_end) = link(move |from_node, kind, payload| {
            if from_node {
                return Verdict::Pass;
            }
            match (attack, kind) {
                ("other_host", wire::TO_SERVER) if to_server_frames == 0 => {
                    to_server_frames += 1;
                    Verdict::Replace(other.clone())
                }
                ("own_request_before" | "second_finished", wire::TO_SERVER) => {
                    to_server_frames += 1;
                    if to_server_frames != 2 {
                        return Verdict::Pass;
                    }
                    let extra = if attack == "second_finished" {
                        payload[payload.len() - 58..].to_vec()
                    } else {
                        own.clone()
                    };
                    Verdict::Also(vec![(wire::TO_SERVER, extra)])
                }
                ("own_request_after", wire::MATERIAL) => Verdict::Also(vec![(wire::TO_SERVER, own.clone())]),
                ("second_material", wire::MATERIAL) => Verdict::Also(vec![(wire::MATERIAL, payload.to_vec())]),
                _ => Verdict::Pass,
            }
        });
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let (response_at_node, _) = run(server.roots.clone(), node_end, verifier_end, tcp).await;
        assert!(response_at_node.is_err(), "{attack}: supplier went along");
        if matches!(attack, "own_request_before" | "other_host" | "second_finished") {
            assert!(
                server.seen.lock().unwrap().is_none(),
                "{attack}: something reached the server as a request"
            );
        }
    }
}

#[tokio::test]
async fn a_supplier_reports_no_result_unless_the_verifier_opens_its_record_correctly() {
    for attack in ["withheld", "wrong_key", "wrong_sequence", "malformed"] {
        let server = server(response(), |_| {}).await;
        let (node_end, verifier_end) = link(move |from_node, kind, payload| {
            if from_node || kind != wire::OPENING {
                return Verdict::Pass;
            }
            let mut bytes = payload.to_vec();
            match attack {
                "withheld" => return Verdict::Skip,
                "wrong_key" => bytes[3] ^= 1,
                "wrong_sequence" => bytes[35] ^= 1,
                _ => bytes.truncate(20),
            }
            Verdict::Replace(bytes)
        });
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let (response_at_node, outcome) = run(server.roots.clone(), node_end, verifier_end, tcp).await;
        assert!(outcome.is_ok(), "{attack}");
        let error = format!("{:#}", response_at_node.expect_err(attack));
        let expected = if attack == "withheld" { node::UNOPENED } else { node::MISUSE };
        assert!(error.starts_with(expected), "{attack}: {error}");
        assert!(attack != "withheld" || !error.contains(node::MISUSE), "{attack}: {error}");
    }
}

#[tokio::test]
async fn a_verifier_that_seals_and_then_vanishes_is_reported_unopened_not_as_misuse() {
    let server = server(response(), |_| {}).await;
    let (node_end, verifier_end) = link(|from_node, kind, payload| {
        if !from_node && kind == wire::MATERIAL {
            return Verdict::Last(payload.to_vec());
        }
        Verdict::Pass
    });
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let (response_at_node, _) = run(server.roots.clone(), node_end, verifier_end, tcp).await;
    let error = format!("{:#}", response_at_node.expect_err("record sent, verifier gone"));
    assert!(error.contains(node::UNOPENED) && !error.contains(node::MISUSE), "{error}");
}

#[tokio::test]
async fn a_session_that_breaks_off_after_the_record_went_out_is_reported_unopened() {
    let stray: [(&str, u8, &[u8]); 5] = [
        ("handshake after the record", wire::TO_SERVER, &[0x17, 3, 3, 0, 1, 0]),
        ("second material", wire::MATERIAL, &[0; 8]),
        ("base-OT choice", wire::CO_CHOOSE, &[0; 8]),
        ("web failure", wire::FAILED, br#"{"reason":"session_timeout"}"#),
        ("web outcome", wire::OUTCOME, b"{}"),
    ];
    for (case, kind, payload) in stray {
        let server = server(response(), |_| {}).await;
        let (node_end, verifier_end) = link(move |from_node, frame, _| {
            if !from_node && frame == wire::MATERIAL {
                return Verdict::Also(vec![(kind, payload.to_vec())]);
            }
            Verdict::Pass
        });
        let tcp = TcpStream::connect(server.addr).await.unwrap();
        let (response_at_node, _) = run(server.roots.clone(), node_end, verifier_end, tcp).await;
        let error = format!("{:#}", response_at_node.expect_err(case));
        assert!(error.starts_with(node::UNOPENED) && !error.contains(node::MISUSE), "{case}: {error}");
    }
}

#[tokio::test]
async fn an_x_session_whose_verifier_keeps_the_opening_until_the_deadline_is_unopened() {
    const DEADLINE: Duration = Duration::from_secs(10);
    let server = server(response(), |_| {}).await;
    let (node_end, node_far) = tokio::io::duplex(2 << 20);
    let (verifier_end, verifier_far) = tokio::io::duplex(2 << 20);
    let withheld = Arc::new(AtomicBool::new(false));
    let saw = withheld.clone();
    let held = tokio::spawn(async move {
        let (mut from_node, mut to_node) = tokio::io::split(node_far);
        let (mut from_verifier, mut to_verifier) = tokio::io::split(verifier_far);
        let up = async {
            while let Ok((kind, payload)) = wire::recv(&mut from_node).await {
                let _ = wire::send(&mut to_verifier, kind, &payload).await;
            }
            let _ = to_verifier.shutdown().await;
        };
        let down = async {
            while let Ok((kind, payload)) = wire::recv(&mut from_verifier).await {
                if kind == wire::OPENING {
                    saw.store(true, Ordering::SeqCst);
                }
                if kind != wire::OPENING && kind != wire::DONE {
                    let _ = wire::send(&mut to_node, kind, &payload).await;
                }
            }
            std::future::pending::<()>().await
        };
        tokio::join!(up, down);
    });
    let config = verifier::tls_config(server.roots.clone()).unwrap();
    let verifier = tokio::spawn(async move {
        verifier::run(&mut verifier::Conn::new(verifier_end), config, xpolicy::HOST, verifier::authorize_x).await
    });
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let raw = request();
    let started = std::time::Instant::now();
    let result = within(node::x_session(
        &mut node::RelayConn::new(node_end),
        tcp,
        &raw,
        xpolicy::HOST,
        DEADLINE,
        &crate::diagnostics::Trace::new(),
    ))
    .await;
    assert!(within(verifier).await.unwrap().is_ok());
    held.abort();
    assert!(withheld.load(Ordering::SeqCst), "the verifier never sent its opening");
    let error = format!("{:#}", result.expect_err("no opening, no response"));
    assert!(started.elapsed() >= DEADLINE, "{error}");
    assert!(
        error.starts_with(node::UNOPENED) && error.contains("timed out") && !error.contains(node::MISUSE),
        "{error}"
    );
}

#[tokio::test]
async fn a_response_cannot_be_carried_into_another_session() {
    let server = server(response(), |_| {}).await;
    let recorded = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let log = recorded.clone();
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let to_server = path(tcp, move |from_node, _, record| {
        if !from_node {
            log.lock().unwrap().push(record.to_vec());
        }
        Verdict::Pass
    });
    let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
    let (first, outcome) = run(server.roots.clone(), node_end, verifier_end, to_server).await;
    assert!(first.is_ok() && outcome.is_ok());

    let replay: Vec<u8> = recorded.lock().unwrap().concat();
    let (mut node_end, verifier_end) = tokio::io::duplex(2 << 20);
    let config = verifier::tls_config(server.roots.clone()).unwrap();
    let verifier = tokio::spawn(async move {
        within(verifier::run(
            &mut verifier::Conn::new(verifier_end),
            config,
            xpolicy::HOST,
            verifier::authorize_x,
        ))
        .await
    });
    wire::send(&mut node_end, wire::HELLO, b"{\"version\":1,\"transfers\":0,\"transport\":2}")
        .await
        .unwrap();
    for chunk in replay.chunks(wire::CHUNK) {
        if wire::send(&mut node_end, wire::FROM_SERVER, chunk).await.is_err() {
            break;
        }
    }
    assert!(verifier.await.unwrap().is_err(), "verifier accepted another session's records");
}

#[tokio::test]
async fn malformed_or_oversized_hellos_and_stray_frames_end_the_session() {
    let server = server(response(), |_| {}).await;
    for hello in [
        &b"{\"version\":2,\"transfers\":0,\"transport\":2}"[..],
        b"{\"version\":1,\"transfers\":999999,\"transport\":2,\"request_bytes\":100}",
        b"{\"version\":1,\"transfers\":64,\"transport\":2}",
        b"{\"version\":1}",
        b"not json",
        b"{\"version\":1,\"transfers\":0,\"transport\":2,\"extra\":1}",
        b"{\"version\":1,\"transfers\":0}",
        b"{\"version\":1,\"transfers\":0,\"transport\":1}",
    ] {
        let (mut node_end, verifier_end) = tokio::io::duplex(1 << 16);
        wire::send(&mut node_end, wire::HELLO, hello).await.unwrap();
        let config = verifier::tls_config(server.roots.clone()).unwrap();
        assert!(
            within(verifier::run(
                &mut verifier::Conn::new(verifier_end),
                config,
                xpolicy::HOST,
                verifier::authorize_x
            ))
            .await
            .is_err()
        );
    }
    for stray in [
        wire::KOS_CHECK,
        wire::CO_PAYLOAD,
        wire::KOS_EXTEND,
        wire::CO_SETUP,
        wire::SERVER_EOF,
        wire::MATERIAL,
        wire::SEALING_ZK,
    ] {
        let (mut node_end, verifier_end) = tokio::io::duplex(1 << 16);
        wire::send(&mut node_end, wire::HELLO, b"{\"version\":1,\"transfers\":0,\"transport\":2}")
            .await
            .unwrap();
        wire::send(&mut node_end, stray, &[]).await.unwrap();
        let config = verifier::tls_config(server.roots.clone()).unwrap();
        assert!(
            within(verifier::run(
                &mut verifier::Conn::new(verifier_end),
                config,
                xpolicy::HOST,
                verifier::authorize_x
            ))
            .await
            .is_err(),
            "frame {stray}"
        );
    }
    let (mut node_end, verifier_end) = tokio::io::duplex(1 << 16);
    wire::send(&mut node_end, wire::REQUEST, &[0; 8]).await.unwrap();
    let config = verifier::tls_config(server.roots.clone()).unwrap();
    assert!(
        within(verifier::run(
            &mut verifier::Conn::new(verifier_end),
            config,
            xpolicy::HOST,
            verifier::authorize_x
        ))
        .await
        .is_err()
    );
}

#[test]
fn split_tag_inputs_are_bound_to_the_request_layout() {
    let material = tag::Material {
        ciphertext: vec![0; 10],
        masked: vec![[0; 16]; 8],
        tag_share: [0; 16],
        masked_mac: vec![[0; 16]; 8],
        tag_mac_share: [0; 16],
    };
    let dual = [([0u8; 16], [0u8; 16]); 8];
    assert!(tag::node_record(&material, &[2..3], b"x", &dual).is_ok());
    assert!(tag::node_record(&material, &[2..3], b"xy", &dual).is_err());
    assert!(tag::node_record(&material, &[2..4], b"xy", &dual).is_err());
    assert!(tag::node_record(&material, &[9..10], b"x", &dual).is_err());
}

#[tokio::test]
#[ignore = "bounded unpaid local relay profile; run explicitly"]
async fn benchmark_synthetic_relay_latency() {
    use crate::diagnostics::{Phase, Trace};

    fn median(values: &mut [f64]) -> f64 {
        values.sort_by(f64::total_cmp);
        (values[values.len() / 2 - 1] + values[values.len() / 2]) / 2.0
    }

    async fn forward<R, W>(mut reader: R, mut writer: W, delay: Duration)
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        while let Ok((kind, bytes)) = wire::recv(&mut reader).await {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if wire::send(&mut writer, kind, &bytes).await.is_err() {
                break;
            }
        }
    }

    let server = server(response(), |_| {}).await;
    let config = verifier::tls_config(server.roots.clone()).unwrap();
    for delay_ms in [0, 25] {
        let mut durations = Vec::new();
        let mut phases = std::collections::BTreeMap::<String, Vec<f64>>::new();
        for _ in 0..6 {
            let trace = Trace::new();
            let started = std::time::Instant::now();
            let tcp = trace
                .measure(Phase::XTcpConnect, async {
                    let tcp = TcpStream::connect(server.addr).await?;
                    tcp.set_nodelay(true)?;
                    anyhow::Ok(tcp)
                })
                .await
                .unwrap();
            let (node_end, node_far) = tokio::io::duplex(2 << 20);
            let (verifier_end, verifier_far) = tokio::io::duplex(2 << 20);
            let (from_node, to_node) = tokio::io::split(node_far);
            let (from_verifier, to_verifier) = tokio::io::split(verifier_far);
            let delay = Duration::from_millis(delay_ms);
            let up = tokio::spawn(forward(from_node, to_verifier, delay));
            let down = tokio::spawn(forward(from_verifier, to_node, delay));
            let node_trace = trace.clone();
            let node = tokio::spawn(async move {
                let raw = request();
                node_trace
                    .measure(Phase::RelaySession, node::session_observed(node_end, tcp, &raw, xpolicy::HOST, &node_trace))
                    .await
            });
            let result = within(verifier::run(
                &mut verifier::Conn::new(verifier_end),
                config.clone(),
                xpolicy::HOST,
                verifier::authorize_x,
            ))
            .await
            .unwrap();
            let received = within(node).await.unwrap().unwrap();
            up.abort();
            down.abort();
            assert_eq!(received, response());
            assert_eq!(result.received, received);
            assert_eq!(server.seen.lock().unwrap().as_deref(), Some(request().as_slice()));
            durations.push(started.elapsed().as_secs_f64() * 1000.0);
            let snapshot = serde_json::to_value(trace.snapshot()).unwrap();
            for span in snapshot["spans"].as_array().unwrap() {
                if span["duration_ms"].as_u64().unwrap() > 0 {
                    phases
                        .entry(span["phase"].as_str().unwrap().to_owned())
                        .or_default()
                        .push(span["duration_ms"].as_u64().unwrap() as f64);
                }
            }
        }
        let p50 = median(&mut durations);
        println!(
            "synthetic_relay_profile control_frame_delay_ms={delay_ms} samples=6 median_ms={p50:.3} max_ms={:.3}",
            durations[5]
        );
        for (phase, mut values) in phases {
            if values.len() == 6 {
                println!(
                    "synthetic_relay_phase control_frame_delay_ms={delay_ms} phase={phase} samples=6 median_ms={:.3}",
                    median(&mut values)
                );
            }
        }
    }
}

#[tokio::test]
#[ignore]
async fn live_x_accepts_the_jointly_sealed_record() {
    let csrf = "0f".repeat(80);
    let raw = format!(
        "GET /i/api/graphql/qid_1/UserByScreenName?features=%7B%7D&variables=%7B%22screen_name%22%3A%22x%22%7D HTTP/1.1\r\nHost: x.com\r\nAccept-Encoding: gzip\r\nX-Csrf-Token: {csrf}\r\nCookie: auth_token={}; ct0={csrf}\r\nConnection: close\r\n\r\n",
        "0".repeat(40)
    )
    .into_bytes();
    let (node_end, verifier_end) = tokio::io::duplex(2 << 20);
    let config = verifier::production_tls_config().unwrap();
    let tcp = TcpStream::connect((xpolicy::HOST, 443)).await.unwrap();
    let started = std::time::Instant::now();
    let node = tokio::spawn(async move { node::session(node_end, tcp, &raw, xpolicy::HOST).await });
    let outcome = within(verifier::run(
        &mut verifier::Conn::new(verifier_end),
        config,
        xpolicy::HOST,
        verifier::authorize_x,
    ))
    .await;
    let response = within(node).await.unwrap();
    match (&outcome, &response) {
        (Ok(outcome), Ok(_)) => {
            let head = String::from_utf8_lossy(&outcome.received[..outcome.received.len().min(200)]).replace("\r\n", " | ");
            println!("verified {} response bytes in {:?}: {head}", outcome.received.len(), started.elapsed());
        }
        _ => panic!("verifier: {:?}\nsupplier: {:?}", outcome.as_ref().err(), response.as_ref().err()),
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum End {
    Close,
    Drop,
    Wait,
}

pub(crate) type Respond = Arc<dyn Fn(&[u8]) -> (Vec<u8>, End) + Send + Sync>;

pub(crate) async fn web_origin(respond: Respond, tls12_only: bool) -> Server {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["example.com".to_owned(), "www.example.com".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &ca_key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into())
        .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(None));
    let record = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, respond, record) = (acceptor.clone(), respond.clone(), record.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut chunk).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let (response, end) = respond(&request);
                *record.lock().unwrap() = Some(request);
                let _ = tls.write_all(&response).await;
                let _ = tls.flush().await;
                match end {
                    End::Close => {
                        let _ = tls.shutdown().await;
                    }
                    End::Drop => {
                        let (mut tcp, _) = tls.into_inner();
                        let _ = tcp.shutdown().await;
                    }
                    End::Wait => {
                        let _ = tls.read(&mut chunk).await;
                    }
                }
            });
        }
    });
    Server { addr, roots, seen }
}

fn exactly(request: &[u8]) -> impl Fn(&[u8]) -> Result<()> + '_ {
    move |public| {
        if public == request {
            Ok(())
        } else {
            anyhow::bail!("request is not the hop's canonical request")
        }
    }
}

pub(crate) fn web_headers() -> Vec<crate::webpolicy::Header> {
    let vectors: serde_json::Value = serde_json::from_str(include_str!("../../../api/web-vectors.json")).unwrap();
    serde_json::from_value(vectors["default_headers"].clone()).unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn web_hop<X>(
    roots: RootCertStore,
    node_end: DuplexStream,
    verifier_end: DuplexStream,
    to_server: X,
    url: &str,
    node_raw: Vec<u8>,
    node_host: &str,
    max: usize,
) -> (Result<node::HopOutcome>, Result<verifier::WebOutcome>)
where
    X: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = verifier::tls_config(roots).unwrap();
    let (url, host) = (url.to_owned(), node_host.to_owned());
    let node = {
        let url = url.clone();
        tokio::spawn(async move {
            node::web_session(node_end, to_server, &node_raw, &host, 0, &url, &crate::diagnostics::Trace::new()).await
        })
    };
    let request = crate::webpolicy::request(&url, &web_headers());
    let server_name = crate::webpolicy::url_host(&url).to_owned();
    let bodies = BodyDir::new();
    let outcome = within(verifier::run_web(
        verifier_end,
        config,
        &server_name,
        exactly(&request),
        crate::webpolicy::Framer::new(max),
        bodies.file(),
        |outcome| Ok(serde_json::to_vec(&serde_json::json!({"hop":0,"url":url,"status_code":outcome.response.status,"final":true})).unwrap()),
    ))
    .await;
    (within(node).await.unwrap(), outcome)
}

fn page(response: &'static [u8], end: End) -> Respond {
    Arc::new(move |_| (response.to_vec(), end))
}

#[tokio::test]
async fn a_web_hop_reaches_the_verifier_and_only_its_outcome_reaches_the_supplier() {
    const PAGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<p>secret</p>";
    let origin = web_origin(page(PAGE, End::Wait), false).await;
    let to_node = Arc::new(Mutex::new(Vec::new()));
    let log = to_node.clone();
    let (node_end, verifier_end) = link(move |from_node, kind, payload| {
        if !from_node && kind != wire::TO_SERVER {
            log.lock().unwrap().push((kind, payload.to_vec()));
        }
        Verdict::Pass
    });
    let url = "https://example.com/a?b=1";
    let raw = crate::webpolicy::request(url, &web_headers());
    let tcp = TcpStream::connect(origin.addr).await.unwrap();
    let (node_result, outcome) = web_hop(origin.roots.clone(), node_end, verifier_end, tcp, url, raw.clone(), "example.com", 1 << 20).await;
    let outcome = outcome.unwrap();
    let reported = node_result.unwrap();
    assert_eq!(
        (reported.hop, reported.url.as_str(), reported.status_code, reported.is_final, reported.next_url),
        (0, url, 200, true, None)
    );
    assert_eq!(origin.seen.lock().unwrap().as_deref(), Some(&raw[..]));
    assert_eq!(outcome.sent, raw);
    assert_eq!(
        (outcome.response.status, outcome.body.as_slice(), outcome.response.received, outcome.response.body_bytes),
        (200, &b"<p>secret</p>"[..], PAGE.len(), 13)
    );
    assert_eq!(outcome.tls.alpn.as_deref(), Some("http/1.1"));
    let frames = to_node.lock().unwrap();
    let kinds: Vec<u8> = frames.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds, [wire::MATERIAL, wire::OPENING, wire::OUTCOME, wire::DONE]);
    assert!(!frames.iter().any(|(_, payload)| payload.windows(6).any(|w| w == b"secret")));
}

#[tokio::test]
async fn a_web_hop_the_verifier_fails_before_opening_its_record_is_unopened_not_misuse() {
    let origin = web_origin(page(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", End::Wait), false).await;
    let (node_end, verifier_end) = link(|from_node, kind, _| {
        if !from_node && kind == wire::MATERIAL {
            return Verdict::Also(vec![(wire::FAILED, br#"{"reason":"session_timeout"}"#.to_vec())]);
        }
        Verdict::Pass
    });
    let url = "https://example.com/";
    let tcp = TcpStream::connect(origin.addr).await.unwrap();
    let (node_result, _) = web_hop(
        origin.roots.clone(),
        node_end,
        verifier_end,
        tcp,
        url,
        crate::webpolicy::request(url, &web_headers()),
        "example.com",
        1 << 20,
    )
    .await;
    let error = format!("{:#}", node_result.err().unwrap_or_else(|| panic!("the supplier reported a hop")));
    assert!(
        error.starts_with(node::UNOPENED) && error.contains("session_timeout") && !error.contains(node::MISUSE),
        "{error}"
    );
}

#[tokio::test]
async fn a_web_hop_that_breaks_off_after_the_record_went_out_is_unopened() {
    let stray: [(&str, u8, &[u8]); 3] = [
        ("page plaintext", wire::PLAIN, b"ok"),
        (
            "outcome before the opening",
            wire::OUTCOME,
            br#"{"hop":0,"url":"https://example.com/","status_code":200,"final":true,"next_url":null}"#,
        ),
        ("handshake after the record", wire::TO_SERVER, &[0x17, 3, 3, 0, 1, 0]),
    ];
    for (case, kind, payload) in stray {
        let origin = web_origin(page(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", End::Wait), false).await;
        let (node_end, verifier_end) = link(move |from_node, frame, _| {
            if !from_node && frame == wire::MATERIAL {
                return Verdict::Also(vec![(kind, payload.to_vec())]);
            }
            Verdict::Pass
        });
        let url = "https://example.com/";
        let tcp = TcpStream::connect(origin.addr).await.unwrap();
        let (node_result, _) = web_hop(
            origin.roots.clone(),
            node_end,
            verifier_end,
            tcp,
            url,
            crate::webpolicy::request(url, &web_headers()),
            "example.com",
            1 << 20,
        )
        .await;
        let error = format!("{:#}", node_result.err().unwrap_or_else(|| panic!("{case}: the supplier reported a hop")));
        assert!(error.starts_with(node::UNOPENED) && !error.contains(node::MISUSE), "{case}: {error}");
    }
}

#[tokio::test]
async fn a_web_supplier_refuses_plaintext_a_missing_or_wrong_outcome_and_another_host() {
    const PAGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    for attack in [
        "plain",
        "no_outcome",
        "outcome_hop",
        "outcome_url",
        "outcome_early",
        "two_outcomes",
        "other_host",
    ] {
        let origin = web_origin(page(PAGE, End::Wait), false).await;
        let (node_end, verifier_end) = link(move |from_node, kind, payload| {
            if from_node {
                return Verdict::Pass;
            }
            let mut changed: serde_json::Value = if kind == wire::OUTCOME {
                serde_json::from_slice(payload).unwrap()
            } else {
                serde_json::Value::Null
            };
            match (attack, kind) {
                ("plain", wire::MATERIAL) => Verdict::Also(vec![(wire::PLAIN, b"ok".to_vec())]),
                ("no_outcome", wire::OUTCOME) => Verdict::Skip,
                ("outcome_hop", wire::OUTCOME) => {
                    changed["hop"] = 1.into();
                    Verdict::Replace(serde_json::to_vec(&changed).unwrap())
                }
                ("outcome_url", wire::OUTCOME) => {
                    changed["url"] = "https://example.com/other".into();
                    Verdict::Replace(serde_json::to_vec(&changed).unwrap())
                }
                ("outcome_early", wire::MATERIAL) => {
                    Verdict::Also(vec![(wire::OUTCOME, br#"{"hop":0,"url":"https://example.com/","status_code":200,"final":true}"#.to_vec())])
                }
                ("two_outcomes", wire::OUTCOME) => Verdict::Also(vec![(wire::OUTCOME, payload.to_vec())]),
                _ => Verdict::Pass,
            }
        });
        let url = "https://example.com/";
        let host = if attack == "other_host" { "www.example.com" } else { "example.com" };
        let tcp = TcpStream::connect(origin.addr).await.unwrap();
        let (node_result, outcome) = web_hop(
            origin.roots.clone(),
            node_end,
            verifier_end,
            tcp,
            url,
            crate::webpolicy::request(url, &web_headers()),
            host,
            1 << 20,
        )
        .await;
        let error = format!("{:#}", node_result.err().unwrap_or_else(|| panic!("{attack}: supplier accepted")));
        let expected = match attack {
            "plain" => "plaintext",
            "no_outcome" => "without reporting the hop",
            "outcome_hop" | "outcome_url" => "outcome mismatch",
            "outcome_early" | "two_outcomes" => "before opening its request record, or twice",
            _ => "ClientHello for this hop's host",
        };
        assert!(error.contains(expected), "{attack}: {error}");
        assert!(!error.contains("example.com"), "{attack}: {error}");
        if attack == "other_host" {
            assert!(outcome.is_err() && origin.seen.lock().unwrap().is_none());
        }
    }
}

#[tokio::test]
async fn a_web_verifier_authorizes_only_the_canonical_request_and_classifies_failures() {
    let url = "https://example.com/";
    let honest = crate::webpolicy::request(url, &web_headers());
    let mut other = honest.clone();
    other[5] = b'x';
    let cases: Vec<(&str, Respond, bool, Vec<u8>, usize, Failure)> = vec![
        (
            "tampered request",
            page(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", End::Wait),
            false,
            other,
            1 << 20,
            Failure::RequestRejected,
        ),
        (
            "tls 1.2",
            page(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", End::Wait),
            true,
            honest.clone(),
            1 << 20,
            Failure::TlsFailed,
        ),
        (
            "too large",
            page(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", End::Wait),
            false,
            honest.clone(),
            80,
            Failure::PageTooLarge,
        ),
        (
            "bad head",
            page(b"HTTP/1.1 200 OK\r\nNo colon here\r\n\r\n", End::Wait),
            false,
            honest.clone(),
            1 << 20,
            Failure::ResponseInvalid,
        ),
        (
            "cut short",
            page(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", End::Close),
            false,
            honest.clone(),
            1 << 20,
            Failure::ServerClosed,
        ),
        (
            "bare eof",
            page(b"HTTP/1.1 200 OK\r\n\r\nno length", End::Drop),
            false,
            honest.clone(),
            1 << 20,
            Failure::ServerClosed,
        ),
    ];
    for (case, respond, tls12, raw, max, failure) in cases {
        let origin = web_origin(respond, tls12).await;
        let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
        let tcp = TcpStream::connect(origin.addr).await.unwrap();
        let (node_result, outcome) = web_hop(origin.roots.clone(), node_end, verifier_end, tcp, url, raw, "example.com", max).await;
        let error = outcome.err().unwrap_or_else(|| panic!("{case}: verifier accepted"));
        assert_eq!(Failure::of(&error), failure, "{case}: {error:#}");
        assert!(node_result.is_err(), "{case}");
        if failure == Failure::RequestRejected || failure == Failure::TlsFailed {
            assert!(origin.seen.lock().unwrap().is_none(), "{case}: a request reached the origin");
        }
        let node_error = format!("{:#}", node_result.err().unwrap());
        assert!(
            !node_error.contains(node::MISUSE) && !node_error.contains(node::UNOPENED),
            "{case}: {node_error}"
        );
    }
}

#[tokio::test]
async fn a_close_delimited_page_completes_on_close_notify_and_keeps_its_encoding() {
    let origin = web_origin(page(b"HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x00binary", End::Close), false).await;
    let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
    let tcp = TcpStream::connect(origin.addr).await.unwrap();
    let url = "https://www.example.com/";
    let (node_result, outcome) = web_hop(
        origin.roots.clone(),
        node_end,
        verifier_end,
        tcp,
        url,
        crate::webpolicy::request(url, &web_headers()),
        "www.example.com",
        1 << 20,
    )
    .await;
    let outcome = outcome.unwrap();
    assert!(node_result.is_ok());
    assert_eq!(
        (outcome.response.framing, outcome.body.as_slice()),
        (crate::webpolicy::Framing::Close, &b"\x1f\x8b\x08\x00binary"[..])
    );
}

#[tokio::test]
async fn a_web_session_refuses_hidden_bytes() {
    let origin = web_origin(page(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", End::Wait), false).await;
    let (node_end, verifier_end) = tokio::io::duplex(2 << 20);
    let supplier = tokio::spawn(rogue_supplier(origin.addr, node_end, 64, 128, vec![]));
    let url = "https://example.com/";
    let request = crate::webpolicy::request(url, &web_headers());
    let bodies = BodyDir::new();
    let error = within(verifier::run_web(
        verifier_end,
        verifier::tls_config(origin.roots.clone()).unwrap(),
        "example.com",
        exactly(&request),
        crate::webpolicy::Framer::new(1 << 20),
        bodies.file(),
        |_| Ok(Vec::new()),
    ))
    .await
    .err()
    .unwrap();
    assert_eq!(Failure::of(&error), Failure::RequestRejected);
    assert_eq!(within(supplier).await.unwrap(), 0);
}

async fn browser_hop(origin: &Server, node_raw: Vec<u8>) -> (Result<node::HopOutcome>, Result<verifier::WebOutcome>) {
    use crate::webpolicy::{self, fixtures::browser_payload};
    let url = "https://example.com/";
    let job = webpolicy::validate_job(&browser_payload(url)).unwrap();
    let (node_end, verifier_end) = link(|_, _, _| Verdict::Pass);
    let tcp = TcpStream::connect(origin.addr).await.unwrap();
    let node = tokio::spawn(async move {
        node::web_session(node_end, tcp, &node_raw, "example.com", 0, url, &crate::diagnostics::Trace::new()).await
    });
    let config = verifier::tls_config(origin.roots.clone()).unwrap();
    let bodies = BodyDir::new();
    let outcome = within(verifier::run_web(
        verifier_end,
        config,
        "example.com",
        |public| webpolicy::authorize(&job, url, public).map(drop),
        webpolicy::Framer::new(1 << 20),
        bodies.file(),
        |outcome| Ok(serde_json::to_vec(&serde_json::json!({"hop":0,"url":url,"status_code":outcome.response.status,"final":true})).unwrap()),
    ))
    .await;
    (within(node).await.unwrap(), outcome)
}

#[tokio::test]
async fn a_browser_hop_seals_the_nodes_user_agent_and_clearance_cookies() {
    use crate::webpolicy::{
        self,
        fixtures::{CLEARANCE, DARWIN_UA, LINUX_UA, browser_payload},
    };
    let headers = webpolicy::validate_job(&browser_payload("https://example.com/")).unwrap().headers;
    for (ua, cookie) in [(DARWIN_UA, Some(CLEARANCE)), (LINUX_UA, None)] {
        let origin = web_origin(page(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", End::Wait), false).await;
        let raw = webpolicy::request_with_node("https://example.com/", &headers, ua, cookie);
        let (node_result, outcome) = browser_hop(&origin, raw.clone()).await;
        let outcome = outcome.unwrap();
        assert!(node_result.unwrap().is_final);
        assert_eq!(outcome.sent, raw);
        assert_eq!(origin.seen.lock().unwrap().as_deref(), Some(&raw[..]));
    }
}

#[tokio::test]
async fn a_browser_verifier_refuses_every_other_form_before_the_origin_sees_it() {
    for (case, raw) in crate::webpolicy::fixtures::browser_refusals() {
        let origin = web_origin(page(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", End::Wait), false).await;
        let (node_result, outcome) = browser_hop(&origin, raw).await;
        let error = outcome.err().unwrap_or_else(|| panic!("{case}: verifier accepted"));
        assert_eq!(Failure::of(&error), Failure::RequestRejected, "{case}: {error:#}");
        assert!(origin.seen.lock().unwrap().is_none(), "{case}: a request reached the origin");
        let node_error = format!("{:#}", node_result.err().unwrap_or_else(|| panic!("{case}: supplier reported a hop")));
        assert!(!node_error.contains(node::MISUSE), "{case}: {node_error}");
    }
}

#[tokio::test]
#[ignore]
async fn live_web_hop_is_verified() {
    let url = std::env::var("SCARLETT_TEST_WEB_URL").unwrap_or_else(|_| "https://example.com/".into());
    let url = crate::webpolicy::canonical_url(&url).unwrap();
    let host = crate::webpolicy::url_host(&url).to_owned();
    let raw = crate::webpolicy::request(&url, &web_headers());
    let (node_end, verifier_end) = tokio::io::duplex(2 << 20);
    let config = verifier::tls_config(verifier::mozilla_roots().unwrap()).unwrap();
    let tcp = TcpStream::connect((host.as_str(), 443)).await.unwrap();
    let started = std::time::Instant::now();
    let node = {
        let (raw, host, url) = (raw.clone(), host.clone(), url.clone());
        tokio::spawn(async move {
            node::web_session(node_end, tcp, &raw, &host, 0, &url, &crate::diagnostics::Trace::new()).await
        })
    };
    let bodies = BodyDir::new();
    let outcome = within(verifier::run_web(
        verifier_end,
        config,
        &host,
        exactly(&raw),
        crate::webpolicy::Framer::new(crate::webpolicy::PAGE_MAX),
        bodies.file(),
        |outcome| Ok(serde_json::to_vec(&serde_json::json!({"hop":0,"url":url,"status_code":outcome.response.status,"final":true})).unwrap()),
    ))
    .await;
    let reported = within(node).await.unwrap();
    match (&outcome, &reported) {
        (Ok(outcome), Ok(reported)) => println!(
            "verified HTTP {} ({}) framing {} body {} bytes, received {} bytes, alpn {:?}, in {:?}",
            outcome.response.status,
            reported.status_code,
            outcome.response.framing.name(),
            outcome.response.body_bytes,
            outcome.response.received,
            outcome.tls.alpn,
            started.elapsed()
        ),
        _ => panic!(
            "verifier: {:?}\nsupplier: {:?}",
            outcome.as_ref().err(),
            reported.as_ref().err()
        ),
    }
}

async fn kept_hop(
    conn: &mut verifier::Conn<DuplexStream>,
    roots: RootCertStore,
    url: &str,
    keep: bool,
    bodies: &BodyDir,
) -> Result<crate::webpolicy::Response> {
    let request = crate::webpolicy::request(url, &web_headers());
    let mut reader = verifier::WebReader::new(crate::webpolicy::Framer::new(1 << 20), bodies.file());
    let mut clock = verifier::HopClock::new(verifier::Timing::WEB, std::time::Instant::now() + crate::webpolicy::HOP_LIMIT);
    let host = crate::webpolicy::url_host(url).to_owned();
    match verifier::web_session(conn, verifier::tls_config(roots)?, &host, exactly(&request), &mut reader, &mut clock).await {
        Ok(_) => {
            let (response, stored) = reader.finish().await?;
            if let Some(stored) = stored {
                stored.commit();
            }
            let frame = serde_json::to_vec(&serde_json::json!({"hop":0,"url":url,"status_code":response.status,"final":true}))?;
            conn.done(Some(&frame), keep).await?;
            Ok(response)
        }
        Err(e) => {
            let _ = conn.refuse(Failure::of(&e).reason()).await;
            Err(e)
        }
    }
}

#[tokio::test]
async fn sessions_on_one_connection_share_no_state_and_a_failure_closes_it() {
    const FIRST: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
    const SECOND: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond";
    let (a, b) = (
        web_origin(page(FIRST, End::Wait), false).await,
        web_origin(page(SECOND, End::Wait), false).await,
    );
    let mut roots = a.roots.clone();
    roots.roots.extend(b.roots.roots.iter().cloned());
    let (node_end, verifier_end) = tokio::io::duplex(2 << 20);
    let bodies = BodyDir::new();
    let verifier_side = tokio::spawn(async move {
        let mut conn = verifier::Conn::new(verifier_end);
        let mut wait = verifier::TokenWait::fresh(Duration::from_secs(10), Duration::from_secs(60));
        let mut served = Vec::new();
        for (i, url) in ["https://example.com/", "https://www.example.com/", "https://example.com/"]
            .into_iter()
            .enumerate()
        {
            let Ok(Some(token)) = conn.next_token(&mut wait, i > 0).await else { break };
            let result = kept_hop(&mut conn, roots.clone(), url, true, &bodies).await;
            let failed = result.is_err();
            served.push((token, result.map(|response| (response.status, response.body_bytes, response.received))));
            if failed {
                break;
            }
            wait = verifier::TokenWait::after_session(Duration::from_secs(60));
        }
        served
    });

    let trace = crate::diagnostics::Trace::new();
    let mut conn = node::RelayConn::new(node_end);
    let flight = Arc::new(Mutex::new(Vec::new()));
    let log = flight.clone();
    let to_a = path(TcpStream::connect(a.addr).await.unwrap(), move |from_client, _, record| {
        if !from_client {
            log.lock().unwrap().extend_from_slice(record);
        }
        Verdict::Pass
    });
    let first = "https://example.com/";
    conn.present(&"1".repeat(64)).await.unwrap();
    let (outcome, keep) = within(node::web_session_on(
        &mut conn,
        to_a,
        &crate::webpolicy::request(first, &web_headers()),
        "example.com",
        0,
        first,
        &node::Sealing::default(),
        &trace,
    ))
    .await
    .unwrap();
    assert_eq!((outcome.status_code, outcome.is_final, keep), (200, true, true));

    let second = "https://www.example.com/";
    conn.present(&"2".repeat(64)).await.unwrap();
    let (outcome, keep) = within(node::web_session_on(
        &mut conn,
        TcpStream::connect(b.addr).await.unwrap(),
        &crate::webpolicy::request(second, &web_headers()),
        "www.example.com",
        0,
        second,
        &node::Sealing::default(),
        &trace,
    ))
    .await
    .unwrap();
    assert_eq!((outcome.status_code, outcome.url.as_str(), keep), (200, second, true));

    conn.present(&"3".repeat(64)).await.unwrap();
    let (replay, mut far) = tokio::io::duplex(2 << 20);
    let recorded = flight.lock().unwrap().clone();
    tokio::spawn(async move {
        let mut hello = [0u8; 5];
        if far.read_exact(&mut hello).await.is_ok() {
            let _ = far.write_all(&recorded).await;
        }
        let mut rest = [0u8; 4096];
        while matches!(far.read(&mut rest).await, Ok(n) if n > 0) {}
    });
    let error = within(node::web_session_on(
        &mut conn,
        replay,
        &crate::webpolicy::request(first, &web_headers()),
        "example.com",
        0,
        first,
        &node::Sealing::default(),
        &trace,
    ))
    .await
    .err()
    .unwrap();
    assert_eq!(error.downcast_ref::<node::Refused>(), Some(&node::Refused("tls_failed")), "{error:#}");
    assert!(!format!("{error:#}").contains(node::MISUSE));
    let served = within(verifier_side).await.unwrap();
    assert!(conn.check_idle().is_err());
    let _ = conn.present(&"4".repeat(64)).await;
    let fourth = within(node::web_session_on(
        &mut conn,
        TcpStream::connect(a.addr).await.unwrap(),
        &crate::webpolicy::request(first, &web_headers()),
        "example.com",
        0,
        first,
        &node::Sealing::default(),
        &trace,
    ))
    .await;
    assert!(fourth.is_err());

    assert_eq!(served.len(), 3);
    let tokens: Vec<&str> = served.iter().map(|(token, _)| token.as_str()).collect();
    assert_eq!(tokens, ["1".repeat(64), "2".repeat(64), "3".repeat(64)]);
    assert_eq!(served[0].1.as_ref().unwrap(), &(200, 5, FIRST.len()));
    assert_eq!(served[1].1.as_ref().unwrap(), &(200, 6, SECOND.len()));
    assert_eq!(Failure::of(served[2].1.as_ref().unwrap_err()), Failure::TlsFailed);
    assert_eq!(
        a.seen.lock().unwrap().as_deref(),
        Some(&crate::webpolicy::request(first, &web_headers())[..])
    );
    assert_eq!(
        b.seen.lock().unwrap().as_deref(),
        Some(&crate::webpolicy::request(second, &web_headers())[..])
    );
}

#[tokio::test]
async fn a_verifier_that_does_not_keep_the_connection_ends_it_after_done() {
    const PAGE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let origin = web_origin(page(PAGE, End::Wait), false).await;
    let (node_end, verifier_end) = tokio::io::duplex(2 << 20);
    let bodies = BodyDir::new();
    let roots = origin.roots.clone();
    let verifier_side = tokio::spawn(async move {
        let mut conn = verifier::Conn::new(verifier_end);
        let mut wait = verifier::TokenWait::fresh(Duration::from_secs(10), Duration::from_secs(60));
        let token = conn.next_token(&mut wait, false).await.unwrap().unwrap();
        kept_hop(&mut conn, roots, "https://example.com/", false, &bodies)
            .await
            .unwrap();
        token
    });
    let mut conn = node::RelayConn::new(node_end);
    conn.present(&"a".repeat(64)).await.unwrap();
    let url = "https://example.com/";
    let (_, keep) = within(node::web_session_on(
        &mut conn,
        TcpStream::connect(origin.addr).await.unwrap(),
        &crate::webpolicy::request(url, &web_headers()),
        "example.com",
        0,
        url,
        &node::Sealing::default(),
        &crate::diagnostics::Trace::new(),
    ))
    .await
    .unwrap();
    assert!(!keep);
    assert_eq!(within(verifier_side).await.unwrap(), "a".repeat(64));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(conn.check_idle().is_err());
}
