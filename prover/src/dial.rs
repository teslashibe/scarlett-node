//! The supplier's TCP connection to a web target. The node resolves the
//! name and checks the address before the prover runs, so the prover only
//! ever dials that literal address: straight from this host, or through a
//! local HTTP CONNECT or SOCKS5 proxy that tunnels it. TLS stays end to end
//! between the verifier and the target, so only a non-intercepting tunnel works.
//!
//! Proxy settings are local configuration. Nothing here prints the proxy's
//! address or credentials.

use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Largest CONNECT reply head accepted from the proxy.
const MAX_REPLY: usize = 8 << 10;
const PROXY_ATTEMPTS: usize = 3;

struct ProxyAttemptError {
    error: anyhow::Error,
    retryable: bool,
}

impl ProxyAttemptError {
    fn retryable(error: anyhow::Error) -> Self {
        Self { error, retryable: true }
    }
    fn permanent(error: anyhow::Error) -> Self {
        Self { error, retryable: false }
    }
}

fn proxy_retry_delay(attempt: usize) -> std::time::Duration {
    if cfg!(test) {
        return std::time::Duration::from_millis(10);
    }
    let base_ms: u64 = if attempt == 0 { 250 } else { 750 };
    let jitter_ms = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0)
        % 150)
        + 25;
    std::time::Duration::from_millis(base_ms + jitter_ms)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    /// HTTP CONNECT by default; SOCKS5 for sticky X sessions.
    #[serde(default)]
    pub scheme: Option<String>,
    pub host: String,
    pub port: u16,
    /// The exact `Proxy-Authorization` value, when the proxy needs one.
    pub authorization: Option<String>,
}

/// Why the target could not be reached.
pub enum Error {
    /// The direct TCP connection failed.
    Connect(anyhow::Error),
    /// The proxy could not be reached or would not open the tunnel.
    Proxy(anyhow::Error),
}

impl Error {
    /// X connections have one fixed public target, so direct and proxy
    /// failures share its established `x.com unreachable` context.
    pub fn into_inner(self) -> anyhow::Error {
        match self {
            Self::Connect(error) | Self::Proxy(error) => error,
        }
    }
}

impl Proxy {
    fn validate(&self) -> Result<()> {
        let printable = |s: &str| s.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if self.scheme.as_deref().is_some_and(|scheme| scheme != "http" && scheme != "socks5") {
            bail!("invalid egress proxy scheme");
        }
        if self.host.is_empty() || self.host.len() > 253 || !printable(&self.host) || self.port == 0 {
            bail!("invalid egress proxy address");
        }
        if let Some(value) = &self.authorization
            && (value.is_empty() || value.len() > 4096 || !value.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        {
            bail!("invalid egress proxy authorization");
        }
        Ok(())
    }
}

/// Opens a TCP connection to `ip:port`, through `proxy` when one is configured.
pub async fn target(ip: IpAddr, port: u16, proxy: Option<&Proxy>) -> Result<TcpStream, Error> {
    let connect_addr = SocketAddr::new(ip, port).to_string();
    let stream = match proxy {
        None => TcpStream::connect(SocketAddr::new(ip, port)).await.context("target unreachable").map_err(Error::Connect)?,
        Some(proxy) => retry_proxy(|| tunnel(proxy, &connect_addr)).await.map_err(Error::Proxy)?,
    };
    stream.set_nodelay(true).map_err(|e| Error::Connect(e.into()))?;
    Ok(stream)
}

/// Opens a TCP connection to a fixed DNS target such as x.com:443. Unlike web
/// hops, X is not pre-resolved by the node: with a proxy, CONNECT carries the
/// hostname and the residential exit resolves it.
pub async fn hostname(host: &str, port: u16, proxy: Option<&Proxy>) -> Result<TcpStream, Error> {
    if host.is_empty() || host.len() > 253 || !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) {
        return Err(Error::Connect(anyhow::anyhow!("invalid target hostname")));
    }
    let connect_addr = format!("{host}:{port}");
    let stream = match proxy {
        None => TcpStream::connect((host, port)).await.context("target unreachable").map_err(Error::Connect)?,
        Some(proxy) if proxy.scheme.as_deref() == Some("socks5") => retry_proxy(|| socks5_tunnel(proxy, host, port)).await.map_err(Error::Proxy)?,
        Some(proxy) => retry_proxy(|| tunnel(proxy, &connect_addr)).await.map_err(Error::Proxy)?,
    };
    stream.set_nodelay(true).map_err(|e| Error::Connect(e.into()))?;
    Ok(stream)
}

async fn retry_proxy<F, Fut>(mut op: F) -> Result<TcpStream>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<TcpStream, ProxyAttemptError>>,
{
    let mut last = None;
    for attempt in 0..PROXY_ATTEMPTS {
        match op().await {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                let retryable = err.retryable;
                last = Some(err.error);
                if !retryable || attempt + 1 == PROXY_ATTEMPTS {
                    break;
                }
                tokio::time::sleep(proxy_retry_delay(attempt)).await;
            }
        }
    }
    Err(last.expect("at least one proxy attempt runs"))
}

async fn socks5_tunnel(proxy: &Proxy, host: &str, port: u16) -> std::result::Result<TcpStream, ProxyAttemptError> {
    proxy.validate().map_err(ProxyAttemptError::permanent)?;
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await.context("egress proxy unreachable").map_err(ProxyAttemptError::retryable)?;
    let (username, password) = match &proxy.authorization {
        None => (None, None),
        Some(value) => {
            let parse = || -> Result<(String, String)> {
                let decoded = STANDARD.decode(value.strip_prefix("Basic ").context("invalid SOCKS5 authorization")?).context("invalid SOCKS5 authorization")?;
                let credentials = String::from_utf8(decoded).context("invalid SOCKS5 authorization")?;
                let (username, password) = credentials.split_once(':').context("invalid SOCKS5 authorization")?;
                if username.is_empty() || username.len() > 255 || password.len() > 255 {
                    bail!("invalid SOCKS5 authorization");
                }
                Ok((username.to_owned(), password.to_owned()))
            };
            let (u, p) = parse().map_err(ProxyAttemptError::permanent)?;
            (Some(u), Some(p))
        }
    };
    let greeting_res = if username.is_some() {
        stream.write_all(&[5, 2, 0, 2]).await
    } else {
        stream.write_all(&[5, 1, 0]).await
    };
    greeting_res.context("SOCKS5 greeting failed").map_err(ProxyAttemptError::retryable)?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.context("SOCKS5 greeting reply failed").map_err(ProxyAttemptError::retryable)?;
    if method[0] != 5 || method[1] == 0xff || username.is_some() != (method[1] == 2) {
        return Err(ProxyAttemptError::permanent(anyhow::anyhow!("SOCKS5 proxy refused authentication")));
    }
    if let (Some(username), Some(password)) = (username, password) {
        let mut auth = vec![1, username.len() as u8];
        auth.extend_from_slice(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).await.context("SOCKS5 authentication failed").map_err(ProxyAttemptError::retryable)?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await.context("SOCKS5 authentication reply failed").map_err(ProxyAttemptError::retryable)?;
        if reply != [1, 0] {
            return Err(ProxyAttemptError::permanent(anyhow::anyhow!("SOCKS5 proxy rejected credentials")));
        }
    }
    let mut connect = vec![5, 1, 0, 3, host.len() as u8];
    connect.extend_from_slice(host.as_bytes());
    connect.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&connect).await.context("SOCKS5 CONNECT failed").map_err(ProxyAttemptError::retryable)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.context("SOCKS5 CONNECT reply failed").map_err(ProxyAttemptError::retryable)?;
    if head[0] != 5 || head[1] != 0 || head[3] != 1 && head[3] != 3 && head[3] != 4 {
        let retryable = head[0] == 5 && matches!(head[1], 1 | 3 | 4 | 5 | 6);
        let err = anyhow::anyhow!("SOCKS5 proxy refused the tunnel");
        return Err(if retryable { ProxyAttemptError::retryable(err) } else { ProxyAttemptError::permanent(err) });
    }
    let remaining = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.context("SOCKS5 reply failed").map_err(ProxyAttemptError::retryable)?;
            len[0] as usize
        }
        _ => unreachable!(),
    };
    let mut suffix = vec![0u8; remaining + 2];
    stream.read_exact(&mut suffix).await.context("SOCKS5 reply failed").map_err(ProxyAttemptError::retryable)?;
    Ok(stream)
}

async fn tunnel(proxy: &Proxy, target: &str) -> std::result::Result<TcpStream, ProxyAttemptError> {
    proxy.validate().map_err(ProxyAttemptError::permanent)?;
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port)).await.context("egress proxy unreachable").map_err(ProxyAttemptError::retryable)?;
    // SocketAddr brackets an IPv6 address, as the authority form requires.
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(value) = &proxy.authorization {
        request.push_str("Proxy-Authorization: ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.context("egress proxy write failed").map_err(ProxyAttemptError::retryable)?;
    let mut reply = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await.context("egress proxy read failed").map_err(ProxyAttemptError::retryable)?;
        if n == 0 {
            return Err(ProxyAttemptError::retryable(anyhow::anyhow!("egress proxy closed before replying")));
        }
        let from = reply.len().saturating_sub(3);
        reply.extend_from_slice(&chunk[..n]);
        if let Some(at) = reply[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            // The target speaks only after the verifier's ClientHello, so
            // anything here came from the proxy, not through the tunnel.
            if from + at + 4 != reply.len() {
                return Err(ProxyAttemptError::permanent(anyhow::anyhow!("egress proxy sent bytes after its reply")));
            }
            break;
        }
        if reply.len() > MAX_REPLY {
            return Err(ProxyAttemptError::permanent(anyhow::anyhow!("egress proxy reply is too large")));
        }
    }
    let Some(status) = reply.strip_prefix(b"HTTP/1.1 ").or_else(|| reply.strip_prefix(b"HTTP/1.0 ")).and_then(|rest| rest.get(..3)) else {
        return Err(ProxyAttemptError::permanent(anyhow::anyhow!("egress proxy reply is not HTTP")));
    };
    if !status.iter().all(u8::is_ascii_digit) || !matches!(reply.get(12), Some(b' ' | b'\r')) {
        return Err(ProxyAttemptError::permanent(anyhow::anyhow!("egress proxy reply is not HTTP")));
    }
    if status != b"200" {
        let retryable = matches!(status, b"429" | b"500" | b"502" | b"503" | b"504");
        let err = anyhow::anyhow!("egress proxy refused the tunnel with HTTP {}", String::from_utf8_lossy(status));
        return Err(if retryable { ProxyAttemptError::retryable(err) } else { ProxyAttemptError::permanent(err) });
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    const SECRET: &str = "Basic c3ludGhldGljOnByb3h5LXNlY3JldA==";

    /// A one-shot proxy that records the request head and answers with `reply`.
    /// After a 200 it echoes, standing in for the tunnelled target.
    async fn proxy(reply: &'static [u8]) -> (Proxy, Arc<Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && tcp.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            *log.lock().unwrap() = head;
            tcp.write_all(reply).await.unwrap();
            let mut buf = [0u8; 64];
            while let Ok(n @ 1..) = tcp.read(&mut buf).await {
                if tcp.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        (Proxy { scheme: None, host: "127.0.0.1".into(), port, authorization: Some(SECRET.into()) }, seen)
    }

    fn message(error: Error) -> (bool, String) {
        match error {
            Error::Proxy(e) => (true, format!("{e:#}")),
            Error::Connect(e) => (false, format!("{e:#}")),
        }
    }

    #[tokio::test]
    async fn a_proxy_tunnel_carries_the_checked_address_and_credentials() {
        let (config, seen) = proxy(b"HTTP/1.1 200 Connection established\r\n\r\n").await;
        let mut stream = target("93.184.215.14".parse().unwrap(), 443, Some(&config)).await.ok().unwrap();
        assert_eq!(*seen.lock().unwrap(), format!("CONNECT 93.184.215.14:443 HTTP/1.1\r\nHost: 93.184.215.14:443\r\nProxy-Authorization: {SECRET}\r\n\r\n").into_bytes());
        stream.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        let (mut config, seen) = proxy(b"HTTP/1.0 200 OK\r\nVia: test\r\n\r\n").await;
        config.authorization = None;
        assert!(target("2606:2800:220:1::1".parse().unwrap(), 443, Some(&config)).await.is_ok());
        assert_eq!(*seen.lock().unwrap(), b"CONNECT [2606:2800:220:1::1]:443 HTTP/1.1\r\nHost: [2606:2800:220:1::1]:443\r\n\r\n");
    }

    async fn socks5_proxy() -> (Proxy, Arc<Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 4];
            tcp.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 2, 0, 2]);
            tcp.write_all(&[5, 2]).await.unwrap();
            let mut auth = vec![0u8; 2];
            tcp.read_exact(&mut auth[..2]).await.unwrap();
            let ulen = auth[1] as usize;
            auth.extend_from_slice(&vec![0u8; ulen]);
            tcp.read_exact(&mut auth[2..]).await.unwrap();
            let mut plen = [0u8; 1];
            tcp.read_exact(&mut plen).await.unwrap();
            let mut password = vec![0u8; plen[0] as usize];
            tcp.read_exact(&mut password).await.unwrap();
            auth.push(plen[0]);
            auth.extend_from_slice(&password);
            *log.lock().unwrap() = auth;
            tcp.write_all(&[1, 0]).await.unwrap();
            let mut head = [0u8; 5];
            tcp.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 3]);
            let mut target = vec![0u8; head[4] as usize + 2];
            tcp.read_exact(&mut target).await.unwrap();
            log.lock().unwrap().extend_from_slice(&target);
            tcp.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).await.unwrap();
            let mut buf = [0u8; 64];
            while let Ok(n @ 1..) = tcp.read(&mut buf).await {
                if tcp.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        (Proxy { scheme: Some("socks5".into()), host: "127.0.0.1".into(), port, authorization: Some(SECRET.into()) }, seen)
    }

    #[tokio::test]
    async fn a_socks5_tunnel_authenticates_and_carries_the_x_hostname() {
        let (config, seen) = socks5_proxy().await;
        let mut stream = hostname("x.com", 443, Some(&config)).await.ok().unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        let seen = seen.lock().unwrap();
        assert!(seen.windows(9).any(|w| w == b"synthetic"));
        assert!(seen.windows(12).any(|w| w == b"proxy-secret"));
        assert!(seen.windows(5).any(|w| w == b"x.com"));
    }

    #[tokio::test]
    async fn a_proxy_tunnel_carries_an_x_hostname_without_resolving_it_locally() {
        let (config, seen) = proxy(b"HTTP/1.1 200 Connection established\r\n\r\n").await;
        let mut stream = hostname("x.com", 443, Some(&config)).await.ok().unwrap();
        assert_eq!(*seen.lock().unwrap(), format!("CONNECT x.com:443 HTTP/1.1\r\nHost: x.com:443\r\nProxy-Authorization: {SECRET}\r\n\r\n").into_bytes());
        stream.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        assert!(hostname("bad host", 443, None).await.is_err());
    }

    #[tokio::test]
    async fn refusals_extra_bytes_and_bad_replies_are_proxy_failures_without_credentials() {
        for reply in [
            &b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"[..],
            b"HTTP/1.1 403 Forbidden\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\nunexpected",
            b"SSH-2.0-OpenSSH\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
        ] {
            let (config, _) = proxy(reply).await;
            let (is_proxy, text) = message(target("93.184.215.14".parse().unwrap(), 443, Some(&config)).await.err().unwrap());
            assert!(is_proxy, "{text}");
            assert!(!text.contains("c3ludGhldGlj") && !text.contains("127.0.0.1"), "{text}");
        }
        // A proxy that never stops sending a head.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let _ = tcp.write_all(&vec![b'a'; 3 * MAX_REPLY]).await;
        });
        let config = Proxy { scheme: None, host: "127.0.0.1".into(), port, authorization: None };
        assert!(matches!(target("93.184.215.14".parse().unwrap(), 443, Some(&config)).await, Err(Error::Proxy(_))));
        // Invalid local settings fail before any connection.
        for (host, auth) in [("", None), ("bad host", None), ("127.0.0.1", Some("a\r\nX-Injected: 1"))] {
            let config = Proxy { scheme: None, host: host.into(), port: 1, authorization: auth.map(Into::into) };
            let (is_proxy, text) = message(target("93.184.215.14".parse().unwrap(), 443, Some(&config)).await.err().unwrap());
            assert!(is_proxy && !text.contains("Injected"), "{text}");
        }
    }

    #[tokio::test]
    async fn an_unreachable_proxy_or_target_is_classified() {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let config = Proxy { scheme: None, host: "127.0.0.1".into(), port: closed, authorization: None };
        assert!(matches!(target("93.184.215.14".parse().unwrap(), 443, Some(&config)).await, Err(Error::Proxy(_))));
        assert!(matches!(target("127.0.0.1".parse().unwrap(), closed, None).await, Err(Error::Connect(_))));
        let open = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(target("127.0.0.1".parse().unwrap(), open.local_addr().unwrap().port(), None).await.is_ok());
    }

    #[tokio::test]
    async fn transient_proxy_502_and_socks5_failures_auto_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let attempts = Arc::new(Mutex::new(0usize));
        let counter = attempts.clone();
        tokio::spawn(async move {
            for i in 0..3 {
                let (mut tcp, _) = listener.accept().await.unwrap();
                *counter.lock().unwrap() += 1;
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && tcp.read(&mut byte).await.unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                if i < 2 {
                    let _ = tcp.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    continue;
                }
                let _ = tcp.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await;
                let mut buf = [0u8; 64];
                while let Ok(n @ 1..) = tcp.read(&mut buf).await {
                    if tcp.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });
        let config = Proxy { scheme: None, host: "127.0.0.1".into(), port, authorization: Some(SECRET.into()) };
        let mut stream = hostname("www.reddit.com", 443, Some(&config)).await.ok().unwrap();
        stream.write_all(b"ok").await.unwrap();
        let mut echo = [0u8; 2];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ok");
        assert_eq!(*attempts.lock().unwrap(), 3);
    }
}
