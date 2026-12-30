use anyhow::{Result, bail};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{MAX_HIDDEN_BITS, MAX_RECORD, MAX_REQUEST};

pub const HELLO: u8 = 1;
pub const CO_SETUP: u8 = 2;
pub const CO_CHOOSE: u8 = 3;
pub const CO_PAYLOAD: u8 = 4;
pub const KOS_EXTEND: u8 = 5;
pub const KOS_CHI: u8 = 6;
pub const KOS_CHECK: u8 = 7;
pub const FERRET_INIT: u8 = 8;
pub const FERRET_RECV_EXTEND: u8 = 9;
pub const FROM_SERVER: u8 = 10;
pub const SERVER_EOF: u8 = 11;
pub const REQUEST: u8 = 12;
pub const FERRET_SEND_EXTEND: u8 = 13;
pub const FERRET_RECV_CHECK: u8 = 14;
pub const FERRET_SEND_CHECK: u8 = 15;

pub const TO_SERVER: u8 = 20;
pub const MATERIAL: u8 = 21;
pub const PLAIN: u8 = 22;
pub const DONE: u8 = 23;
pub const OPENING: u8 = 24;
pub const OUTCOME: u8 = 25;
pub const FAILED: u8 = 26;
pub const PING: u8 = 27;
pub const PONG: u8 = 28;

pub const REV_CO_SETUP: u8 = 30;
pub const REV_CO_CHOOSE: u8 = 31;
pub const REV_CO_PAYLOAD: u8 = 32;
pub const REV_KOS_EXTEND: u8 = 33;
pub const REV_KOS_CHI: u8 = 34;
pub const REV_KOS_CHECK: u8 = 35;
pub const REV_FERRET_INIT: u8 = 36;
pub const REV_FERRET_RECV_EXTEND: u8 = 37;
pub const REV_FERRET_SEND_EXTEND: u8 = 38;
pub const REV_FERRET_RECV_CHECK: u8 = 39;
pub const REV_FERRET_SEND_CHECK: u8 = 40;
pub const SEALING_ZK: u8 = 41;

pub const CHUNK: usize = 32 << 10;

fn limit(kind: u8) -> Option<usize> {
    Some(match kind {
        HELLO | DONE => 1 << 10,
        OUTCOME => 8 << 10,
        FAILED => 256,
        CO_SETUP | KOS_CHI | FERRET_INIT | FERRET_SEND_CHECK | OPENING | REV_CO_SETUP | REV_KOS_CHI | REV_FERRET_INIT | REV_FERRET_SEND_CHECK => 1 << 9,
        CO_CHOOSE | CO_PAYLOAD | KOS_CHECK | FERRET_RECV_EXTEND | FERRET_RECV_CHECK | REV_CO_CHOOSE | REV_CO_PAYLOAD | REV_KOS_CHECK | REV_FERRET_RECV_EXTEND | REV_FERRET_RECV_CHECK => 64 << 10,
        KOS_EXTEND | REV_KOS_EXTEND => 1 << 20,
        FERRET_SEND_EXTEND | REV_FERRET_SEND_EXTEND => 2 << 20,
        FROM_SERVER | TO_SERVER | PLAIN => CHUNK,
        SERVER_EOF | PING | PONG => 0,
        REQUEST => MAX_REQUEST + MAX_HIDDEN_BITS / 8 + (512 << 10),
        MATERIAL => MAX_RECORD + 32 * MAX_HIDDEN_BITS + 512,
        SEALING_ZK => 2 << 20,
        _ => return None,
    })
}

pub async fn send<W: AsyncWrite + Unpin>(w: &mut W, kind: u8, payload: &[u8]) -> Result<()> {
    match limit(kind) {
        Some(max) if payload.len() <= max => {}
        _ => bail!("relay frame {kind} of {} bytes is not sendable", payload.len()),
    }
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&head).await?;
    w.write_all(payload).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
pub async fn recv<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head).await?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    match limit(head[0]) {
        Some(max) if len <= max => {}
        _ => bail!("relay frame {} of {len} bytes is not acceptable", head[0]),
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok((head[0], payload))
}

pub struct FrameReader<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, buf: Vec::new() }
    }

    pub async fn recv(&mut self) -> Result<(u8, Vec<u8>)> {
        loop {
            if let Some(&[kind, a, b, c, d]) = self.buf.get(..5) {
                let len = u32::from_be_bytes([a, b, c, d]) as usize;
                match limit(kind) {
                    Some(max) if len <= max => {}
                    _ => bail!("relay frame {kind} of {len} bytes is not acceptable"),
                }
                if self.buf.len() >= 5 + len {
                    let payload = self.buf[5..5 + len].to_vec();
                    self.buf.drain(..5 + len);
                    return Ok((kind, payload));
                }
            }
            self.buf.reserve(CHUNK + 5);
            if self.inner.read_buf(&mut self.buf).await? == 0 {
                bail!("relay connection closed");
            }
        }
    }

    pub fn get_mut(&mut self) -> &mut R {
        self.buf.clear();
        &mut self.inner
    }

    pub async fn read_exact(&mut self, out: &mut [u8]) -> Result<bool> {
        let buffered = self.buf.len().min(out.len());
        out[..buffered].copy_from_slice(&self.buf[..buffered]);
        self.buf.drain(..buffered);
        let mut filled = buffered;
        while filled < out.len() {
            match self.inner.read(&mut out[filled..]).await {
                Ok(0) if filled == 0 => return Ok(false),
                Err(e) if filled == 0 && e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
                Ok(0) => bail!("relay connection closed mid-frame"),
                Ok(n) => filled += n,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(true)
    }
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(bincode::serialize(value)?)
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    use bincode::Options;
    Ok(bincode::options().with_fixint_encoding().with_limit(bytes.len() as u64).reject_trailing_bytes().deserialize(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_round_trip_and_reject_oversize_or_unknown_kinds() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        send(&mut a, PLAIN, b"hello").await.unwrap();
        assert_eq!(recv(&mut b).await.unwrap(), (PLAIN, b"hello".to_vec()));
        assert!(send(&mut a, PLAIN, &vec![0; CHUNK + 1]).await.is_err());
        assert!(send(&mut a, 99, b"").await.is_err());
        a.write_all(&[SERVER_EOF, 0, 0, 0, 1, 0]).await.unwrap();
        assert!(recv(&mut b).await.is_err());
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[99, 0, 0, 0, 0]).await.unwrap();
        assert!(recv(&mut b).await.is_err());
    }

    #[tokio::test]
    async fn outcome_frames_carry_two_maximal_urls_and_no_more() {
        let url = format!("https://example.com/{}", "a".repeat(2048 - 20));
        let outcome = serde_json::to_vec(&serde_json::json!({"hop":4,"url":url,"status_code":308,"final":false,"next_url":url})).unwrap();
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        send(&mut a, OUTCOME, &outcome).await.unwrap();
        assert_eq!(recv(&mut b).await.unwrap(), (OUTCOME, outcome));
        assert!(send(&mut a, OUTCOME, &vec![b' '; (8 << 10) + 1]).await.is_err());
        a.write_all(&[OUTCOME, 0, 0, 0x20, 1]).await.unwrap();
        assert!(recv(&mut b).await.is_err());
    }

    #[tokio::test]
    async fn a_frame_reader_survives_cancellation_and_reads_what_recv_reads() {
        let (mut a, b) = tokio::io::duplex(1 << 20);
        let mut reader = FrameReader::new(b);
        tokio::select! {
            _ = reader.recv() => panic!("no frame was sent"),
            _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
        }
        let busy = br#"{"reason":"verifier_busy"}"#;
        let mut frame = vec![FAILED, 0, 0, 0, busy.len() as u8];
        frame.extend_from_slice(busy);
        a.write_all(&frame[..3]).await.unwrap();
        tokio::select! {
            _ = reader.recv() => panic!("half a head"),
            _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
        }
        a.write_all(&frame[3..]).await.unwrap();
        send(&mut a, PLAIN, b"next").await.unwrap();
        assert_eq!(reader.recv().await.unwrap(), (FAILED, busy.to_vec()));
        assert_eq!(reader.recv().await.unwrap(), (PLAIN, b"next".to_vec()));
        a.write_all(&[FAILED, 0, 0, 1, 1]).await.unwrap();
        assert!(reader.recv().await.is_err());
        drop(a);
        let (a, b) = tokio::io::duplex(64);
        drop(a);
        assert!(FrameReader::new(b).recv().await.is_err());
    }

    #[test]
    fn decoding_rejects_trailing_bytes_and_oversized_lengths() {
        let bytes = encode(&vec![1u8, 2, 3]).unwrap();
        assert_eq!(decode::<Vec<u8>>(&bytes).unwrap(), vec![1, 2, 3]);
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decode::<Vec<u8>>(&extra).is_err());
    }
}
