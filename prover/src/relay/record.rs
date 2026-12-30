use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit},
};
use anyhow::{Result, bail};
use mpz_core::Block;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION_DATA: u8 = 23;

const MAX_CIPHERTEXT: usize = (1 << 14) + 256;

pub fn aad(inner_len: usize) -> [u8; 5] {
    let len = (inner_len + 16) as u16;
    [APPLICATION_DATA, 3, 3, (len >> 8) as u8, len as u8]
}

pub fn nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    nonce[4..].iter_mut().zip(seq.to_be_bytes()).for_each(|(n, s)| *n ^= s);
    nonce
}

pub fn take(buffer: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>> {
    if buffer.len() < 5 {
        return Ok(None);
    }
    let len = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
    if !matches!(buffer[0], CHANGE_CIPHER_SPEC | ALERT | HANDSHAKE | APPLICATION_DATA) || buffer[1] != 3 || len > MAX_CIPHERTEXT {
        bail!("malformed TLS record header");
    }
    if buffer.len() < 5 + len {
        return Ok(None);
    }
    let record: Vec<u8> = buffer.drain(..5 + len).collect();
    Ok(Some((record[0], record)))
}

pub fn wipe(bytes: &mut [u8]) {
    bytes.zeroize();
}

pub fn gcm_to_poly(gcm_bytes: [u8; 16]) -> Block {
    Block::from(u128::from_be_bytes(gcm_bytes).reverse_bits().to_le_bytes())
}

pub fn poly_to_gcm(poly: Block) -> [u8; 16] {
    u128::from_le_bytes(poly.to_bytes()).reverse_bits().to_be_bytes()
}

pub fn ghash(h_bytes: [u8; 16], aad_bytes: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let h = gcm_to_poly(h_bytes);
    let mut acc = Block::ZERO;
    for chunk in aad_bytes.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        acc = (acc ^ gcm_to_poly(blk)).gfmul(h);
    }
    for chunk in ciphertext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        acc = (acc ^ gcm_to_poly(blk)).gfmul(h);
    }
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&((aad_bytes.len() as u64) * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    acc = (acc ^ gcm_to_poly(lengths)).gfmul(h);
    poly_to_gcm(acc)
}

fn apply_ctr(cipher: &Aes128, record_nonce: &[u8; 12], data: &mut [u8]) {
    for (idx, chunk) in data.chunks_mut(16).enumerate() {
        let counter = (idx as u32).wrapping_add(2);
        let mut ctr_block = Zeroizing::new([0u8; 16]);
        ctr_block[..12].copy_from_slice(record_nonce);
        ctr_block[12..].copy_from_slice(&counter.to_be_bytes());
        cipher.encrypt_block((&mut *ctr_block).into());
        for (d, k) in chunk.iter_mut().zip(ctr_block.iter()) {
            *d ^= *k;
        }
    }
}

pub fn aes128_gcm_seal_in_place(key: &[u8; 16], record_nonce: &[u8; 12], aad_bytes: &[u8], data: &mut [u8]) -> [u8; 16] {
    let cipher = Aes128::new_from_slice(key).expect("16-byte AES-128 key");
    let mut h = Zeroizing::new([0u8; 16]);
    cipher.encrypt_block((&mut *h).into());
    apply_ctr(&cipher, record_nonce, data);
    let mut tag = ghash(*h, aad_bytes, data);
    let mut j0 = Zeroizing::new([0u8; 16]);
    j0[..12].copy_from_slice(record_nonce);
    j0[12..].copy_from_slice(&1u32.to_be_bytes());
    cipher.encrypt_block((&mut *j0).into());
    for (t, mask) in tag.iter_mut().zip(j0.iter()) {
        *t ^= *mask;
    }
    tag
}

pub struct Keys {
    cipher: Aes128,
    h: Zeroizing<[u8; 16]>,
    iv: Zeroizing<[u8; 12]>,
    seq: u64,
}

impl Keys {
    pub fn new(key: &[u8; 16], iv: [u8; 12], seq: u64) -> Result<Self> {
        let cipher = Aes128::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid record key"))?;
        let mut h = Zeroizing::new([0u8; 16]);
        cipher.encrypt_block((&mut *h).into());
        Ok(Self { cipher, h, iv: Zeroizing::new(iv), seq })
    }

    pub fn open(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>)> {
        if record.len() < 5 + 16 || record[0] != APPLICATION_DATA {
            bail!("expected a protected TLS record");
        }
        let header: [u8; 5] = record[..5].try_into().expect("length was checked");
        let ct_len = record.len() - 5 - 16;
        let ciphertext = &record[5..5 + ct_len];
        let given_tag = &record[5 + ct_len..];
        let seq = self.seq;
        let rec_nonce = Zeroizing::new(nonce(&self.iv, seq));
        let mut expected_tag = ghash(*self.h, &header, ciphertext);
        let mut j0 = Zeroizing::new([0u8; 16]);
        j0[..12].copy_from_slice(&*rec_nonce);
        j0[12..].copy_from_slice(&1u32.to_be_bytes());
        self.cipher.encrypt_block((&mut *j0).into());
        for (t, mask) in expected_tag.iter_mut().zip(j0.iter()) {
            *t ^= *mask;
        }
        if !bool::from(expected_tag.ct_eq(given_tag)) {
            bail!("TLS record failed authentication");
        }
        expected_tag.zeroize();
        let mut body = ciphertext.to_vec();
        apply_ctr(&self.cipher, &rec_nonce, &mut body);
        self.seq = seq.checked_add(1).ok_or_else(|| anyhow::anyhow!("TLS sequence number exhausted"))?;
        while body.last() == Some(&0) {
            body.pop();
        }
        let Some(kind) = body.pop() else { bail!("TLS record has no content type") };
        Ok((kind, body))
    }

    pub fn seal(&mut self, kind: u8, content: &[u8]) -> Result<Vec<u8>> {
        if content.len().saturating_add(17) > MAX_CIPHERTEXT {
            bail!("TLS plaintext exceeds maximum record size");
        }
        let mut inner = content.to_vec();
        inner.push(kind);
        let header = aad(inner.len());
        let seq = self.seq;
        self.seq = seq.checked_add(1).ok_or_else(|| anyhow::anyhow!("TLS sequence number exhausted"))?;
        let rec_nonce = Zeroizing::new(nonce(&self.iv, seq));
        apply_ctr(&self.cipher, &rec_nonce, &mut inner);
        let mut tag = ghash(*self.h, &header, &inner);
        let mut j0 = Zeroizing::new([0u8; 16]);
        j0[..12].copy_from_slice(&*rec_nonce);
        j0[12..].copy_from_slice(&1u32.to_be_bytes());
        self.cipher.encrypt_block((&mut *j0).into());
        for (t, mask) in tag.iter_mut().zip(j0.iter()) {
            *t ^= *mask;
        }
        Ok([&header[..], &inner, &tag[..]].concat())
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.seq.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

    fn keys(seq: u64) -> Keys {
        Keys::new(b"0123456789abcdef", *b"abcdefghijkl", seq).unwrap()
    }

    #[test]
    fn matches_ring_aes_128_gcm_across_block_sizes() {
        let key_bytes = *b"0123456789abcdef";
        let iv = *b"abcdefghijkl";
        let ring_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key_bytes).unwrap());
        for (seq, len) in [(0u64, 0usize), (1, 1), (2, 15), (3, 16), (4, 17), (5, 48), (99, 513)] {
            let plain: Vec<u8> = (0..len).map(|i| (i * 19 + 7) as u8).collect();
            let mut ours = Keys::new(&key_bytes, iv, seq).unwrap();
            let sealed = ours.seal(APPLICATION_DATA, &plain).unwrap();

            let mut expected = plain.clone();
            expected.push(APPLICATION_DATA);
            let hdr = aad(expected.len());
            let tag = ring_key
                .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce(&iv, seq)), Aad::from(hdr), &mut expected)
                .unwrap();
            let ring_record = [&hdr[..], &expected, tag.as_ref()].concat();
            assert_eq!(sealed, ring_record);

            let mut reader = Keys::new(&key_bytes, iv, seq).unwrap();
            assert_eq!(reader.open(&ring_record).unwrap(), (APPLICATION_DATA, plain));
        }
    }

    #[test]
    fn wiping_leaves_only_zeros() {
        let mut secret = *b"0123456789abcdef";
        wipe(&mut secret);
        assert_eq!(secret, [0; 16]);
        let (mut writer, mut reader) = (keys(7), keys(7));
        let record = writer.seal(APPLICATION_DATA, b"x").unwrap();
        drop(writer);
        assert_eq!(reader.open(&record).unwrap(), (APPLICATION_DATA, b"x".to_vec()));
    }

    #[test]
    fn nonce_folds_the_sequence_into_the_low_bytes() {
        assert_eq!(nonce(&[0; 12], 1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(nonce(&[0xff; 12], 0x0102), [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xfd]);
    }

    #[test]
    fn records_open_in_order_only_and_tampering_is_fatal() {
        let (mut writer, mut reader) = (keys(0), keys(0));
        let first = writer.seal(APPLICATION_DATA, b"first").unwrap();
        let second = writer.seal(ALERT, &[1, 0]).unwrap();
        assert!(reader.open(&second).is_err());
        assert_eq!(reader.open(&first).unwrap(), (APPLICATION_DATA, b"first".to_vec()));
        assert!(reader.open(&first).is_err());
        let mut altered = second.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(reader.open(&altered).is_err());
        let mut relabelled = second.clone();
        relabelled[4] ^= 1;
        assert!(reader.open(&relabelled).is_err());
        assert_eq!(reader.open(&second).unwrap(), (ALERT, vec![1, 0]));
    }

    #[test]
    fn padding_is_stripped_and_an_all_zero_record_is_refused() {
        let mut inner = b"hi".to_vec();
        inner.extend_from_slice(&[APPLICATION_DATA, 0, 0]);
        let header = aad(inner.len());
        let rec_nonce = nonce(b"abcdefghijkl", 5);
        let tag = aes128_gcm_seal_in_place(b"0123456789abcdef", &rec_nonce, &header, &mut inner);
        let padded = [&header[..], &inner, &tag[..]].concat();
        assert_eq!(keys(5).open(&padded).unwrap(), (APPLICATION_DATA, b"hi".to_vec()));

        let mut zeros = vec![0u8; 4];
        let header = aad(zeros.len());
        let rec_nonce = nonce(b"abcdefghijkl", 6);
        let tag = aes128_gcm_seal_in_place(b"0123456789abcdef", &rec_nonce, &header, &mut zeros);
        assert!(keys(6).open(&[&header[..], &zeros, &tag[..]].concat()).is_err());
    }

    #[test]
    fn take_waits_for_whole_records_and_rejects_bad_headers() {
        let mut buffer = keys(0).seal(APPLICATION_DATA, b"abc").unwrap();
        let whole = buffer.clone();
        buffer.extend_from_slice(&[APPLICATION_DATA, 3, 3, 0]);
        assert_eq!(take(&mut buffer).unwrap(), Some((APPLICATION_DATA, whole)));
        assert_eq!(take(&mut buffer).unwrap(), None);
        assert!(take(&mut vec![99, 3, 3, 0, 0]).is_err());
        assert!(take(&mut vec![APPLICATION_DATA, 3, 3, 0x42, 0]).is_err());
    }
}
