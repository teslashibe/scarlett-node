use std::ops::Range;

use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit},
};
use anyhow::{Result, bail};
use mpz_core::Block;
use zeroize::{Zeroize, Zeroizing};

use super::{
    MAX_HIDDEN_BITS, MAX_REQUEST,
    ot::DualBlock,
    record::{self, aes128_gcm_seal_in_place, gcm_to_poly, poly_to_gcm},
};

pub struct Material {
    pub ciphertext: Vec<u8>,
    pub masked: Vec<[u8; 16]>,
    pub tag_share: [u8; 16],
    pub masked_mac: Vec<[u8; 16]>,
    pub tag_mac_share: [u8; 16],
}

fn xor(a: &mut [u8; 16], b: &[u8; 16]) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
}

pub fn hidden_bits(len: usize, hidden: &[Range<usize>]) -> Result<usize> {
    let mut at = 0;
    let mut bytes = 0usize;
    for range in hidden {
        if range.start < at || range.start >= range.end || range.end > len {
            bail!("hidden ranges must be sorted, disjoint, non-empty and inside the request");
        }
        at = range.end;
        bytes += range.len();
    }
    if bytes * 8 > MAX_HIDDEN_BITS {
        bail!("request hides more than {MAX_HIDDEN_BITS} bits");
    }
    Ok(bytes * 8)
}

pub fn positions(hidden: &[Range<usize>]) -> impl Iterator<Item = (usize, u8)> + '_ {
    hidden
        .iter()
        .flat_map(|range| range.clone())
        .flat_map(|at| (0..8).map(move |bit| (at, 0x80u8 >> bit)))
}

pub fn unit_poly(byte_offset: usize, bit_mask: u8) -> Block {
    let mut unit = [0u8; 16];
    unit[byte_offset % 16] = bit_mask;
    gcm_to_poly(unit)
}

pub fn power_exponent(ciphertext_len: usize, byte_offset: usize) -> usize {
    let blocks = ciphertext_len.div_ceil(16);
    blocks - (byte_offset / 16) + 1
}

fn correlations(h_bytes: [u8; 16], len: usize, hidden: &[Range<usize>]) -> Vec<[u8; 16]> {
    let blocks = len.div_ceil(16);
    let h = gcm_to_poly(h_bytes);
    let mut powers = Vec::with_capacity(blocks + 1);
    let mut power = h;
    powers.push(power);
    for _ in 0..blocks {
        power = power.gfmul(h);
        powers.push(power);
    }
    let out = positions(hidden)
        .map(|(at, mask)| poly_to_gcm(unit_poly(at, mask).gfmul(powers[blocks - at / 16])))
        .collect();
    for p in &mut powers {
        let mut raw = p.to_bytes();
        raw.zeroize();
        *p = Block::from(raw);
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn verifier_material(
    key: &[u8; 16],
    iv: &[u8; 12],
    seq: u64,
    public: &[u8],
    hidden: &[Range<usize>],
    corrections: &[bool],
    transfers: &[[DualBlock; 2]],
    t_pub_vole_mac: [u8; 16],
    corr_vole_macs: &[[u8; 16]],
) -> Result<Material> {
    if public.is_empty() || public.len() > MAX_REQUEST {
        bail!("request must be 1-{MAX_REQUEST} bytes");
    }
    let bits = hidden_bits(public.len(), hidden)?;
    if corrections.len() != bits || transfers.len() != bits || (!hidden.is_empty() && corr_vole_macs.len() != bits) {
        bail!("request needs {bits} oblivious transfers");
    }
    if hidden.iter().flat_map(|range| &public[range.clone()]).any(|&byte| byte != 0) {
        bail!("hidden request bytes must be zero in the public view");
    }
    let mut ciphertext = public.to_vec();
    ciphertext.push(record::APPLICATION_DATA);
    let aad = record::aad(ciphertext.len());
    let rec_nonce = Zeroizing::new(record::nonce(iv, seq));
    let mut tag_share = aes128_gcm_seal_in_place(key, &rec_nonce, &aad, &mut ciphertext);
    let mut tag_mac_share = t_pub_vole_mac;

    let mut h = Zeroizing::new([0u8; 16]);
    Aes128::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid record key"))?
        .encrypt_block((&mut *h).into());
    let mut masked = correlations(*h, ciphertext.len(), hidden);
    let mut masked_mac = if bits == 0 { Vec::new() } else { corr_vole_macs.to_vec() };

    for (((m_val, m_mac), &correction), [(z_val, z_mac), (o_val, o_mac)]) in
        masked.iter_mut().zip(masked_mac.iter_mut()).zip(corrections).zip(transfers)
    {
        xor(&mut tag_share, if correction { o_val } else { z_val });
        xor(m_val, z_val);
        xor(m_val, o_val);

        xor(&mut tag_mac_share, if correction { o_mac } else { z_mac });
        xor(m_mac, z_mac);
        xor(m_mac, o_mac);
    }
    Ok(Material {
        ciphertext,
        masked,
        tag_share,
        masked_mac,
        tag_mac_share,
    })
}

pub fn corrections(secret: &[u8], choices: &[bool]) -> Result<Vec<bool>> {
    if choices.len() != secret.len() * 8 {
        bail!("{} hidden bytes need {} oblivious transfers", secret.len(), secret.len() * 8);
    }
    Ok(secret
        .iter()
        .flat_map(|&byte| (0..8).map(move |bit| byte & (0x80 >> bit) != 0))
        .zip(choices)
        .map(|(bit, &choice)| bit ^ choice)
        .collect())
}

pub fn node_record(
    material: &Material,
    hidden: &[Range<usize>],
    secret: &[u8],
    received: &[DualBlock],
) -> Result<(Vec<u8>, [u8; 16], [u8; 16])> {
    let len = material.ciphertext.len();
    if !(2..=MAX_REQUEST + 1).contains(&len) {
        bail!("verifier sent an invalid request ciphertext");
    }
    let bits = hidden_bits(len - 1, hidden)?;
    if secret.len() * 8 != bits || material.masked.len() != bits || material.masked_mac.len() != bits || received.len() != bits {
        bail!("verifier material does not match the hidden request bytes");
    }
    let mut record = Vec::with_capacity(5 + len + 16);
    record.extend_from_slice(&record::aad(len));
    record.extend_from_slice(&material.ciphertext);
    let mut tag = material.tag_share;
    let mut tag_mac = material.tag_mac_share;
    let mut secret_bytes = secret.iter();
    let mut k = 0;
    for range in hidden {
        for at in range.clone() {
            let byte = *secret_bytes.next().expect("length was checked");
            record[5 + at] ^= byte;
            for bit in 0..8 {
                let keep = 0u8.wrapping_sub((byte >> (7 - bit)) & 1);
                let (mut share_val, mut share_mac) = received[k];
                share_val.iter_mut().zip(&material.masked[k]).for_each(|(s, m)| *s ^= m & keep);
                share_mac.iter_mut().zip(&material.masked_mac[k]).for_each(|(s, m)| *s ^= m & keep);
                xor(&mut tag, &share_val);
                xor(&mut tag_mac, &share_mac);
                share_val.zeroize();
                share_mac.zeroize();
                k += 1;
            }
        }
    }
    record.extend_from_slice(&tag);
    Ok((record, tag, tag_mac))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::ot::{self, FORWARD_WIRE, derive_dual_rot_receiver, derive_dual_rot_sender};

    const KEY: [u8; 16] = *b"relay-test-key-1";
    const IV: [u8; 12] = *b"relay-iv-012";

    fn reference(seq: u64, plaintext: &[u8]) -> Vec<u8> {
        let mut keys = record::Keys::new(&KEY, IV, seq).unwrap();
        keys.seal(record::APPLICATION_DATA, plaintext).unwrap()
    }

    fn split(seq: u64, plaintext: &[u8], hidden: &[Range<usize>]) -> (Material, Vec<u8>) {
        let secret: Vec<u8> = hidden.iter().flat_map(|r| plaintext[r.clone()].to_vec()).collect();
        let mut public = plaintext.to_vec();
        hidden.iter().for_each(|r| public[r.clone()].fill(0));
        let bits = secret.len() * 8;
        let (choices, received, transfers) = if bits == 0 {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            let (mut recv, mut send) = ot::drive_pair(bits, FORWARD_WIRE);
            let (c, m) = recv.take_rcot(bits).unwrap();
            let k = send.take_rcot(bits).unwrap();
            (c, derive_dual_rot_receiver(&m), derive_dual_rot_sender(send.delta(), &k))
        };
        let corr = corrections(&secret, &choices).unwrap();
        let dummy_macs = vec![[0x42u8; 16]; bits];
        let material = verifier_material(&KEY, &IV, seq, &public, hidden, &corr, &transfers, [0x11u8; 16], &dummy_macs).unwrap();
        let (rec, _, _) = node_record(&material, hidden, &secret, &received).unwrap();
        (material, rec)
    }

    #[test]
    fn split_record_equals_the_single_party_record() {
        let request = b"GET /i/api/graphql/q/Viewer?variables=%7B%7D HTTP/1.1\r\nHost: x.com\r\nX-Csrf-Token: 0123456789abcdef\r\nCookie: auth_token=fedcba9876543210; ct0=0123456789abcdef; twid=u%3D1\r\n\r\n";
        let text = std::str::from_utf8(request).unwrap();
        let at = |needle: &str| text.find(needle).unwrap() + needle.len();
        let hidden = [
            at("X-Csrf-Token: ")..at("X-Csrf-Token: ") + 16,
            at("auth_token=")..at("auth_token=") + 16,
            at("ct0=")..at("ct0=") + 16,
        ];
        for seq in [0, 1, 7] {
            let (_, rec) = split(seq, request, &hidden);
            assert_eq!(rec, reference(seq, request), "record {seq}");
        }
    }

    #[test]
    fn a_request_with_nothing_hidden_needs_no_transfers() {
        let (material, rec) = split(0, b"GET / HTTP/1.1\r\n\r\n", &[]);
        assert!(material.masked.is_empty());
        assert_eq!(rec, reference(0, b"GET / HTTP/1.1\r\n\r\n"));
    }

    #[test]
    fn supplier_cannot_change_a_public_byte() {
        let plaintext = b"GET /wanted HTTP/1.1\r\nCookie: ct0=SECRETSECRETSECRE\r\n\r\n".to_vec();
        let hidden = [33..49];
        let (_, mut rec) = split(0, &plaintext, &hidden);
        assert_eq!(rec, reference(0, &plaintext));
        rec[5 + 5] ^= 0x01;
        let mut reader = record::Keys::new(&KEY, IV, 0).unwrap();
        assert!(reader.open(&rec).is_err());
    }
}
