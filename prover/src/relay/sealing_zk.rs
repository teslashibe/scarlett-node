use std::ops::Range;

use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit},
};
use anyhow::{Result, bail};
use blake3::Hasher;
use hkdf::Hkdf;
use hmac::{Hmac, Mac as HmacTrait};
use mpz_circuits::{AES128_KS, AES128_POST_KS, Circuit, SHA256_COMPRESS};
use mpz_core::{Block, bitvec::BitVec};
use mpz_memory_core::{
    MemoryExt, ToRaw, ViewExt,
    binary::U8,
    correlated::{Delta, Key, Mac},
};
use mpz_zk_core::{
    Prover, UV, Verifier,
    store::{ProverFlush, ProverStore, VerifierStore},
};
use subtle::ConstantTimeEq;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    record::{self, APPLICATION_DATA, HANDSHAKE, gcm_to_poly, poly_to_gcm},
    tag,
};

type HmacSha256 = Hmac<Sha256>;

const TRANSCRIPT_DOMAIN: &str = "scarlett-sealing-zk/1";
const PUB_EQ_DOMAIN: &str = "scarlett-sealing-pub-eq/1";
const GF_CHALLENGE_DOMAIN: &str = "scarlett-sealing-gf-chi/1";

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Debug, Serialize, Deserialize)]
pub struct SealingZkProof {
    pub commit_flush: ProverFlush,
    pub adjust: BitVec,
    pub bool_uv: UV,
    pub public_eq_tag: [u8; 32],
    pub gf_u: [u8; 16],
    pub gf_v: [u8; 16],
    pub fin_tag_mac: [u8; 16],
}

pub struct ProverOutputs {
    pub proof: SealingZkProof,
    pub t_pub_vole_mac: [u8; 16],
    pub corr_vole_macs: Vec<[u8; 16]>,
}

pub struct VerifierOutputs {
    pub t_pub_vole_key: Block,
    pub corr_vole_keys: Vec<Block>,
}

pub struct PublicStatement<'a> {
    pub sh_transcript_hash: [u8; 32],
    pub client_finished_record: [u8; 58],
    pub public_request: &'a [u8],
    pub hidden: &'a [Range<usize>],
    pub c_pub: &'a [u8],
}

pub struct PrivateWitness {
    pub handshake_secret: Zeroizing<[u8; 32]>,
    pub full_transcript_hash: Zeroizing<[u8; 32]>,
}

pub fn derive_handshake_secret(ecdhe_shared_secret: &[u8]) -> Zeroizing<[u8; 32]> {
    let (early, _) = Hkdf::<Sha256>::extract(Some(&[0u8; 32]), &[0u8; 32]);
    let empty_hash: [u8; 32] = Sha256::digest([]).into();
    let derived_0 = hkdf_expand_label_32(early.as_slice(), b"derived", &empty_hash);
    let (hs_prk, _) = Hkdf::<Sha256>::extract(Some(&*derived_0), ecdhe_shared_secret);
    let mut hs = Zeroizing::new([0u8; 32]);
    hs.copy_from_slice(hs_prk.as_slice());
    hs
}

pub fn hkdf_expand_label(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    let info = build_hkdf_info(label, context, out.len());
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("32-byte PRK");
    hk.expand(&info, out).expect("valid HKDF output length");
}

pub fn hkdf_expand_label_32(secret: &[u8], label: &[u8], context: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_expand_label(secret, label, context, &mut *out);
    out
}

fn build_hkdf_info(label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    info
}

pub fn rcot_budget(public_request_len: usize) -> usize {
    let inner_len = public_request_len + 1;
    let c_blocks = inner_len.div_ceil(16);
    let num_hs_powers = 4usize;
    let num_app_powers = c_blocks + 1;
    let commit_bits = (32 + 32 + 16 * (num_hs_powers + num_app_powers)) * 8;
    let sha_calls = 32usize;
    let aes_ks_calls = 2usize;
    let aes_post_calls = (2 + 3) + (2 + c_blocks);
    let and_gates = sha_calls * SHA256_COMPRESS.and_count()
        + aes_ks_calls * AES128_KS.and_count()
        + aes_post_calls * AES128_POST_KS.and_count();
    commit_bits + and_gates + 256
}

fn const_mac(bit: bool) -> Mac {
    if bit { Mac::from(Block::ONE) } else { Mac::from(Block::ZERO) }
}

fn const_key(bit: bool, delta: &Delta) -> Key {
    let mut k = Key::from(Block::ZERO);
    if bit {
        k.adjust(true, delta);
    }
    k
}

fn bytes_to_const_macs(bytes: &[u8]) -> Vec<Mac> {
    let mut out = Vec::with_capacity(bytes.len() * 8);
    for &b in bytes {
        for bit in 0..8 {
            out.push(const_mac(((b >> bit) & 1) != 0));
        }
    }
    out
}

fn bytes_to_const_keys(bytes: &[u8], delta: &Delta) -> Vec<Key> {
    let mut out = Vec::with_capacity(bytes.len() * 8);
    for &b in bytes {
        for bit in 0..8 {
            out.push(const_key(((b >> bit) & 1) != 0, delta));
        }
    }
    out
}

fn u32s_to_const_macs(words: &[u32; 8]) -> Vec<Mac> {
    let mut out = Vec::with_capacity(256);
    for &w in words {
        for bit in 0..32 {
            out.push(const_mac(((w >> bit) & 1) != 0));
        }
    }
    out
}

fn u32s_to_const_keys(words: &[u32; 8], delta: &Delta) -> Vec<Key> {
    let mut out = Vec::with_capacity(256);
    for &w in words {
        for bit in 0..32 {
            out.push(const_key(((w >> bit) & 1) != 0, delta));
        }
    }
    out
}

fn state_to_be_bytes_wires<T: Copy>(state_wires: &[T]) -> Vec<T> {
    assert_eq!(state_wires.len(), 256);
    let mut out = Vec::with_capacity(256);
    for word in state_wires.chunks_exact(32) {
        for byte_chunk in word.chunks_exact(8).rev() {
            out.extend_from_slice(byte_chunk);
        }
    }
    out
}

fn xor_mac_with_public_byte(wires: &[Mac], pub_bytes: &[u8]) -> Vec<Mac> {
    assert_eq!(wires.len(), pub_bytes.len() * 8);
    let mut out = wires.to_vec();
    for (byte_idx, &b) in pub_bytes.iter().enumerate() {
        for bit in 0..8 {
            if ((b >> bit) & 1) != 0 {
                let w = &mut out[byte_idx * 8 + bit];
                w.set_pointer(!w.pointer());
            }
        }
    }
    out
}

fn xor_key_with_public_byte(wires: &[Key], pub_bytes: &[u8], delta: &Delta) -> Vec<Key> {
    assert_eq!(wires.len(), pub_bytes.len() * 8);
    let mut out = wires.to_vec();
    for (byte_idx, &b) in pub_bytes.iter().enumerate() {
        for bit in 0..8 {
            if ((b >> bit) & 1) != 0 {
                out[byte_idx * 8 + bit].adjust(true, delta);
            }
        }
    }
    out
}

fn pack_gcm_mac(u8_wires: &[Mac]) -> Block {
    assert_eq!(u8_wires.len(), 128);
    let mut acc = Block::ZERO;
    for byte_idx in 0..16 {
        for bit in 0..8 {
            let wire_idx = 8 * byte_idx + bit;
            let poly_deg = 8 * byte_idx + (7 - bit);
            let basis = Block::from((1u128 << poly_deg).to_le_bytes());
            acc ^= u8_wires[wire_idx].as_block().gfmul(basis);
        }
    }
    acc
}

fn pack_gcm_key(u8_wires: &[Key]) -> Block {
    assert_eq!(u8_wires.len(), 128);
    let mut acc = Block::ZERO;
    for byte_idx in 0..16 {
        for bit in 0..8 {
            let wire_idx = 8 * byte_idx + bit;
            let poly_deg = 8 * byte_idx + (7 - bit);
            let basis = Block::from((1u128 << poly_deg).to_le_bytes());
            acc ^= u8_wires[wire_idx].as_block().gfmul(basis);
        }
    }
    acc
}

struct ProverGateRunner<'a> {
    prover: Prover,
    masks: &'a [bool],
    macs: &'a [Mac],
    cursor: usize,
    adjust: BitVec,
}

impl<'a> ProverGateRunner<'a> {
    fn new(masks: &'a [bool], macs: &'a [Mac]) -> Self {
        Self {
            prover: Prover::default(),
            masks,
            macs,
            cursor: 0,
            adjust: BitVec::new(),
        }
    }

    fn call(&mut self, circ: std::sync::Arc<Circuit>, inputs: &[Mac]) -> Result<Vec<Mac>> {
        let n = circ.and_count();
        let gm = &self.masks[self.cursor..self.cursor + n];
        let gmac = &self.macs[self.cursor..self.cursor + n];
        self.cursor += n;
        let mut exec = self.prover.execute(circ, inputs, gm, gmac)?;
        for bit in exec.iter() {
            self.adjust.push(bit);
        }
        Ok(exec.finish()?)
    }

    fn sha256_compress(&mut self, block_512: &[Mac], state_256: &[Mac]) -> Result<Vec<Mac>> {
        let mut inp = Vec::with_capacity(768);
        inp.extend_from_slice(block_512);
        inp.extend_from_slice(state_256);
        self.call(SHA256_COMPRESS.clone(), &inp)
    }

    fn hmac_pads(&mut self, key_256: &[Mac]) -> Result<(Vec<Mac>, Vec<Mac>)> {
        assert_eq!(key_256.len(), 256);
        let iv = u32s_to_const_macs(&SHA256_IV);
        let mut ipad = xor_mac_with_public_byte(key_256, &[0x36u8; 32]);
        ipad.extend_from_slice(&bytes_to_const_macs(&[0x36u8; 32]));
        let ipad_state = self.sha256_compress(&ipad, &iv)?;

        let mut opad = xor_mac_with_public_byte(key_256, &[0x5cu8; 32]);
        opad.extend_from_slice(&bytes_to_const_macs(&[0x5cu8; 32]));
        let opad_state = self.sha256_compress(&opad, &iv)?;
        Ok((ipad_state, opad_state))
    }

    fn hmac_from_pads(&mut self, ipad_state: &[Mac], opad_state: &[Mac], msg_wires: &[Mac], msg_bytes_len: usize) -> Result<Vec<Mac>> {
        assert!(msg_bytes_len <= 55 && msg_wires.len() == msg_bytes_len * 8);
        let mut inner_blk = Vec::with_capacity(512);
        inner_blk.extend_from_slice(msg_wires);
        let mut pad = vec![0u8; 64 - msg_bytes_len];
        pad[0] = 0x80;
        let total_bits = ((64 + msg_bytes_len) as u64) * 8;
        pad[64 - msg_bytes_len - 8..].copy_from_slice(&total_bits.to_be_bytes());
        inner_blk.extend_from_slice(&bytes_to_const_macs(&pad));

        let inner_state = self.sha256_compress(&inner_blk, ipad_state)?;
        let inner_digest = state_to_be_bytes_wires(&inner_state);

        let mut outer_blk = Vec::with_capacity(512);
        outer_blk.extend_from_slice(&inner_digest);
        let mut opad_tail = [0u8; 32];
        opad_tail[0] = 0x80;
        opad_tail[24..].copy_from_slice(&((96u64 * 8).to_be_bytes()));
        outer_blk.extend_from_slice(&bytes_to_const_macs(&opad_tail));

        let outer_state = self.sha256_compress(&outer_blk, opad_state)?;
        Ok(state_to_be_bytes_wires(&outer_state))
    }

    fn hkdf_expand_public(&mut self, ipad: &[Mac], opad: &[Mac], label: &[u8], context: &[u8], length: usize) -> Result<Vec<Mac>> {
        let mut msg = build_hkdf_info(label, context, length);
        msg.push(0x01);
        let wires = bytes_to_const_macs(&msg);
        let full = self.hmac_from_pads(ipad, opad, &wires, msg.len())?;
        Ok(full[..length * 8].to_vec())
    }

    fn hkdf_expand_private_ctx(&mut self, ipad: &[Mac], opad: &[Mac], label: &[u8], ctx_256: &[Mac], length: usize) -> Result<Vec<Mac>> {
        let full_label_len = 6 + label.len();
        let mut prefix = Vec::with_capacity(2 + 1 + full_label_len + 1);
        prefix.extend_from_slice(&(length as u16).to_be_bytes());
        prefix.push(full_label_len as u8);
        prefix.extend_from_slice(b"tls13 ");
        prefix.extend_from_slice(label);
        prefix.push(32u8);
        let total_len = prefix.len() + 32 + 1;
        let mut wires = Vec::with_capacity(total_len * 8);
        wires.extend_from_slice(&bytes_to_const_macs(&prefix));
        wires.extend_from_slice(ctx_256);
        wires.extend_from_slice(&bytes_to_const_macs(&[0x01]));
        let full = self.hmac_from_pads(ipad, opad, &wires, total_len)?;
        Ok(full[..length * 8].to_vec())
    }
}

struct VerifierGateRunner<'a> {
    verifier: Verifier,
    delta: Delta,
    keys: &'a [Key],
    cursor: usize,
    adjust: &'a BitVec,
    adj_cursor: usize,
}

impl<'a> VerifierGateRunner<'a> {
    fn new(delta: Delta, keys: &'a [Key], adjust: &'a BitVec) -> Self {
        Self {
            verifier: Verifier::new(delta),
            delta,
            keys,
            cursor: 0,
            adjust,
            adj_cursor: 0,
        }
    }

    fn call(&mut self, circ: std::sync::Arc<Circuit>, inputs: &[Key]) -> Result<Vec<Key>> {
        let n = circ.and_count();
        let gk = &self.keys[self.cursor..self.cursor + n];
        self.cursor += n;
        let mut exec = self.verifier.execute(circ, inputs, gk)?;
        {
            let mut consumer = exec.consumer();
            for i in 0..n {
                consumer.next(self.adjust[self.adj_cursor + i]);
            }
        }
        self.adj_cursor += n;
        Ok(exec.finish()?)
    }

    fn sha256_compress(&mut self, block_512: &[Key], state_256: &[Key]) -> Result<Vec<Key>> {
        let mut inp = Vec::with_capacity(768);
        inp.extend_from_slice(block_512);
        inp.extend_from_slice(state_256);
        self.call(SHA256_COMPRESS.clone(), &inp)
    }

    fn hmac_pads(&mut self, key_256: &[Key]) -> Result<(Vec<Key>, Vec<Key>)> {
        let iv = u32s_to_const_keys(&SHA256_IV, &self.delta);
        let mut ipad = xor_key_with_public_byte(key_256, &[0x36u8; 32], &self.delta);
        ipad.extend_from_slice(&bytes_to_const_keys(&[0x36u8; 32], &self.delta));
        let ipad_state = self.sha256_compress(&ipad, &iv)?;

        let mut opad = xor_key_with_public_byte(key_256, &[0x5cu8; 32], &self.delta);
        opad.extend_from_slice(&bytes_to_const_keys(&[0x5cu8; 32], &self.delta));
        let opad_state = self.sha256_compress(&opad, &iv)?;
        Ok((ipad_state, opad_state))
    }

    fn hmac_from_pads(&mut self, ipad_state: &[Key], opad_state: &[Key], msg_wires: &[Key], msg_bytes_len: usize) -> Result<Vec<Key>> {
        let mut inner_blk = Vec::with_capacity(512);
        inner_blk.extend_from_slice(msg_wires);
        let mut pad = vec![0u8; 64 - msg_bytes_len];
        pad[0] = 0x80;
        let total_bits = ((64 + msg_bytes_len) as u64) * 8;
        pad[64 - msg_bytes_len - 8..].copy_from_slice(&total_bits.to_be_bytes());
        inner_blk.extend_from_slice(&bytes_to_const_keys(&pad, &self.delta));

        let inner_state = self.sha256_compress(&inner_blk, ipad_state)?;
        let inner_digest = state_to_be_bytes_wires(&inner_state);

        let mut outer_blk = Vec::with_capacity(512);
        outer_blk.extend_from_slice(&inner_digest);
        let mut opad_tail = [0u8; 32];
        opad_tail[0] = 0x80;
        opad_tail[24..].copy_from_slice(&((96u64 * 8).to_be_bytes()));
        outer_blk.extend_from_slice(&bytes_to_const_keys(&opad_tail, &self.delta));

        let outer_state = self.sha256_compress(&outer_blk, opad_state)?;
        Ok(state_to_be_bytes_wires(&outer_state))
    }

    fn hkdf_expand_public(&mut self, ipad: &[Key], opad: &[Key], label: &[u8], context: &[u8], length: usize) -> Result<Vec<Key>> {
        let mut msg = build_hkdf_info(label, context, length);
        msg.push(0x01);
        let wires = bytes_to_const_keys(&msg, &self.delta);
        let full = self.hmac_from_pads(ipad, opad, &wires, msg.len())?;
        Ok(full[..length * 8].to_vec())
    }

    fn hkdf_expand_private_ctx(&mut self, ipad: &[Key], opad: &[Key], label: &[u8], ctx_256: &[Key], length: usize) -> Result<Vec<Key>> {
        let full_label_len = 6 + label.len();
        let mut prefix = Vec::with_capacity(2 + 1 + full_label_len + 1);
        prefix.extend_from_slice(&(length as u16).to_be_bytes());
        prefix.push(full_label_len as u8);
        prefix.extend_from_slice(b"tls13 ");
        prefix.extend_from_slice(label);
        prefix.push(32u8);
        let total_len = prefix.len() + 32 + 1;
        let mut wires = Vec::with_capacity(total_len * 8);
        wires.extend_from_slice(&bytes_to_const_keys(&prefix, &self.delta));
        wires.extend_from_slice(ctx_256);
        wires.extend_from_slice(&bytes_to_const_keys(&[0x01], &self.delta));
        let full = self.hmac_from_pads(ipad, opad, &wires, total_len)?;
        Ok(full[..length * 8].to_vec())
    }
}

fn compute_powers_gcm_bytes(h_gcm: [u8; 16], max_exp: usize) -> Vec<[u8; 16]> {
    let h = gcm_to_poly(h_gcm);
    let mut out = Vec::with_capacity(max_exp.saturating_sub(1));
    let mut cur = h;
    for _ in 2..=max_exp {
        cur = cur.gfmul(h);
        out.push(poly_to_gcm(cur));
    }
    out
}

fn ghash_linear_combination(ej0_elem: Block, powers: &[Block], aad_bytes: &[u8; 5], ciphertext: &[u8]) -> Block {
    let blocks = ciphertext.len().div_ceil(16);
    assert_eq!(powers.len(), blocks + 2);
    let mut acc = ej0_elem;
    let mut aad_blk = [0u8; 16];
    aad_blk[..5].copy_from_slice(aad_bytes);
    acc ^= gcm_to_poly(aad_blk).gfmul(powers[blocks + 1]);
    for (j, chunk) in ciphertext.chunks(16).enumerate() {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        acc ^= gcm_to_poly(blk).gfmul(powers[blocks - j]);
    }
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(40u64).to_be_bytes());
    lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    acc ^= gcm_to_poly(lengths).gfmul(powers[0]);
    acc
}

fn bind_statement(transcript: &mut Hasher, stmt: &PublicStatement<'_>) {
    transcript.update(&stmt.sh_transcript_hash);
    transcript.update(&stmt.client_finished_record);
    transcript.update(&(stmt.public_request.len() as u64).to_be_bytes());
    transcript.update(stmt.public_request);
    transcript.update(&(stmt.hidden.len() as u64).to_be_bytes());
    for r in stmt.hidden {
        transcript.update(&(r.start as u64).to_be_bytes());
        transcript.update(&(r.end as u64).to_be_bytes());
    }
    transcript.update(stmt.c_pub);
}

pub fn prove(
    stmt: &PublicStatement<'_>,
    witness: &PrivateWitness,
    rcot_choices: &[bool],
    rcot_macs: &[Block],
) -> Result<ProverOutputs> {
    let inner_len = stmt.public_request.len() + 1;
    if stmt.c_pub.len() != inner_len || stmt.client_finished_record[..5] != [APPLICATION_DATA, 3, 3, 0, 53] {
        bail!("invalid public sealing statement");
    }
    let budget = rcot_budget(stmt.public_request.len());
    if rcot_choices.len() != budget || rcot_macs.len() != budget {
        bail!("mismatched RCOT slice for sealing ZK proof");
    }

    let empty_hash: [u8; 32] = Sha256::digest([]).into();
    let c_hs = hkdf_expand_label_32(&*witness.handshake_secret, b"c hs traffic", &stmt.sh_transcript_hash);
    let mut k_hs = Zeroizing::new([0u8; 16]);
    hkdf_expand_label(&*c_hs, b"key", b"", &mut *k_hs);
    let mut h_hs = Zeroizing::new([0u8; 16]);
    Aes128::new_from_slice(&*k_hs).unwrap().encrypt_block((&mut *h_hs).into());

    let derived_1 = hkdf_expand_label_32(&*witness.handshake_secret, b"derived", &empty_hash);
    let (ms_prk, _) = Hkdf::<Sha256>::extract(Some(&*derived_1), &[0u8; 32]);
    let c_ap = hkdf_expand_label_32(ms_prk.as_slice(), b"c ap traffic", &*witness.full_transcript_hash);
    let mut k_c = Zeroizing::new([0u8; 16]);
    hkdf_expand_label(&*c_ap, b"key", b"", &mut *k_c);
    let mut h_c = Zeroizing::new([0u8; 16]);
    Aes128::new_from_slice(&*k_c).unwrap().encrypt_block((&mut *h_c).into());

    let c_blocks = inner_len.div_ceil(16);
    let hs_powers_bytes = compute_powers_gcm_bytes(*h_hs, 5);
    let app_powers_bytes = compute_powers_gcm_bytes(*h_c, c_blocks + 2);

    let mut transcript = Hasher::new_derive_key(TRANSCRIPT_DOMAIN);
    bind_statement(&mut transcript, stmt);

    let mut store = ProverStore::new();
    let hs_var = store.alloc::<mpz_memory_core::Array<U8, 32>>()?;
    let th_var = store.alloc::<mpz_memory_core::Array<U8, 32>>()?;
    let pow_bytes_total = 16 * (hs_powers_bytes.len() + app_powers_bytes.len());
    let pow_var = store.alloc_vec::<U8>(pow_bytes_total)?;

    store.mark_private(hs_var)?;
    store.mark_private(th_var)?;
    store.mark_private(pow_var)?;
    store.assign(hs_var, *witness.handshake_secret)?;
    store.assign(th_var, *witness.full_transcript_hash)?;
    let mut flat_pows = Vec::with_capacity(pow_bytes_total);
    for b in &hs_powers_bytes {
        flat_pows.extend_from_slice(b);
    }
    for b in &app_powers_bytes {
        flat_pows.extend_from_slice(b);
    }
    store.assign(pow_var, flat_pows)?;
    store.commit(hs_var)?;
    store.commit(th_var)?;
    store.commit(pow_var)?;

    let commit_bits = store.mac_count();
    let commit_masks = BitVec::from_iter(rcot_choices[..commit_bits].iter().copied());
    let commit_macs = Mac::from_blocks(rcot_macs[..commit_bits].to_vec());
    store.set_macs(&commit_masks, &commit_macs)?;
    let commit_flush = store.send_flush(&mut transcript)?;
    store.complete_flush()?;

    let hs_macs = store.try_get_macs(hs_var.to_raw())?.to_vec();
    let th_macs = store.try_get_macs(th_var.to_raw())?.to_vec();
    let pow_macs = store.try_get_macs(pow_var.to_raw())?.to_vec();

    let gate_end = budget - 256;
    let gate_macs = Mac::from_blocks(rcot_macs[commit_bits..gate_end].to_vec());
    let mut runner = ProverGateRunner::new(&rcot_choices[commit_bits..gate_end], &gate_macs);

    let (hs_ipad, hs_opad) = runner.hmac_pads(&hs_macs)?;
    let c_hs_macs = runner.hkdf_expand_public(&hs_ipad, &hs_opad, b"c hs traffic", &stmt.sh_transcript_hash, 32)?;
    let derived_1_macs = runner.hkdf_expand_public(&hs_ipad, &hs_opad, b"derived", &empty_hash, 32)?;

    let (chs_ipad, chs_opad) = runner.hmac_pads(&c_hs_macs)?;
    let k_hs_macs = runner.hkdf_expand_public(&chs_ipad, &chs_opad, b"key", b"", 16)?;
    let iv_hs_macs = runner.hkdf_expand_public(&chs_ipad, &chs_opad, b"iv", b"", 12)?;
    let fin_key_macs = runner.hkdf_expand_public(&chs_ipad, &chs_opad, b"finished", b"", 32)?;

    let (fink_ipad, fink_opad) = runner.hmac_pads(&fin_key_macs)?;
    let verify_data_macs = runner.hmac_from_pads(&fink_ipad, &fink_opad, &th_macs, 32)?;

    let mut fin_plain_macs = Vec::with_capacity(37 * 8);
    fin_plain_macs.extend_from_slice(&bytes_to_const_macs(&[20, 0, 0, 32]));
    fin_plain_macs.extend_from_slice(&verify_data_macs);
    fin_plain_macs.extend_from_slice(&bytes_to_const_macs(&[HANDSHAKE]));

    let ks_hs_macs = runner.call(AES128_KS.clone(), &k_hs_macs)?;
    let zero_128 = bytes_to_const_macs(&[0u8; 16]);
    let mut inp_188 = Vec::with_capacity(176 * 8 + 128);
    inp_188.extend_from_slice(&ks_hs_macs);
    inp_188.extend_from_slice(&zero_128);
    let h_hs_macs = runner.call(AES128_POST_KS.clone(), &inp_188)?;

    let make_ctr_macs = |iv_96: &[Mac], ctr: u32| -> Vec<Mac> {
        let mut blk = Vec::with_capacity(128);
        blk.extend_from_slice(iv_96);
        blk.extend_from_slice(&bytes_to_const_macs(&ctr.to_be_bytes()));
        blk
    };
    inp_188.truncate(176 * 8);
    inp_188.extend_from_slice(&make_ctr_macs(&iv_hs_macs, 1));
    let ej0_hs_macs = runner.call(AES128_POST_KS.clone(), &inp_188)?;

    let mut fin_ct_macs = Vec::with_capacity(37 * 8);
    for blk_idx in 0..3 {
        inp_188.truncate(176 * 8);
        inp_188.extend_from_slice(&make_ctr_macs(&iv_hs_macs, (blk_idx as u32) + 2));
        let ks_blk = runner.call(AES128_POST_KS.clone(), &inp_188)?;
        let take_bits = ((37 - blk_idx * 16).min(16)) * 8;
        for i in 0..take_bits {
            fin_ct_macs.push(ks_blk[i] + fin_plain_macs[blk_idx * 128 + i]);
        }
    }

    let (d1_ipad, d1_opad) = runner.hmac_pads(&derived_1_macs)?;
    let ms_macs = runner.hmac_from_pads(&d1_ipad, &d1_opad, &bytes_to_const_macs(&[0u8; 32]), 32)?;
    let (ms_ipad, ms_opad) = runner.hmac_pads(&ms_macs)?;
    let c_ap_macs = runner.hkdf_expand_private_ctx(&ms_ipad, &ms_opad, b"c ap traffic", &th_macs, 32)?;
    let (cap_ipad, cap_opad) = runner.hmac_pads(&c_ap_macs)?;
    let k_c_macs = runner.hkdf_expand_public(&cap_ipad, &cap_opad, b"key", b"", 16)?;
    let iv_c_macs = runner.hkdf_expand_public(&cap_ipad, &cap_opad, b"iv", b"", 12)?;

    let ks_c_macs = runner.call(AES128_KS.clone(), &k_c_macs)?;
    let mut app_188 = Vec::with_capacity(176 * 8 + 128);
    app_188.extend_from_slice(&ks_c_macs);
    app_188.extend_from_slice(&zero_128);
    let h_c_macs = runner.call(AES128_POST_KS.clone(), &app_188)?;

    app_188.truncate(176 * 8);
    app_188.extend_from_slice(&make_ctr_macs(&iv_c_macs, 1));
    let ej0_c_macs = runner.call(AES128_POST_KS.clone(), &app_188)?;

    let mut plain_req = Vec::with_capacity(inner_len);
    plain_req.extend_from_slice(stmt.public_request);
    plain_req.push(APPLICATION_DATA);

    let mut app_ct_macs = Vec::with_capacity(inner_len * 8);
    for blk_idx in 0..c_blocks {
        app_188.truncate(176 * 8);
        app_188.extend_from_slice(&make_ctr_macs(&iv_c_macs, (blk_idx as u32) + 2));
        let ks_blk = runner.call(AES128_POST_KS.clone(), &app_188)?;
        let chunk = &plain_req[blk_idx * 16..(blk_idx * 16 + 16).min(inner_len)];
        let xored = xor_mac_with_public_byte(&ks_blk[..chunk.len() * 8], chunk);
        app_ct_macs.extend_from_slice(&xored);
    }
    assert_eq!(runner.cursor, gate_end - commit_bits);

    let mut eq_hasher = Hasher::new_derive_key(PUB_EQ_DOMAIN);
    let fin_diff = xor_mac_with_public_byte(&fin_ct_macs, &stmt.client_finished_record[5..42]);
    for m in &fin_diff {
        eq_hasher.update(m.as_bytes());
    }
    let app_diff = xor_mac_with_public_byte(&app_ct_macs, stmt.c_pub);
    for m in &app_diff {
        eq_hasher.update(m.as_bytes());
    }
    let public_eq_tag: [u8; 32] = eq_hasher.finalize().into();
    transcript.update(&public_eq_tag);

    let bool_svole_c = &rcot_choices[gate_end..gate_end + 128];
    let bool_svole_m = &rcot_macs[gate_end..gate_end + 128];
    let adjust = runner.adjust;
    let bool_uv = runner.prover.check(&mut transcript, bool_svole_c, bool_svole_m)?;

    let mut hs_pow_vals = Vec::with_capacity(5);
    let mut hs_pow_macs = Vec::with_capacity(5);
    hs_pow_vals.push(gcm_to_poly(*h_hs));
    hs_pow_macs.push(pack_gcm_mac(&h_hs_macs));
    for (i, b) in hs_powers_bytes.iter().enumerate() {
        hs_pow_vals.push(gcm_to_poly(*b));
        hs_pow_macs.push(pack_gcm_mac(&pow_macs[i * 128..(i + 1) * 128]));
    }

    let app_offset = hs_powers_bytes.len() * 128;
    let mut app_pow_vals = Vec::with_capacity(c_blocks + 2);
    let mut app_pow_macs = Vec::with_capacity(c_blocks + 2);
    app_pow_vals.push(gcm_to_poly(*h_c));
    app_pow_macs.push(pack_gcm_mac(&h_c_macs));
    for (i, b) in app_powers_bytes.iter().enumerate() {
        app_pow_vals.push(gcm_to_poly(*b));
        app_pow_macs.push(pack_gcm_mac(&pow_macs[app_offset + i * 128..app_offset + (i + 1) * 128]));
    }

    let mut mul_triples = Vec::with_capacity(4 + c_blocks + 1);
    for i in 1..5 {
        mul_triples.push((
            hs_pow_vals[i - 1],
            hs_pow_macs[i - 1],
            hs_pow_vals[0],
            hs_pow_macs[0],
            hs_pow_macs[i],
        ));
    }
    for i in 1..(c_blocks + 2) {
        mul_triples.push((
            app_pow_vals[i - 1],
            app_pow_macs[i - 1],
            app_pow_vals[0],
            app_pow_macs[0],
            app_pow_macs[i],
        ));
    }

    let mut chi_xof = Hasher::new_derive_key(GF_CHALLENGE_DOMAIN);
    chi_xof.update(transcript.finalize().as_bytes());
    let mut reader = chi_xof.finalize_xof();

    let mut u_acc = Block::ZERO;
    let mut v_acc = Block::ZERO;
    for (a, ma, b, mb, mc) in mul_triples {
        let mut chi_bytes = [0u8; 16];
        reader.fill(&mut chi_bytes);
        let chi = Block::from(chi_bytes);
        let u_j = ma.gfmul(mb);
        let v_j = a.gfmul(mb) ^ b.gfmul(ma) ^ mc;
        u_acc ^= u_j.gfmul(chi);
        v_acc ^= v_j.gfmul(chi);
    }

    let gf_svole_c = &rcot_choices[gate_end + 128..gate_end + 256];
    let gf_svole_m = &rcot_macs[gate_end + 128..gate_end + 256];
    let mut a0 = Block::ZERO;
    let mut a1 = Block::ZERO;
    for i in 0..128 {
        let basis = Block::from((1u128 << i).to_le_bytes());
        a0 ^= gf_svole_m[i].gfmul(basis);
        if gf_svole_c[i] {
            a1 ^= basis;
        }
    }
    let gf_u = (u_acc ^ a0).to_bytes();
    let gf_v = (v_acc ^ a1).to_bytes();

    let fin_aad: [u8; 5] = [APPLICATION_DATA, 3, 3, 0, 53];
    let fin_tag_mac = ghash_linear_combination(
        pack_gcm_mac(&ej0_hs_macs),
        &hs_pow_macs,
        &fin_aad,
        &stmt.client_finished_record[5..42],
    )
    .to_bytes();

    let req_aad = record::aad(inner_len);
    let t_pub_vole_mac = ghash_linear_combination(pack_gcm_mac(&ej0_c_macs), &app_pow_macs, &req_aad, stmt.c_pub).to_bytes();

    let corr_vole_macs = tag::positions(stmt.hidden)
        .map(|(at, mask)| {
            let exp = tag::power_exponent(inner_len, at);
            tag::unit_poly(at, mask).gfmul(app_pow_macs[exp - 1]).to_bytes()
        })
        .collect();

    Ok(ProverOutputs {
        proof: SealingZkProof {
            commit_flush,
            adjust,
            bool_uv,
            public_eq_tag,
            gf_u,
            gf_v,
            fin_tag_mac,
        },
        t_pub_vole_mac,
        corr_vole_macs,
    })
}

pub fn verify(
    stmt: &PublicStatement<'_>,
    delta: Delta,
    rcot_keys: &[Block],
    proof: SealingZkProof,
) -> Result<VerifierOutputs> {
    let inner_len = stmt.public_request.len() + 1;
    if stmt.c_pub.len() != inner_len || stmt.client_finished_record[..5] != [APPLICATION_DATA, 3, 3, 0, 53] {
        bail!("invalid public sealing statement");
    }
    let budget = rcot_budget(stmt.public_request.len());
    if rcot_keys.len() != budget {
        bail!("mismatched RCOT keys for sealing ZK verification");
    }

    let empty_hash: [u8; 32] = Sha256::digest([]).into();
    let c_blocks = inner_len.div_ceil(16);
    let num_hs_extra = 4usize;
    let num_app_extra = c_blocks + 1;

    let mut transcript = Hasher::new_derive_key(TRANSCRIPT_DOMAIN);
    bind_statement(&mut transcript, stmt);

    let mut store = VerifierStore::new(delta);
    let hs_var = store.alloc::<mpz_memory_core::Array<U8, 32>>()?;
    let th_var = store.alloc::<mpz_memory_core::Array<U8, 32>>()?;
    let pow_bytes_total = 16 * (num_hs_extra + num_app_extra);
    let pow_var = store.alloc_vec::<U8>(pow_bytes_total)?;

    store.mark_blind(hs_var)?;
    store.mark_blind(th_var)?;
    store.mark_blind(pow_var)?;
    store.commit(hs_var)?;
    store.commit(th_var)?;
    store.commit(pow_var)?;

    let commit_bits = store.key_count();
    let gate_end = budget - 256;
    if proof.adjust.len() != gate_end - commit_bits {
        bail!("invalid sealing ZK adjustment bit count");
    }

    let commit_keys = Key::from_blocks(rcot_keys[..commit_bits].to_vec());
    store.set_keys(&commit_keys)?;
    store.mark_flush_pending()?;
    store.receive_flush(proof.commit_flush, &mut transcript)?;

    let hs_keys = store.try_get_keys(hs_var.to_raw())?.to_vec();
    let th_keys = store.try_get_keys(th_var.to_raw())?.to_vec();
    let pow_keys = store.try_get_keys(pow_var.to_raw())?.to_vec();

    let gate_keys = Key::from_blocks(rcot_keys[commit_bits..gate_end].to_vec());
    let mut runner = VerifierGateRunner::new(delta, &gate_keys, &proof.adjust);

    let (hs_ipad, hs_opad) = runner.hmac_pads(&hs_keys)?;
    let c_hs_keys = runner.hkdf_expand_public(&hs_ipad, &hs_opad, b"c hs traffic", &stmt.sh_transcript_hash, 32)?;
    let derived_1_keys = runner.hkdf_expand_public(&hs_ipad, &hs_opad, b"derived", &empty_hash, 32)?;

    let (chs_ipad, chs_opad) = runner.hmac_pads(&c_hs_keys)?;
    let k_hs_keys = runner.hkdf_expand_public(&chs_ipad, &chs_opad, b"key", b"", 16)?;
    let iv_hs_keys = runner.hkdf_expand_public(&chs_ipad, &chs_opad, b"iv", b"", 12)?;
    let fin_key_keys = runner.hkdf_expand_public(&chs_ipad, &chs_opad, b"finished", b"", 32)?;

    let (fink_ipad, fink_opad) = runner.hmac_pads(&fin_key_keys)?;
    let verify_data_keys = runner.hmac_from_pads(&fink_ipad, &fink_opad, &th_keys, 32)?;

    let mut fin_plain_keys = Vec::with_capacity(37 * 8);
    fin_plain_keys.extend_from_slice(&bytes_to_const_keys(&[20, 0, 0, 32], &delta));
    fin_plain_keys.extend_from_slice(&verify_data_keys);
    fin_plain_keys.extend_from_slice(&bytes_to_const_keys(&[HANDSHAKE], &delta));

    let ks_hs_keys = runner.call(AES128_KS.clone(), &k_hs_keys)?;
    let zero_128 = bytes_to_const_keys(&[0u8; 16], &delta);
    let mut inp_188 = Vec::with_capacity(176 * 8 + 128);
    inp_188.extend_from_slice(&ks_hs_keys);
    inp_188.extend_from_slice(&zero_128);
    let h_hs_keys = runner.call(AES128_POST_KS.clone(), &inp_188)?;

    let make_ctr_keys = |iv_96: &[Key], ctr: u32| -> Vec<Key> {
        let mut blk = Vec::with_capacity(128);
        blk.extend_from_slice(iv_96);
        blk.extend_from_slice(&bytes_to_const_keys(&ctr.to_be_bytes(), &delta));
        blk
    };
    inp_188.truncate(176 * 8);
    inp_188.extend_from_slice(&make_ctr_keys(&iv_hs_keys, 1));
    let ej0_hs_keys = runner.call(AES128_POST_KS.clone(), &inp_188)?;

    let mut fin_ct_keys = Vec::with_capacity(37 * 8);
    for blk_idx in 0..3 {
        inp_188.truncate(176 * 8);
        inp_188.extend_from_slice(&make_ctr_keys(&iv_hs_keys, (blk_idx as u32) + 2));
        let ks_blk = runner.call(AES128_POST_KS.clone(), &inp_188)?;
        let take_bits = ((37 - blk_idx * 16).min(16)) * 8;
        for i in 0..take_bits {
            fin_ct_keys.push(ks_blk[i] + fin_plain_keys[blk_idx * 128 + i]);
        }
    }

    let (d1_ipad, d1_opad) = runner.hmac_pads(&derived_1_keys)?;
    let ms_keys = runner.hmac_from_pads(&d1_ipad, &d1_opad, &bytes_to_const_keys(&[0u8; 32], &delta), 32)?;
    let (ms_ipad, ms_opad) = runner.hmac_pads(&ms_keys)?;
    let c_ap_keys = runner.hkdf_expand_private_ctx(&ms_ipad, &ms_opad, b"c ap traffic", &th_keys, 32)?;
    let (cap_ipad, cap_opad) = runner.hmac_pads(&c_ap_keys)?;
    let k_c_keys = runner.hkdf_expand_public(&cap_ipad, &cap_opad, b"key", b"", 16)?;
    let iv_c_keys = runner.hkdf_expand_public(&cap_ipad, &cap_opad, b"iv", b"", 12)?;

    let ks_c_keys = runner.call(AES128_KS.clone(), &k_c_keys)?;
    let mut app_188 = Vec::with_capacity(176 * 8 + 128);
    app_188.extend_from_slice(&ks_c_keys);
    app_188.extend_from_slice(&zero_128);
    let h_c_keys = runner.call(AES128_POST_KS.clone(), &app_188)?;

    app_188.truncate(176 * 8);
    app_188.extend_from_slice(&make_ctr_keys(&iv_c_keys, 1));
    let ej0_c_keys = runner.call(AES128_POST_KS.clone(), &app_188)?;

    let mut plain_req = Vec::with_capacity(inner_len);
    plain_req.extend_from_slice(stmt.public_request);
    plain_req.push(APPLICATION_DATA);

    let mut app_ct_keys = Vec::with_capacity(inner_len * 8);
    for blk_idx in 0..c_blocks {
        app_188.truncate(176 * 8);
        app_188.extend_from_slice(&make_ctr_keys(&iv_c_keys, (blk_idx as u32) + 2));
        let ks_blk = runner.call(AES128_POST_KS.clone(), &app_188)?;
        let chunk = &plain_req[blk_idx * 16..(blk_idx * 16 + 16).min(inner_len)];
        let xored = xor_key_with_public_byte(&ks_blk[..chunk.len() * 8], chunk, &delta);
        app_ct_keys.extend_from_slice(&xored);
    }

    let mut eq_hasher = Hasher::new_derive_key(PUB_EQ_DOMAIN);
    let fin_diff = xor_key_with_public_byte(&fin_ct_keys, &stmt.client_finished_record[5..42], &delta);
    for k in &fin_diff {
        eq_hasher.update(&k.as_block().to_bytes());
    }
    let app_diff = xor_key_with_public_byte(&app_ct_keys, stmt.c_pub, &delta);
    for k in &app_diff {
        eq_hasher.update(&k.as_block().to_bytes());
    }
    let expected_eq_tag: [u8; 32] = eq_hasher.finalize().into();
    if !bool::from(expected_eq_tag.ct_eq(&proof.public_eq_tag)) {
        bail!("ciphertext or ClientFinished failed VOLE-ZK equality check");
    }
    transcript.update(&proof.public_eq_tag);

    let bool_svole_k = &rcot_keys[gate_end..gate_end + 128];
    runner.verifier.check(&mut transcript, bool_svole_k, proof.bool_uv)?;

    let mut hs_pow_keys = Vec::with_capacity(5);
    hs_pow_keys.push(pack_gcm_key(&h_hs_keys));
    for i in 0..num_hs_extra {
        hs_pow_keys.push(pack_gcm_key(&pow_keys[i * 128..(i + 1) * 128]));
    }

    let app_offset = num_hs_extra * 128;
    let mut app_pow_keys = Vec::with_capacity(c_blocks + 2);
    app_pow_keys.push(pack_gcm_key(&h_c_keys));
    for i in 0..num_app_extra {
        app_pow_keys.push(pack_gcm_key(&pow_keys[app_offset + i * 128..app_offset + (i + 1) * 128]));
    }

    let mut key_triples = Vec::with_capacity(4 + c_blocks + 1);
    for i in 1..5 {
        key_triples.push((hs_pow_keys[i - 1], hs_pow_keys[0], hs_pow_keys[i]));
    }
    for i in 1..(c_blocks + 2) {
        key_triples.push((app_pow_keys[i - 1], app_pow_keys[0], app_pow_keys[i]));
    }

    let mut chi_xof = Hasher::new_derive_key(GF_CHALLENGE_DOMAIN);
    chi_xof.update(transcript.finalize().as_bytes());
    let mut reader = chi_xof.finalize_xof();

    let delta_blk = *delta.as_block();
    let mut w_acc = Block::ZERO;
    for (ka, kb, kc) in key_triples {
        let mut chi_bytes = [0u8; 16];
        reader.fill(&mut chi_bytes);
        let chi = Block::from(chi_bytes);
        let w_j = ka.gfmul(kb) ^ kc.gfmul(delta_blk);
        w_acc ^= w_j.gfmul(chi);
    }

    let gf_svole_k = &rcot_keys[gate_end + 128..gate_end + 256];
    let mut b0 = Block::ZERO;
    for (i, key) in gf_svole_k.iter().enumerate() {
        let basis = Block::from((1u128 << i).to_le_bytes());
        b0 ^= key.gfmul(basis);
    }
    let w = w_acc ^ b0;
    let u = Block::from(proof.gf_u);
    let v = Block::from(proof.gf_v);
    let rhs = u ^ v.gfmul(delta_blk);
    if !bool::from(w.to_bytes().ct_eq(&rhs.to_bytes())) {
        bail!("GF(2^128) GHASH power proof failed VOLE-ZK check");
    }

    let fin_aad: [u8; 5] = [APPLICATION_DATA, 3, 3, 0, 53];
    let fin_tag_key = ghash_linear_combination(
        pack_gcm_key(&ej0_hs_keys),
        &hs_pow_keys,
        &fin_aad,
        &stmt.client_finished_record[5..42],
    );
    let mut fin_tag_bytes = [0u8; 16];
    fin_tag_bytes.copy_from_slice(&stmt.client_finished_record[42..58]);
    let expected_fin_mac = fin_tag_key ^ gcm_to_poly(fin_tag_bytes).gfmul(delta_blk);
    if !bool::from(expected_fin_mac.to_bytes().ct_eq(&proof.fin_tag_mac)) {
        bail!("ClientFinished GCM tag failed VOLE-ZK verification");
    }

    let req_aad = record::aad(inner_len);
    let t_pub_vole_key = ghash_linear_combination(pack_gcm_key(&ej0_c_keys), &app_pow_keys, &req_aad, stmt.c_pub);

    let corr_vole_keys = tag::positions(stmt.hidden)
        .map(|(at, mask)| {
            let exp = tag::power_exponent(inner_len, at);
            tag::unit_poly(at, mask).gfmul(app_pow_keys[exp - 1])
        })
        .collect();

    Ok(VerifierOutputs {
        t_pub_vole_key,
        corr_vole_keys,
    })
}

pub fn verify_completed_tag(
    delta: Delta,
    outputs: &VerifierOutputs,
    secret: &[u8],
    completed_tag: &[u8; 16],
    completed_tag_mac: &[u8; 16],
) -> Result<()> {
    let bits = secret.len() * 8;
    if outputs.corr_vole_keys.len() != bits {
        bail!("mismatched VOLE correlation keys for tag check");
    }
    let mut expected_key = outputs.t_pub_vole_key;
    let mut k = 0;
    for &byte in secret {
        for bit in 0..8 {
            if ((byte >> (7 - bit)) & 1) != 0 {
                expected_key ^= outputs.corr_vole_keys[k];
            }
            k += 1;
        }
    }
    let expected_mac = expected_key ^ gcm_to_poly(*completed_tag).gfmul(*delta.as_block());
    if !bool::from(expected_mac.to_bytes().ct_eq(completed_tag_mac)) {
        bail!("completed GCM tag or OT mask failed VOLE-ZK verification");
    }
    Ok(())
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as HmacTrait>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

thread_local! {
    static CAPTURED_ECDHE: std::cell::RefCell<Option<Zeroizing<Vec<u8>>>> = const { std::cell::RefCell::new(None) };
}

pub fn with_ecdhe_capture<T>(f: impl FnOnce() -> T) -> (T, Option<Zeroizing<Vec<u8>>>) {
    CAPTURED_ECDHE.with(|slot| {
        *slot.borrow_mut() = None;
    });
    let out = f();
    let captured = CAPTURED_ECDHE.with(|slot| slot.borrow_mut().take());
    (out, captured)
}

#[derive(Debug)]
struct CapturingKxGroup(&'static dyn rustls::crypto::SupportedKxGroup);

struct CapturingActiveKx(Box<dyn rustls::crypto::ActiveKeyExchange>);

impl rustls::crypto::SupportedKxGroup for CapturingKxGroup {
    fn start(&self) -> std::result::Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(CapturingActiveKx(self.0.start()?)))
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn name(&self) -> rustls::NamedGroup {
        self.0.name()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }
}

impl rustls::crypto::ActiveKeyExchange for CapturingActiveKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> std::result::Result<rustls::crypto::SharedSecret, rustls::Error> {
        let secret = self.0.complete(peer_pub_key)?;
        let copy = Zeroizing::new(secret.secret_bytes().to_vec());
        CAPTURED_ECDHE.with(|slot| {
            *slot.borrow_mut() = Some(copy);
        });
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn group(&self) -> rustls::NamedGroup {
        self.0.group()
    }
}

static KX_X25519: CapturingKxGroup = CapturingKxGroup(rustls::crypto::ring::kx_group::X25519);
static KX_SECP256R1: CapturingKxGroup = CapturingKxGroup(rustls::crypto::ring::kx_group::SECP256R1);
static KX_SECP384R1: CapturingKxGroup = CapturingKxGroup(rustls::crypto::ring::kx_group::SECP384R1);

pub fn capturing_kx_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    vec![&KX_X25519, &KX_SECP256R1, &KX_SECP384R1]
}

#[derive(Default)]
pub struct TranscriptTracker {
    hasher: Sha256,
    client_buf: Vec<u8>,
    server_buf: Vec<u8>,
    saw_hrr: bool,
    sh_hash: Option<[u8; 32]>,
    ecdhe: Option<Zeroizing<Vec<u8>>>,
    handshake_secret: Option<Zeroizing<[u8; 32]>>,
    server_hs_keys: Option<record::Keys>,
    client_finished: Option<[u8; 58]>,
}

const MAX_TRACKER_HANDSHAKE: usize = 64 << 10;

impl TranscriptTracker {
    pub fn on_client_plaintext(&mut self, bytes: &[u8]) -> Result<()> {
        if self.client_buf.len().saturating_add(bytes.len()) > MAX_TRACKER_HANDSHAKE {
            bail!("client handshake buffer exceeded limit");
        }
        self.client_buf.extend_from_slice(bytes);
        while self.client_buf.len() >= 4 {
            let msg_len = ((self.client_buf[1] as usize) << 16)
                | ((self.client_buf[2] as usize) << 8)
                | (self.client_buf[3] as usize);
            if msg_len > MAX_TRACKER_HANDSHAKE {
                bail!("client handshake message exceeded limit");
            }
            if self.client_buf.len() < 4 + msg_len {
                break;
            }
            if self.client_buf[0] != 1 {
                bail!("unexpected plaintext client handshake message type");
            }
            let msg: Vec<u8> = self.client_buf.drain(..4 + msg_len).collect();
            self.hasher.update(&msg);
        }
        Ok(())
    }

    pub fn on_server_plaintext(&mut self, bytes: &[u8]) -> Result<()> {
        if self.sh_hash.is_some() {
            return Ok(());
        }
        if self.server_buf.len().saturating_add(bytes.len()) > MAX_TRACKER_HANDSHAKE {
            bail!("server handshake buffer exceeded limit");
        }
        self.server_buf.extend_from_slice(bytes);
        while self.server_buf.len() >= 4 {
            let msg_len = ((self.server_buf[1] as usize) << 16)
                | ((self.server_buf[2] as usize) << 8)
                | (self.server_buf[3] as usize);
            if self.server_buf.len() < 4 + msg_len {
                break;
            }
            if self.server_buf[0] != 2 || msg_len < 34 {
                bail!("unexpected plaintext server handshake message");
            }
            let msg: Vec<u8> = self.server_buf.drain(..4 + msg_len).collect();
            if msg[6..38] == HRR_RANDOM {
                if self.saw_hrr {
                    bail!("duplicate HelloRetryRequest");
                }
                self.saw_hrr = true;
                let ch1_hash: [u8; 32] = std::mem::take(&mut self.hasher).finalize().into();
                self.hasher.update([254u8, 0, 0, 32]);
                self.hasher.update(ch1_hash);
                self.hasher.update(&msg);
            } else {
                self.hasher.update(&msg);
                self.sh_hash = Some(self.hasher.clone().finalize().into());
                self.try_init_server_hs_keys()?;
                break;
            }
        }
        Ok(())
    }

    pub fn set_ecdhe(&mut self, secret: Zeroizing<Vec<u8>>) -> Result<()> {
        self.ecdhe = Some(secret);
        self.try_init_server_hs_keys()
    }

    fn try_init_server_hs_keys(&mut self) -> Result<()> {
        if self.server_hs_keys.is_none()
            && let (Some(sh), Some(ecdhe)) = (self.sh_hash, self.ecdhe.as_ref())
        {
            let hs = derive_handshake_secret(ecdhe);
            let s_hs = hkdf_expand_label_32(&*hs, b"s hs traffic", &sh);
            let mut k_s = Zeroizing::new([0u8; 16]);
            let mut iv_s = [0u8; 12];
            hkdf_expand_label(&*s_hs, b"key", b"", &mut *k_s);
            hkdf_expand_label(&*s_hs, b"iv", b"", &mut iv_s);
            self.server_hs_keys = Some(record::Keys::new(&k_s, iv_s, 0)?);
            iv_s.iter_mut().for_each(|b| *b = 0);
            self.handshake_secret = Some(hs);
        }
        Ok(())
    }

    pub fn on_server_encrypted_record(&mut self, rec: &[u8]) -> Result<()> {
        let keys = self.server_hs_keys.as_mut().ok_or_else(|| anyhow::anyhow!("missing server handshake keys"))?;
        let (kind, plain) = keys.open(rec)?;
        if kind != HANDSHAKE {
            bail!("unexpected inner content type in server handshake flight");
        }
        self.hasher.update(&plain);
        Ok(())
    }

    pub fn set_client_finished(&mut self, rec: &[u8]) -> Result<()> {
        let arr: [u8; 58] = rec.try_into().map_err(|_| anyhow::anyhow!("ClientFinished record must be 58 bytes"))?;
        if arr[..5] != [APPLICATION_DATA, 3, 3, 0, 53] {
            bail!("invalid ClientFinished TLS record header");
        }
        if self.client_finished.is_some() {
            bail!("duplicate ClientFinished record");
        }
        self.client_finished = Some(arr);
        Ok(())
    }

    pub fn sh_hash(&self) -> Option<[u8; 32]> {
        self.sh_hash
    }

    pub fn client_finished(&self) -> Option<[u8; 58]> {
        self.client_finished
    }

    pub fn into_verifier_witness(self) -> Result<([u8; 32], [u8; 58], PrivateWitness)> {
        let sh = self.sh_hash.ok_or_else(|| anyhow::anyhow!("missing ServerHello transcript hash"))?;
        let fin = self.client_finished.ok_or_else(|| anyhow::anyhow!("missing ClientFinished record"))?;
        let hs = self.handshake_secret.ok_or_else(|| anyhow::anyhow!("missing TLS 1.3 handshake secret"))?;
        let full_th: [u8; 32] = self.hasher.finalize().into();
        Ok((
            sh,
            fin,
            PrivateWitness {
                handshake_secret: hs,
                full_transcript_hash: Zeroizing::new(full_th),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::ot::{FORWARD_WIRE, derive_dual_rot_receiver, derive_dual_rot_sender, drive_pair};
    use mpz_ot_core::ideal::rcot::IdealRCOT;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    #[test]
    fn honest_tls13_sealing_verifies_and_any_tampering_fails_before_send() {
        let mut rng = StdRng::seed_from_u64(99);
        let ecdhe = [0x42u8; 32];
        let hs = derive_handshake_secret(&ecdhe);
        let sh_th = [0x11u8; 32];
        let full_th = [0x22u8; 32];

        let c_hs = hkdf_expand_label_32(&*hs, b"c hs traffic", &sh_th);
        let mut k_hs = [0u8; 16];
        let mut iv_hs = [0u8; 12];
        hkdf_expand_label(&*c_hs, b"key", b"", &mut k_hs);
        hkdf_expand_label(&*c_hs, b"iv", b"", &mut iv_hs);
        let fin_key = hkdf_expand_label_32(&*c_hs, b"finished", b"");
        let verify_data = hmac_sha256(&*fin_key, &full_th);
        let mut fin_msg = [0u8; 36];
        fin_msg[..4].copy_from_slice(&[20, 0, 0, 32]);
        fin_msg[4..].copy_from_slice(&verify_data);
        let fin_vec = record::Keys::new(&k_hs, iv_hs, 0).unwrap().seal(HANDSHAKE, &fin_msg).unwrap();
        let client_finished_record: [u8; 58] = fin_vec.try_into().unwrap();

        let empty_hash: [u8; 32] = Sha256::digest([]).into();
        let d1 = hkdf_expand_label_32(&*hs, b"derived", &empty_hash);
        let (ms_prk, _) = Hkdf::<Sha256>::extract(Some(&*d1), &[0u8; 32]);
        let c_ap = hkdf_expand_label_32(ms_prk.as_slice(), b"c ap traffic", &full_th);
        let mut k_c = [0u8; 16];
        let mut iv_c = [0u8; 12];
        hkdf_expand_label(&*c_ap, b"key", b"", &mut k_c);
        hkdf_expand_label(&*c_ap, b"iv", b"", &mut iv_c);

        let full_req = b"GET /i/api/graphql/q/SearchTimeline HTTP/1.1\r\nHost: x.com\r\nCookie: auth_token=secret1234567890\r\n\r\n";
        let hidden = [78..94];
        let secret = &full_req[78..94];
        let mut public_req = full_req.to_vec();
        public_req[78..94].fill(0);

        let bits = secret.len() * 8;
        let (mut ot_recv, mut ot_send) = drive_pair(bits, FORWARD_WIRE);
        let (choices, r_macs) = ot_recv.take_rcot(bits).unwrap();
        let s_keys = ot_send.take_rcot(bits).unwrap();
        let received = derive_dual_rot_receiver(&r_macs);
        let transfers = derive_dual_rot_sender(ot_send.delta(), &s_keys);
        let corr_bits = tag::corrections(secret, &choices).unwrap();

        let mut c_pub_only = public_req.clone();
        c_pub_only.push(APPLICATION_DATA);
        let _ = record::aes128_gcm_seal_in_place(&k_c, &record::nonce(&iv_c, 0), &record::aad(c_pub_only.len()), &mut c_pub_only);

        let stmt = PublicStatement {
            sh_transcript_hash: sh_th,
            client_finished_record,
            public_request: &public_req,
            hidden: &hidden,
            c_pub: &c_pub_only,
        };
        let witness = PrivateWitness {
            handshake_secret: hs,
            full_transcript_hash: Zeroizing::new(full_th),
        };

        let delta_n = Delta::random(&mut rng);
        let budget = rcot_budget(public_req.len());
        let mut rcot = IdealRCOT::new(rng.random(), delta_n.into_inner());
        rcot.alloc(budget);
        rcot.flush().unwrap();
        let (s_zk, r_zk) = rcot.transfer(budget).unwrap();

        let p_out = prove(&stmt, &witness, &r_zk.choices, &r_zk.msgs).unwrap();
        let material = tag::verifier_material(
            &k_c,
            &iv_c,
            0,
            &public_req,
            &hidden,
            &corr_bits,
            &transfers,
            p_out.t_pub_vole_mac,
            &p_out.corr_vole_macs,
        )
        .unwrap();

        let proof_bytes = bincode::serialize(&p_out.proof).unwrap();
        let v_out = verify(&stmt, delta_n, &s_zk.keys, bincode::deserialize(&proof_bytes).unwrap()).unwrap();
        let (wire_rec, completed_tag, completed_tag_mac) = tag::node_record(&material, &hidden, secret, &received).unwrap();
        verify_completed_tag(delta_n, &v_out, secret, &completed_tag, &completed_tag_mac).unwrap();

        let (_, opened_plain) = record::Keys::new(&k_c, iv_c, 0).unwrap().open(&wire_rec).unwrap();
        assert_eq!(opened_plain, full_req);

        let mut wrong_pub = public_req.clone();
        wrong_pub[5] ^= 0x01;
        let bad_stmt = PublicStatement {
            public_request: &wrong_pub,
            ..stmt
        };
        assert!(verify(&bad_stmt, delta_n, &s_zk.keys, bincode::deserialize(&proof_bytes).unwrap()).is_err());

        let mut bad_fin = client_finished_record;
        bad_fin[10] ^= 0x01;
        let bad_fin_stmt = PublicStatement {
            client_finished_record: bad_fin,
            ..stmt
        };
        assert!(verify(&bad_fin_stmt, delta_n, &s_zk.keys, p_out.proof).is_err());

        let mut bad_material = material;
        bad_material.masked[3][0] ^= 0x01;
        let (_, bad_tag, bad_tag_mac) = tag::node_record(&bad_material, &hidden, secret, &received).unwrap();
        assert!(verify_completed_tag(delta_n, &v_out, secret, &bad_tag, &bad_tag_mac).is_err());
    }
}
