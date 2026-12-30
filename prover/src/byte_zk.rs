use std::sync::Arc;

use anyhow::{Result, bail};
use blake3::Hasher;
use mpz_circuits::{Circuit, CircuitBuilder};
use mpz_core::{Block, bitvec::BitVec};
use mpz_memory_core::{
    Memory, MemoryExt, ToRaw, ViewExt,
    binary::U8,
    correlated::{Delta, Key, Mac},
};
use mpz_zk_core::{
    Prover, UV, Verifier,
    store::{ProverFlush, ProverStore, VerifierStore},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

const BIND_DOMAIN: &str = "scarlett-byte-bind/1";
const TRANSCRIPT_DOMAIN: &str = "scarlett-byte-zk/1";

#[derive(Serialize, Deserialize)]
pub struct ByteZkProof {
    pub commit_flush: ProverFlush,
    pub adjust: BitVec,
    pub uv: UV,
    pub output_flush: ProverFlush,
    pub bind_tag: [u8; 32],
}

pub fn valid_hidden_byte(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte) && byte != b';'
}

pub fn build_alphabet_circuit(num_bytes: usize) -> Result<Arc<Circuit>> {
    if num_bytes == 0 {
        bail!("hidden-byte circuit requires at least one byte");
    }
    let mut builder = CircuitBuilder::new();
    let mut acc = None;
    for _ in 0..num_bytes {
        let bits: [_; 8] = std::array::from_fn(|_| builder.add_input());
        let not_b7 = builder.add_inv_gate(bits[7]);

        let low7_and_01 = builder.add_and_gate(bits[0], bits[1]);
        let low7_and_23 = builder.add_and_gate(bits[2], bits[3]);
        let low7_and_45 = builder.add_and_gate(bits[4], bits[5]);
        let low7_and_03 = builder.add_and_gate(low7_and_01, low7_and_23);
        let low7_and_46 = builder.add_and_gate(low7_and_45, bits[6]);
        let is_7f_low = builder.add_and_gate(low7_and_03, low7_and_46);
        let not_7f = builder.add_inv_gate(is_7f_low);

        let nb0 = builder.add_inv_gate(bits[0]);
        let nb1 = builder.add_inv_gate(bits[1]);
        let nb2 = builder.add_inv_gate(bits[2]);
        let nb3 = builder.add_inv_gate(bits[3]);
        let nb4 = builder.add_inv_gate(bits[4]);
        let z01 = builder.add_and_gate(nb0, nb1);
        let z23 = builder.add_and_gate(nb2, nb3);
        let z03 = builder.add_and_gate(z01, z23);
        let all_low5_zero = builder.add_and_gate(z03, nb4);
        let any_low5 = builder.add_inv_gate(all_low5_zero);
        let b5_and_low5 = builder.add_and_gate(bits[5], any_low5);
        let nb6 = builder.add_inv_gate(bits[6]);
        let not_b5_low5 = builder.add_inv_gate(b5_and_low5);
        let below_21 = builder.add_and_gate(nb6, not_b5_low5);
        let ge_21 = builder.add_inv_gate(below_21);

        let m_01 = low7_and_01;
        let m_34 = builder.add_and_gate(bits[3], bits[4]);
        let m_5_nb2 = builder.add_and_gate(bits[5], nb2);
        let m_a = builder.add_and_gate(m_01, m_34);
        let m_b = builder.add_and_gate(m_5_nb2, nb6);
        let is_3b = builder.add_and_gate(m_a, m_b);
        let not_3b = builder.add_inv_gate(is_3b);

        let ok_a = builder.add_and_gate(not_b7, not_7f);
        let ok_b = builder.add_and_gate(ge_21, not_3b);
        let byte_ok = builder.add_and_gate(ok_a, ok_b);

        acc = Some(match acc {
            None => byte_ok,
            Some(prev) => builder.add_and_gate(prev, byte_ok),
        });
    }
    let final_ok = acc.expect("num_bytes >= 1");
    let out = builder.add_id_gate(final_ok);
    builder.add_output(out);
    Ok(Arc::new(builder.build()?))
}

pub fn zk_rcot_count(num_bytes: usize) -> Result<usize> {
    let circ = build_alphabet_circuit(num_bytes)?;
    Ok(num_bytes * 8 + circ.and_count() + 128)
}

pub fn prove(
    secret: &[u8],
    rot_macs: &[Block],
    zk_choices: &[bool],
    zk_macs: &[Block],
) -> Result<ByteZkProof> {
    if let Some(&bad) = secret.iter().find(|&&b| !valid_hidden_byte(b)) {
        bail!("hidden credential byte 0x{bad:02x} violates printable token policy");
    }
    prove_inner(secret, rot_macs, zk_choices, zk_macs, true)
}

#[cfg(test)]
pub fn prove_unchecked(
    secret: &[u8],
    rot_macs: &[Block],
    zk_choices: &[bool],
    zk_macs: &[Block],
) -> Result<ByteZkProof> {
    prove_inner(secret, rot_macs, zk_choices, zk_macs, false)
}

fn prove_inner(
    secret: &[u8],
    rot_macs: &[Block],
    zk_choices: &[bool],
    zk_macs: &[Block],
    enforce_output: bool,
) -> Result<ByteZkProof> {
    if secret.is_empty() {
        bail!("hidden-byte proof requires non-empty secret");
    }
    let bits = secret.len() * 8;
    if rot_macs.len() != bits {
        bail!("mismatched ROT MAC count for hidden-byte binding");
    }
    let circ = build_alphabet_circuit(secret.len())?;
    let needed = bits + circ.and_count() + 128;
    if zk_choices.len() != needed || zk_macs.len() != needed {
        bail!("mismatched ZK RCOT count for hidden-byte proof");
    }

    let mut transcript = Hasher::new_derive_key(TRANSCRIPT_DOMAIN);
    transcript.update(&(secret.len() as u64).to_be_bytes());

    let mut store = ProverStore::new();
    let input_vec = store.alloc_vec::<U8>(secret.len())?;
    let out_slice = store.alloc_output(1);
    store.mark_private(input_vec)?;
    store.assign(input_vec, secret.to_vec())?;
    store.commit(input_vec)?;
    let mut decoded_out = store.decode_raw(out_slice)?;

    let commit_masks = BitVec::from_iter(zk_choices[..bits].iter().copied());
    let commit_macs = Mac::from_blocks(zk_macs[..bits].to_vec());
    store.set_macs(&commit_masks, &commit_macs)?;
    let commit_flush = store.send_flush(&mut transcript)?;
    store.complete_flush()?;

    let input_macs = store.try_get_macs(input_vec.to_raw())?.to_vec();

    let mut bind_hasher = Hasher::new_derive_key(BIND_DOMAIN);
    for byte_idx in 0..secret.len() {
        for b_msb in 0..8 {
            let rot_idx = byte_idx * 8 + b_msb;
            let u8_wire = byte_idx * 8 + (7 - b_msb);
            let combined = rot_macs[rot_idx] ^ *input_macs[u8_wire].as_block();
            bind_hasher.update(&combined.to_bytes());
        }
    }
    let bind_tag: [u8; 32] = bind_hasher.finalize().into();
    transcript.update(&bind_tag);

    let gate_end = bits + circ.and_count();
    let gate_masks = &zk_choices[bits..gate_end];
    let gate_macs = Mac::from_blocks(zk_macs[bits..gate_end].to_vec());

    let mut prover = Prover::default();
    let mut exec = prover.execute(circ, &input_macs, gate_masks, &gate_macs)?;
    let adjust = BitVec::from_iter(exec.iter());
    let out_macs = exec.finish()?;

    let svole_choices = &zk_choices[gate_end..gate_end + 128];
    let svole_ev = &zk_macs[gate_end..gate_end + 128];
    let uv = prover.check(&mut transcript, svole_choices, svole_ev)?;

    store.set_output_macs(out_slice, &out_macs)?;
    let output_flush = store.send_flush(&mut transcript)?;
    store.complete_flush()?;
    let ok_bits = decoded_out.try_recv().ok().flatten().ok_or_else(|| anyhow::anyhow!("missing byte-ZK output"))?;
    if enforce_output && (ok_bits.len() != 1 || !ok_bits[0]) {
        bail!("hidden-byte circuit evaluated to false");
    }

    Ok(ByteZkProof { commit_flush, adjust, uv, output_flush, bind_tag })
}

pub fn verify(
    num_bytes: usize,
    delta: Delta,
    rot_keys: &[Block],
    corrections: &[bool],
    zk_keys: &[Block],
    proof: ByteZkProof,
) -> Result<()> {
    if num_bytes == 0 {
        bail!("hidden-byte verification requires at least one byte");
    }
    let bits = num_bytes * 8;
    if rot_keys.len() != bits || corrections.len() != bits {
        bail!("mismatched ROT key or correction count");
    }
    let circ = build_alphabet_circuit(num_bytes)?;
    let needed = bits + circ.and_count() + 128;
    if zk_keys.len() != needed {
        bail!("mismatched ZK RCOT key count");
    }
    if proof.adjust.len() != circ.and_count() {
        bail!("invalid hidden-byte adjustment bit length");
    }

    let mut transcript = Hasher::new_derive_key(TRANSCRIPT_DOMAIN);
    transcript.update(&(num_bytes as u64).to_be_bytes());

    let mut store = VerifierStore::new(delta);
    let input_vec = store.alloc_vec::<U8>(num_bytes)?;
    let out_slice = store.alloc_output(1);
    store.mark_blind(input_vec)?;
    store.commit(input_vec)?;
    let mut decoded_out = store.decode_raw(out_slice)?;

    let commit_keys = Key::from_blocks(zk_keys[..bits].to_vec());
    store.set_keys(&commit_keys)?;
    store.mark_flush_pending()?;
    store.receive_flush(proof.commit_flush, &mut transcript)?;

    let input_keys = store.try_get_keys(input_vec.to_raw())?.to_vec();

    let mut bind_hasher = Hasher::new_derive_key(BIND_DOMAIN);
    let delta_block = *delta.as_block();
    for byte_idx in 0..num_bytes {
        for b_msb in 0..8 {
            let rot_idx = byte_idx * 8 + b_msb;
            let u8_wire = byte_idx * 8 + (7 - b_msb);
            let mut adjusted_rot = rot_keys[rot_idx];
            if corrections[rot_idx] {
                adjusted_rot ^= delta_block;
            }
            let combined = adjusted_rot ^ *input_keys[u8_wire].as_block();
            bind_hasher.update(&combined.to_bytes());
        }
    }
    let expected_bind: [u8; 32] = bind_hasher.finalize().into();
    if !bool::from(expected_bind.ct_eq(&proof.bind_tag)) {
        bail!("hidden-byte OT witness binding check failed");
    }
    transcript.update(&proof.bind_tag);

    let gate_end = bits + circ.and_count();
    let gate_keys = Key::from_blocks(zk_keys[bits..gate_end].to_vec());

    let mut verifier = Verifier::new(delta);
    let mut exec = verifier.execute(circ, &input_keys, &gate_keys)?;
    {
        let mut consumer = exec.consumer();
        for bit in proof.adjust.iter().by_vals() {
            consumer.next(bit);
        }
    }
    let out_keys = exec.finish()?;

    let svole_keys = &zk_keys[gate_end..gate_end + 128];
    verifier.check(&mut transcript, svole_keys, proof.uv)?;

    store.set_output_keys(out_slice, &out_keys)?;
    store.mark_flush_pending()?;
    store.receive_flush(proof.output_flush, &mut transcript)?;

    let ok_bits = decoded_out.try_recv().ok().flatten().ok_or_else(|| anyhow::anyhow!("missing verified byte-ZK output"))?;
    if ok_bits.len() != 1 || !ok_bits[0] {
        bail!("hidden-byte policy rejected by ZK circuit");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_circuits::evaluate;
    use mpz_ot_core::ideal::rcot::IdealRCOT;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    #[test]
    fn circuit_matches_valid_hidden_byte_across_all_256_values() {
        let circ = build_alphabet_circuit(1).unwrap();
        for b in 0u8..=255u8 {
            let input = [b];
            let out: bool = evaluate!(circ, input).unwrap();
            assert_eq!(out, valid_hidden_byte(b), "byte 0x{b:02x}");
        }
    }

    #[test]
    fn valid_credentials_verify_and_control_bytes_or_mismatched_ot_fail() {
        let mut rng = StdRng::seed_from_u64(42);
        let delta = Delta::random(&mut rng);
        let mut rcot = IdealRCOT::new(rng.random(), delta.into_inner());

        let secret = b"auth_token_value_1234567890_ABC~.-_%";
        let bits = secret.len() * 8;
        let zk_needed = zk_rcot_count(secret.len()).unwrap();

        rcot.alloc(bits + zk_needed);
        rcot.flush().unwrap();
        let (s_rot, r_rot) = rcot.transfer(bits).unwrap();
        let (s_zk, r_zk) = rcot.transfer(zk_needed).unwrap();

        let corrections = crate::relay::tag::corrections(secret, &r_rot.choices).unwrap();
        let proof = prove(secret, &r_rot.msgs, &r_zk.choices, &r_zk.msgs).unwrap();
        verify(secret.len(), delta, &s_rot.keys, &corrections, &s_zk.keys, proof).unwrap();

        for bad_byte in [b'\r', b'\n', b'\0', b' ', b';', 0x7f, 0x80, 0xff] {
            let bad = [b'a', bad_byte, b'z'];
            let b_bits = bad.len() * 8;
            let b_zk = zk_rcot_count(bad.len()).unwrap();
            rcot.alloc(b_bits + b_zk);
            rcot.flush().unwrap();
            let (_, rr_rot) = rcot.transfer(b_bits).unwrap();
            let (_, rr_zk) = rcot.transfer(b_zk).unwrap();
            assert!(prove(&bad, &rr_rot.msgs, &rr_zk.choices, &rr_zk.msgs).is_err());
        }

        rcot.alloc(bits + zk_needed);
        rcot.flush().unwrap();
        let (s_rot2, r_rot2) = rcot.transfer(bits).unwrap();
        let (s_zk2, r_zk2) = rcot.transfer(zk_needed).unwrap();
        let mut evil_secret = secret.to_vec();
        evil_secret[3] = b'\r';
        let evil_corrections = crate::relay::tag::corrections(&evil_secret, &r_rot2.choices).unwrap();
        let honest_proof = prove(secret, &r_rot2.msgs, &r_zk2.choices, &r_zk2.msgs).unwrap();
        assert!(verify(secret.len(), delta, &s_rot2.keys, &evil_corrections, &s_zk2.keys, honest_proof).is_err());
    }
}
