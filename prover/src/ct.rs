use std::{collections::HashSet, fmt, sync::Arc};

use rustls::{
    DigitallySignedStruct, Error as TlsError, OtherError, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};

use crate::{ct_logs::KNOWN_CT_LOGS, redditpolicy, xpolicy};

const SCT_EXT_OID: &[u8] = &[0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
const MAX_CLOCK_SKEW_MS: u64 = 300_000;
const MIN_DISTINCT_SCTS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyAlg {
    EcdsaP256,
    EcdsaP384,
    Rsa,
    Ed25519,
}

#[derive(Clone, Copy)]
pub struct CtLog<'a> {
    pub id: [u8; 32],
    pub alg: KeyAlg,
    pub raw_key: &'a [u8],
}

fn fixed_origin_requires_ct(server_name: &ServerName<'_>) -> bool {
    let ServerName::DnsName(dns) = server_name else {
        return false;
    };
    matches!(dns.as_ref(), xpolicy::HOST | redditpolicy::WWW_HOST | redditpolicy::OAUTH_HOST)
}

pub struct CtEnforcingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    enforce_ct: bool,
    extra_logs: Vec<([u8; 32], KeyAlg, Vec<u8>)>,
}

impl fmt::Debug for CtEnforcingVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtEnforcingVerifier").field("enforce_ct", &self.enforce_ct).finish()
    }
}

impl CtEnforcingVerifier {
    pub fn new(roots: RootCertStore, enforce_ct: bool) -> Result<Arc<Self>, anyhow::Error> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
        Ok(Arc::new(Self { inner, enforce_ct, extra_logs: Vec::new() }))
    }

    #[cfg(test)]
    pub fn with_test_logs(roots: RootCertStore, logs: Vec<([u8; 32], KeyAlg, Vec<u8>)>) -> Result<Arc<Self>, anyhow::Error> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
        Ok(Arc::new(Self { inner, enforce_ct: true, extra_logs: logs }))
    }
}

impl ServerCertVerifier for CtEnforcingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let verified = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        if self.enforce_ct && fixed_origin_requires_ct(server_name) {
            let Some(issuer) = intermediates.first() else {
                return Err(TlsError::Other(OtherError(Arc::new( std::io::Error::other("missing issuer certificate for CT verification") ))));
            };
            let now_ms = now.as_secs().saturating_mul(1000);
            verify_embedded_scts(end_entity.as_ref(), issuer.as_ref(), now_ms, &self.extra_logs)
                .map_err(|e| TlsError::Other(OtherError(Arc::new(std::io::Error::other(e.to_string())))))?;
        }
        Ok(verified)
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn read_tlv(input: &[u8], at: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *input.get(at)?;
    let first = *input.get(at + 1)?;
    let (len, start) = if first & 0x80 == 0 {
        (first as usize, at + 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = input.get(at + 2..at + 2 + count)?;
        if bytes[0] == 0 {
            return None;
        }
        let len = bytes.iter().fold(0usize, |acc, &b| (acc << 8) | b as usize);
        if len < 128 {
            return None;
        }
        (len, at + 2 + count)
    };
    let end = start.checked_add(len)?;
    let value = input.get(start..end)?;
    Some((tag, value, end))
}

fn encode_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(6 + len);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, len as u8]);
    } else if len <= 0xffff {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    } else if len <= 0xff_ffff {
        out.extend_from_slice(&[0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    } else {
        out.extend_from_slice(&[0x84, (len >> 24) as u8, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(body);
    out
}

fn extract_issuer_spki_hash(issuer_der: &[u8]) -> anyhow::Result<[u8; 32]> {
    let (0x30, cert_body, end) = read_tlv(issuer_der, 0).ok_or_else(|| anyhow::anyhow!("malformed issuer certificate"))? else {
        anyhow::bail!("issuer certificate is not a SEQUENCE");
    };
    if end != issuer_der.len() {
        anyhow::bail!("trailing bytes in issuer certificate");
    }
    let (0x30, tbs_body, _) = read_tlv(cert_body, 0).ok_or_else(|| anyhow::anyhow!("malformed issuer TBS"))? else {
        anyhow::bail!("issuer TBS is not a SEQUENCE");
    };
    let mut pos = 0;
    let (first_tag, _, next) = read_tlv(tbs_body, pos).ok_or_else(|| anyhow::anyhow!("empty issuer TBS"))?;
    if first_tag == 0xa0 {
        pos = next;
    }
    for _ in 0..5 {
        let (_, _, next) = read_tlv(tbs_body, pos).ok_or_else(|| anyhow::anyhow!("truncated issuer TBS"))?;
        pos = next;
    }
    let spki_start = pos;
    let (0x30, _, spki_end) = read_tlv(tbs_body, spki_start).ok_or_else(|| anyhow::anyhow!("missing issuer SPKI"))? else {
        anyhow::bail!("issuer SPKI is not a SEQUENCE");
    };
    Ok(Sha256::digest(&tbs_body[spki_start..spki_end]).into())
}

fn reconstruct_precert_and_sct_list(leaf_der: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let (0x30, cert_body, end) = read_tlv(leaf_der, 0).ok_or_else(|| anyhow::anyhow!("malformed leaf certificate"))? else {
        anyhow::bail!("leaf certificate is not a SEQUENCE");
    };
    if end != leaf_der.len() {
        anyhow::bail!("trailing bytes in leaf certificate");
    }
    let (0x30, tbs_body, _) = read_tlv(cert_body, 0).ok_or_else(|| anyhow::anyhow!("malformed leaf TBS"))? else {
        anyhow::bail!("leaf TBS is not a SEQUENCE");
    };
    let mut fields = Vec::new();
    let mut pos = 0;
    while pos < tbs_body.len() {
        let start = pos;
        let (tag, val, next) = read_tlv(tbs_body, pos).ok_or_else(|| anyhow::anyhow!("malformed leaf TBS field"))?;
        fields.push((tag, val, &tbs_body[start..next]));
        pos = next;
    }
    let mut sct_list_bytes = None;
    let mut rebuilt_tbs = Vec::with_capacity(tbs_body.len());
    for (tag, val, raw_field) in fields {
        if tag != 0xa3 {
            rebuilt_tbs.extend_from_slice(raw_field);
            continue;
        }
        let (0x30, exts_seq, exts_end) = read_tlv(val, 0).ok_or_else(|| anyhow::anyhow!("malformed extensions block"))? else {
            anyhow::bail!("extensions block is not a SEQUENCE");
        };
        if exts_end != val.len() {
            anyhow::bail!("trailing bytes in extensions wrapper");
        }
        let mut kept_exts = Vec::with_capacity(exts_seq.len());
        let mut epos = 0;
        while epos < exts_seq.len() {
            let estart = epos;
            let (0x30, ext_body, enext) = read_tlv(exts_seq, epos).ok_or_else(|| anyhow::anyhow!("malformed X.509 extension"))? else {
                anyhow::bail!("X.509 extension is not a SEQUENCE");
            };
            epos = enext;
            let (0x06, oid_val, mut after_oid) = read_tlv(ext_body, 0).ok_or_else(|| anyhow::anyhow!("missing extension OID"))? else {
                anyhow::bail!("extension ID is not an OID");
            };
            if ext_body.get(after_oid) == Some(&0x01) {
                let (_, _, next_bool) = read_tlv(ext_body, after_oid).ok_or_else(|| anyhow::anyhow!("malformed critical flag"))?;
                after_oid = next_bool;
            }
            let (0x04, octets, ext_end) = read_tlv(ext_body, after_oid).ok_or_else(|| anyhow::anyhow!("missing extension value"))? else {
                anyhow::bail!("extension value is not an OCTET STRING");
            };
            if ext_end != ext_body.len() {
                anyhow::bail!("trailing bytes in extension");
            }
            if &ext_body[..2 + oid_val.len()] == SCT_EXT_OID {
                if sct_list_bytes.is_some() {
                    anyhow::bail!("duplicate embedded SCT extension");
                }
                let (0x04, inner_list, inner_end) = read_tlv(octets, 0).ok_or_else(|| anyhow::anyhow!("malformed embedded SCT OCTET STRING"))? else {
                    anyhow::bail!("embedded SCT payload is not an OCTET STRING");
                };
                if inner_end != octets.len() {
                    anyhow::bail!("trailing bytes in embedded SCT OCTET STRING");
                }
                sct_list_bytes = Some(inner_list.to_vec());
            } else {
                kept_exts.extend_from_slice(&exts_seq[estart..enext]);
            }
        }
        if !kept_exts.is_empty() {
            let seq = encode_tlv(0x30, &kept_exts);
            let explicit = encode_tlv(0xa3, &seq);
            rebuilt_tbs.extend_from_slice(&explicit);
        }
    }
    let sct_list = sct_list_bytes.ok_or_else(|| anyhow::anyhow!("certificate carries no embedded CT SCTs"))?;
    let precert_tbs = encode_tlv(0x30, &rebuilt_tbs);
    Ok((precert_tbs, sct_list))
}

fn find_log<'a>(log_id: &[u8; 32], extra: &'a [([u8; 32], KeyAlg, Vec<u8>)]) -> Option<CtLog<'a>> {
    for (id, alg, key) in extra {
        if id == log_id {
            return Some(CtLog { id: *id, alg: *alg, raw_key: key.as_slice() });
        }
    }
    for (id, alg, key) in KNOWN_CT_LOGS {
        if id == log_id {
            return Some(CtLog { id: *id, alg: *alg, raw_key: key });
        }
    }
    None
}

fn verify_single_precert_sct(
    sct: &[u8],
    issuer_key_hash: &[u8; 32],
    precert_tbs: &[u8],
    now_ms: u64,
    extra_logs: &[([u8; 32], KeyAlg, Vec<u8>)],
) -> anyhow::Result<Option<[u8; 32]>> {
    if sct.len() < 1 + 32 + 8 + 2 + 2 + 2 {
        anyhow::bail!("truncated SCT");
    }
    if sct[0] != 0 {
        return Ok(None);
    }
    let log_id: [u8; 32] = sct[1..33].try_into().unwrap();
    let timestamp = u64::from_be_bytes(sct[33..41].try_into().unwrap());
    let ext_len = u16::from_be_bytes([sct[41], sct[42]]) as usize;
    let sig_start = 43usize.checked_add(ext_len).ok_or_else(|| anyhow::anyhow!("overflow in SCT extensions"))?;
    let header_tail = sct.get(sig_start..sig_start + 4).ok_or_else(|| anyhow::anyhow!("truncated SCT signature header"))?;
    let sig_alg = u16::from_be_bytes([header_tail[0], header_tail[1]]);
    let sig_len = u16::from_be_bytes([header_tail[2], header_tail[3]]) as usize;
    let sig = sct.get(sig_start + 4..sig_start + 4 + sig_len).ok_or_else(|| anyhow::anyhow!("truncated SCT signature"))?;
    if sig_start + 4 + sig_len != sct.len() {
        anyhow::bail!("trailing bytes inside SCT");
    }
    let Some(log) = find_log(&log_id, extra_logs) else {
        return Ok(None);
    };
    if timestamp > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        anyhow::bail!("SCT timestamp is in the future");
    }
    if precert_tbs.len() > 0xff_ffff {
        anyhow::bail!("precertificate TBS exceeds 24-bit length");
    }
    let exts = &sct[43..sig_start];
    let mut signed = Vec::with_capacity(1 + 1 + 8 + 2 + 32 + 3 + precert_tbs.len() + 2 + exts.len());
    signed.extend_from_slice(&[0x00, 0x00]);
    signed.extend_from_slice(&timestamp.to_be_bytes());
    signed.extend_from_slice(&[0x00, 0x01]);
    signed.extend_from_slice(issuer_key_hash);
    let tbs_len = precert_tbs.len() as u32;
    signed.extend_from_slice(&[(tbs_len >> 16) as u8, (tbs_len >> 8) as u8, tbs_len as u8]);
    signed.extend_from_slice(precert_tbs);
    signed.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    signed.extend_from_slice(exts);

    let alg: &dyn ring::signature::VerificationAlgorithm = match (log.alg, sig_alg) {
        (KeyAlg::EcdsaP256, 0x0403) => &ring::signature::ECDSA_P256_SHA256_ASN1,
        (KeyAlg::EcdsaP384, 0x0503) => &ring::signature::ECDSA_P384_SHA384_ASN1,
        (KeyAlg::Rsa, 0x0401) => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        (KeyAlg::Ed25519, 0x0807) => &ring::signature::ED25519,
        _ => anyhow::bail!("SCT signature algorithm does not match CT log key"),
    };
    ring::signature::UnparsedPublicKey::new(alg, log.raw_key)
        .verify(&signed, sig)
        .map_err(|_| anyhow::anyhow!("invalid CT SCT signature"))?;
    Ok(Some(log_id))
}

pub fn verify_embedded_scts(
    leaf_der: &[u8],
    issuer_der: &[u8],
    now_ms: u64,
    extra_logs: &[([u8; 32], KeyAlg, Vec<u8>)],
) -> anyhow::Result<()> {
    let issuer_key_hash = extract_issuer_spki_hash(issuer_der)?;
    let (precert_tbs, list) = reconstruct_precert_and_sct_list(leaf_der)?;
    if list.len() < 2 {
        anyhow::bail!("empty SCT list");
    }
    let total_len = u16::from_be_bytes([list[0], list[1]]) as usize;
    if total_len == 0 || 2 + total_len != list.len() {
        anyhow::bail!("malformed SCT list length");
    }
    let mut distinct_logs = HashSet::new();
    let mut pos = 2;
    while pos < list.len() {
        let header = list.get(pos..pos + 2).ok_or_else(|| anyhow::anyhow!("truncated SCT entry length"))?;
        let entry_len = u16::from_be_bytes([header[0], header[1]]) as usize;
        if entry_len == 0 {
            anyhow::bail!("empty SCT entry");
        }
        let sct = list.get(pos + 2..pos + 2 + entry_len).ok_or_else(|| anyhow::anyhow!("truncated SCT entry"))?;
        pos += 2 + entry_len;
        if let Some(id) = verify_single_precert_sct(sct, &issuer_key_hash, &precert_tbs, now_ms, extra_logs)? {
            distinct_logs.insert(id);
        }
    }
    if distinct_logs.len() < MIN_DISTINCT_SCTS {
        anyhow::bail!("certificate has fewer than {MIN_DISTINCT_SCTS} valid CT SCTs from distinct logs");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CustomExtension, IsCa, KeyPair};
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _},
    };

    fn make_test_log() -> ([u8; 32], EcdsaKeyPair, Vec<u8>) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let raw = kp.public_key().as_ref().to_vec();
        let alg_id = encode_tlv(
            0x30,
            &[
                0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ],
        );
        let mut bitstr = vec![0x00];
        bitstr.extend_from_slice(&raw);
        let spki = encode_tlv(0x30, &[alg_id, encode_tlv(0x03, &bitstr)].concat());
        let id: [u8; 32] = Sha256::digest(&spki).into();
        (id, kp, raw)
    }

    fn sign_precert_sct(log_id: &[u8; 32], log_kp: &EcdsaKeyPair, issuer_hash: &[u8; 32], precert_tbs: &[u8], ts: u64) -> Vec<u8> {
        let rng = SystemRandom::new();
        let mut signed = Vec::new();
        signed.extend_from_slice(&[0x00, 0x00]);
        signed.extend_from_slice(&ts.to_be_bytes());
        signed.extend_from_slice(&[0x00, 0x01]);
        signed.extend_from_slice(issuer_hash);
        let l = precert_tbs.len() as u32;
        signed.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        signed.extend_from_slice(precert_tbs);
        signed.extend_from_slice(&0u16.to_be_bytes());
        let sig = log_kp.sign(&rng, &signed).unwrap();
        let mut sct = Vec::new();
        sct.push(0);
        sct.extend_from_slice(log_id);
        sct.extend_from_slice(&ts.to_be_bytes());
        sct.extend_from_slice(&0u16.to_be_bytes());
        sct.extend_from_slice(&0x0403u16.to_be_bytes());
        sct.extend_from_slice(&(sig.as_ref().len() as u16).to_be_bytes());
        sct.extend_from_slice(sig.as_ref());
        sct
    }

    #[test]
    fn enforces_two_distinct_valid_precert_scts_and_rejects_missing_or_single_log() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer_der = ca_cert.der().to_vec();
        let issuer_hash = extract_issuer_spki_hash(&issuer_der).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let base_params = CertificateParams::new(vec!["x.com".into()]).unwrap();
        let precert_dummy = base_params.clone().signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let (_, cert_body, _) = read_tlv(precert_dummy.der().as_ref(), 0).unwrap();
        let (_, tbs_body, tbs_end) = read_tlv(cert_body, 0).unwrap();
        assert!(tbs_body.len() < tbs_end);
        let precert_tbs = cert_body[..tbs_end].to_vec();

        let now_ms = 1_798_500_000_000u64;
        assert!(verify_embedded_scts(precert_dummy.der().as_ref(), &issuer_der, now_ms, &[]).is_err());

        let (id1, kp1, raw1) = make_test_log();
        let (id2, kp2, raw2) = make_test_log();
        let sct1 = sign_precert_sct(&id1, &kp1, &issuer_hash, &precert_tbs, now_ms - 1000);
        let sct2 = sign_precert_sct(&id2, &kp2, &issuer_hash, &precert_tbs, now_ms - 500);

        let pack_list = |scts: &[&[u8]]| -> CustomExtension {
            let mut entries = Vec::new();
            for s in scts {
                entries.extend_from_slice(&(s.len() as u16).to_be_bytes());
                entries.extend_from_slice(s);
            }
            let mut list = (entries.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&entries);
            let octets = encode_tlv(0x04, &list);
            CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2], octets)
        };

        let mut single_params = base_params.clone();
        single_params.serial_number = precert_dummy.params().serial_number.clone();
        single_params.not_before = precert_dummy.params().not_before;
        single_params.not_after = precert_dummy.params().not_after;
        single_params.custom_extensions.push(pack_list(&[&sct1, &sct1]));
        let single_cert = single_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let logs = vec![(id1, KeyAlg::EcdsaP256, raw1.clone()), (id2, KeyAlg::EcdsaP256, raw2.clone())];
        assert!(verify_embedded_scts(single_cert.der().as_ref(), &issuer_der, now_ms, &logs).is_err());

        let mut dual_params = base_params;
        dual_params.serial_number = precert_dummy.params().serial_number.clone();
        dual_params.not_before = precert_dummy.params().not_before;
        dual_params.not_after = precert_dummy.params().not_after;
        dual_params.custom_extensions.push(pack_list(&[&sct1, &sct2]));
        let dual_cert = dual_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        assert!(verify_embedded_scts(dual_cert.der().as_ref(), &issuer_der, now_ms, &logs).is_ok());

        let mut tampered_sct2 = sct2.clone();
        *tampered_sct2.last_mut().unwrap() ^= 0x01;
        let mut bad_params = CertificateParams::new(vec!["x.com".into()]).unwrap();
        bad_params.serial_number = precert_dummy.params().serial_number.clone();
        bad_params.not_before = precert_dummy.params().not_before;
        bad_params.not_after = precert_dummy.params().not_after;
        bad_params.custom_extensions.push(pack_list(&[&sct1, &tampered_sct2]));
        let bad_cert = bad_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        assert!(verify_embedded_scts(bad_cert.der().as_ref(), &issuer_der, now_ms, &logs).is_err());
    }
}
