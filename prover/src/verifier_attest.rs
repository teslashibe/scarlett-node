use std::{env, path::Path};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const PROOF_TYPE: &str = "scarlett-verifier-receipt/1";
const DOMAIN: &[u8] = b"scarlett-verifier-receipt/1\x00";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    #[serde(rename = "type")]
    pub kind: String,
    pub key_id: String,
    pub receipt_sha256: String,
    pub signed_at_ms: u64,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PublicKeyView {
    pub key_id: String,
    pub alg: &'static str,
    pub public_key: String,
    pub proof_type: &'static str,
    pub proof_types: [&'static str; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_doc: Option<String>,
}

pub struct Signer {
    key_pair: Ed25519KeyPair,
    key_id: String,
    public_key: [u8; 32],
    attestation_doc: Option<String>,
}

#[derive(Serialize)]
struct XExchangeCommit<'a> {
    body_sha256: String,
    fulfilled: bool,
    http_status: u16,
    index: usize,
    operation: &'a str,
    query_id: &'a str,
}

#[derive(Serialize)]
struct XReceiptCommit<'a> {
    attempt: &'a str,
    exchanges: Vec<XExchangeCommit<'a>>,
    expires_at_ms: u64,
    fence: &'a str,
    job_id: &'a str,
    request_sha256: &'a str,
    status: &'static str,
}

#[derive(Serialize)]
pub struct WebHopInput<'a> {
    pub body_bytes: usize,
    pub body_sha256: &'a str,
    pub cert_chain_sha256: &'a str,
    pub index: usize,
    pub leaf_cert_sha256: &'a str,
    pub response_sha256: &'a str,
    pub server_name: &'a str,
    pub status_code: u16,
    pub url: &'a str,
}

#[derive(Serialize)]
struct WebReceiptCommit<'a> {
    attempt: &'a str,
    expires_at_ms: u64,
    fence: &'a str,
    hops: &'a [WebHopInput<'a>],
    job_id: &'a str,
    request_sha256: &'a str,
    status: &'static str,
}

#[derive(Serialize)]
struct Envelope<'a> {
    key_id: &'a str,
    receipt_sha256: &'a str,
    signed_at_ms: u64,
    #[serde(rename = "type")]
    kind: &'static str,
}

pub struct XExchangeInput<'a> {
    pub index: usize,
    pub fulfilled: bool,
    pub operation: &'a str,
    pub query_id: &'a str,
    pub http_status: u16,
    pub body: &'a str,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn key_id_for(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    format!("verifier-{}", &hex(digest.as_slice())[..16])
}

fn decode_seed(raw: &str) -> Result<Zeroizing<[u8; 32]>> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        bail!("verifier signing key must be 64 lowercase hex characters");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    for (i, out) in seed.iter_mut().enumerate() {
        *out = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16)?;
    }
    Ok(seed)
}

impl Signer {
    pub fn from_seed_hex(raw: &str, attestation_doc: Option<String>) -> Result<Self> {
        if let Some(doc) = attestation_doc.as_deref()
            && (doc.is_empty() || doc.len() > 64 << 10 || doc.bytes().any(|b| !(0x21..=0x7e).contains(&b)))
        {
            bail!("invalid verifier attestation document");
        }
        let seed = decode_seed(raw)?;
        let key_pair = Ed25519KeyPair::from_seed_unchecked(&*seed).map_err(|_| anyhow::anyhow!("invalid verifier Ed25519 seed"))?;
        let public_key: [u8; 32] = key_pair.public_key().as_ref().try_into().context("invalid Ed25519 public key length")?;
        let key_id = key_id_for(&public_key);
        Ok(Self { key_pair, key_id, public_key, attestation_doc })
    }

    pub fn from_env() -> Result<Self> {
        let inline = env::var("SCARLETT_VERIFIER_SIGNING_KEY").ok().filter(|v| !v.is_empty());
        let file = env::var("SCARLETT_VERIFIER_SIGNING_KEY_FILE").ok().filter(|v| !v.is_empty());
        let seed_hex = match (inline, file) {
            (Some(raw), None) => Zeroizing::new(raw),
            (None, Some(path)) => {
                let bytes = Zeroizing::new(crate::control::pem(Path::new(&path), true)?);
                let text = std::str::from_utf8(&bytes).context("signing key file is not UTF-8")?.trim().to_owned();
                Zeroizing::new(text)
            }
            (Some(_), Some(_)) => bail!("set only one of SCARLETT_VERIFIER_SIGNING_KEY or SCARLETT_VERIFIER_SIGNING_KEY_FILE"),
            (None, None) => bail!("SCARLETT_VERIFIER_SIGNING_KEY or SCARLETT_VERIFIER_SIGNING_KEY_FILE is required"),
        };
        let attestation_doc = match env::var("SCARLETT_VERIFIER_ATTESTATION_DOC_FILE").ok().filter(|v| !v.is_empty()) {
            Some(path) => {
                let bytes = crate::control::pem(Path::new(&path), false)?;
                Some(std::str::from_utf8(&bytes).context("attestation document file is not UTF-8")?.trim().to_owned())
            }
            None => None,
        };
        Self::from_seed_hex(&seed_hex, attestation_doc)
    }

    #[cfg(test)]
    pub fn test_default() -> Self {
        Self::from_seed_hex(&"77".repeat(32), None).expect("test signing seed")
    }

    pub fn keys_json(&self) -> Value {
        let view = PublicKeyView {
            key_id: self.key_id.clone(),
            alg: "Ed25519",
            public_key: URL_SAFE_NO_PAD.encode(self.public_key),
            proof_type: PROOF_TYPE,
            proof_types: [PROOF_TYPE],
            attestation_doc: self.attestation_doc.clone(),
        };
        serde_json::json!({ "keys": [view] })
    }

    fn sign_digest(&self, receipt_sha256: String, signed_at_ms: u64) -> Result<Attestation> {
        let envelope = Envelope {
            key_id: &self.key_id,
            receipt_sha256: &receipt_sha256,
            signed_at_ms,
            kind: PROOF_TYPE,
        };
        let canonical = serde_json::to_vec(&envelope)?;
        let mut message = Vec::with_capacity(DOMAIN.len() + canonical.len());
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&canonical);
        let signature = URL_SAFE_NO_PAD.encode(self.key_pair.sign(&message).as_ref());
        Ok(Attestation {
            kind: PROOF_TYPE.to_owned(),
            key_id: self.key_id.clone(),
            receipt_sha256,
            signed_at_ms,
            signature,
        })
    }

    pub fn sign_x_read(
        &self,
        job_id: &str,
        attempt: &str,
        fence: &str,
        expires_at_ms: u64,
        request_sha256: &str,
        exchanges: &[XExchangeInput<'_>],
        signed_at_ms: u64,
    ) -> Result<Attestation> {
        let exchanges = exchanges
            .iter()
            .map(|e| XExchangeCommit {
                body_sha256: hex(Sha256::digest(e.body.as_bytes()).as_slice()),
                fulfilled: e.fulfilled,
                http_status: e.http_status,
                index: e.index,
                operation: e.operation,
                query_id: e.query_id,
            })
            .collect();
        let commit = XReceiptCommit {
            attempt,
            exchanges,
            expires_at_ms,
            fence,
            job_id,
            request_sha256,
            status: "x_read",
        };
        let digest = hex(Sha256::digest(serde_json::to_vec(&commit)?).as_slice());
        self.sign_digest(digest, signed_at_ms)
    }

    pub fn sign_web_read(
        &self,
        job_id: &str,
        attempt: &str,
        fence: &str,
        expires_at_ms: u64,
        request_sha256: &str,
        hops: &[WebHopInput<'_>],
        signed_at_ms: u64,
    ) -> Result<Attestation> {
        let commit = WebReceiptCommit {
            attempt,
            expires_at_ms,
            fence,
            hops,
            job_id,
            request_sha256,
            status: "web_read",
        };
        let digest = hex(Sha256::digest(serde_json::to_vec(&commit)?).as_slice());
        self.sign_digest(digest, signed_at_ms)
    }

    #[cfg(test)]
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
}

#[cfg(test)]
pub fn verify_envelope(public_key: &[u8; 32], attestation: &Attestation, expected_receipt_sha256: &str) -> Result<()> {
    if attestation.kind != PROOF_TYPE || attestation.key_id != key_id_for(public_key) || attestation.receipt_sha256 != expected_receipt_sha256 || attestation.signed_at_ms == 0 {
        bail!("attestation metadata mismatch");
    }
    let sig = URL_SAFE_NO_PAD.decode(attestation.signature.as_bytes()).context("bad attestation signature encoding")?;
    if sig.len() != 64 {
        bail!("bad attestation signature length");
    }
    let envelope = Envelope {
        key_id: &attestation.key_id,
        receipt_sha256: &attestation.receipt_sha256,
        signed_at_ms: attestation.signed_at_ms,
        kind: PROOF_TYPE,
    };
    let canonical = serde_json::to_vec(&envelope)?;
    let mut message = Vec::with_capacity(DOMAIN.len() + canonical.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(&canonical);
    UnparsedPublicKey::new(&ED25519, public_key).verify(&message, &sig).map_err(|_| anyhow::anyhow!("invalid Ed25519 receipt signature"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn deterministic_signing_and_tamper_rejection_round_trip() {
        let signer = Signer::test_default();
        let hops = [
            WebHopInput {
                body_bytes: 0,
                body_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                cert_chain_sha256: "4f115d71b259d420927e0993c353403ff0b4bca5e9d6dcc15a6fcaa9da85b7e7",
                index: 0,
                leaf_cert_sha256: "15ac3d8b433b9ee8e5ed143044e1003d33bf72e9139c8d0086d88246dd56808c",
                response_sha256: "ea45c1e3140ff94554cf05fdaed2f65f9ddfa3b28bdad40dca64768807c257b7",
                server_name: "example.com",
                status_code: 301,
                url: "https://example.com/",
            },
            WebHopInput {
                body_bytes: 20,
                body_sha256: "f79a78801899fadb98daab6170721698cda95a2b79a35693b5bee908a15f55d1",
                cert_chain_sha256: "4f115d71b259d420927e0993c353403ff0b4bca5e9d6dcc15a6fcaa9da85b7e7",
                index: 1,
                leaf_cert_sha256: "15ac3d8b433b9ee8e5ed143044e1003d33bf72e9139c8d0086d88246dd56808c",
                response_sha256: "793130546d3a42a0b072f7631cdd437169683eaa660158d85970f81df4a60b67",
                server_name: "www.example.com",
                status_code: 200,
                url: "https://www.example.com/",
            },
        ];
        let att = signer
            .sign_web_read(
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333",
                1791400298000,
                "d4362de8c9e08295b9a777f758e8f9833a4257b30b689c391d609c0e4a7c610c",
                &hops,
                1791400001540,
            )
            .unwrap();
        assert!(verify_envelope(&signer.public_key(), &att, &att.receipt_sha256).is_ok());
        let mut tampered = att.clone();
        tampered.signed_at_ms += 1;
        assert!(verify_envelope(&signer.public_key(), &tampered, &att.receipt_sha256).is_err());
        let other = Signer::from_seed_hex(&"88".repeat(32), Some("base64doc==".into())).unwrap();
        assert!(verify_envelope(&other.public_key(), &att, &att.receipt_sha256).is_err());
        assert_eq!(other.keys_json()["keys"][0]["attestation_doc"], "base64doc==");
        assert!(signer.keys_json()["keys"][0].get("attestation_doc").is_none());
    }

    #[test]
    fn key_file_enforces_private_permissions() {
        let dir = std::env::temp_dir().join(format!("scarlett-attest-{}", rand::random::<u128>()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("key.hex");
        std::fs::write(&path, "77".repeat(32)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(crate::control::pem(&path, true).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let bytes = crate::control::pem(&path, true).unwrap();
        assert!(Signer::from_seed_hex(std::str::from_utf8(&bytes).unwrap().trim(), None).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
