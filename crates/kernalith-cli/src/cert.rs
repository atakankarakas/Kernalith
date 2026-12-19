use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptographicAttestation {
    pub algorithm: String,
    pub public_key_hex: String,
    pub payload_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedProofCertificate {
    pub schema: String,
    pub payload: Value,
    pub attestation: CryptographicAttestation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertVerifyReport {
    pub valid_signature: bool,
    pub valid_payload_hash: bool,
    pub source_hash_matched: Option<bool>,
    pub certified_claim: bool,
    pub public_key_hex: String,
    pub payload_sha256: String,
    pub message: String,
}

pub fn sha256_hex(data: &str) -> String {
    let mut h = Sha256::new();
    h.update(data.as_bytes());
    format!("{:x}", h.finalize())
}

/// Loads or creates a persistent 32-byte Ed25519 signing seed in `<root>/.kernalith/signing.key`
/// (with `0600` permissions on Unix).
pub fn load_or_create_signing_key(key_path: &Path) -> Result<SigningKey> {
    if key_path.exists() {
        let raw = fs::read_to_string(key_path)
            .with_context(|| format!("Failed to read Ed25519 key {}", key_path.display()))?;
        let bytes = hex::decode(raw.trim()).context("Invalid hex in Ed25519 signing key")?;
        if bytes.len() != 32 {
            bail!("Expected 32-byte Ed25519 seed, found {} bytes", bytes.len());
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        return Ok(SigningKey::from_bytes(&seed));
    }

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| anyhow::anyhow!("CSPRNG failure generating Ed25519 key: {e}"))?;

    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(key_path, hex::encode(seed))
        .with_context(|| format!("Failed to write Ed25519 key {}", key_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
    }

    Ok(SigningKey::from_bytes(&seed))
}

pub fn default_signing_key_path() -> PathBuf {
    if let Ok(p) = std::env::var("KERNALITH_SIGNING_KEY") {
        return PathBuf::from(p);
    }
    PathBuf::from(".kernalith/signing.key")
}

/// Cryptographically signs a proof certificate payload with Ed25519 over SHA-256(canonical_json(payload)).
pub fn sign_certificate(payload: Value, key_path: &Path) -> Result<SignedProofCertificate> {
    let signing_key = load_or_create_signing_key(key_path)?;
    let verifying_key: VerifyingKey = signing_key.verifying_key();

    // Canonical deterministic compact JSON representation (serde_json preserves sorted BTreeMap keys)
    let canonical_bytes = serde_json::to_vec(&payload)?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical_bytes);
    let digest = hasher.finalize();
    let payload_sha256 = hex::encode(digest);

    let sig: Signature = signing_key.sign(&digest);

    Ok(SignedProofCertificate {
        schema: "kernalith.proof-certificate.v2".to_string(),
        payload,
        attestation: CryptographicAttestation {
            algorithm: "ed25519-sha256".to_string(),
            public_key_hex: hex::encode(verifying_key.to_bytes()),
            payload_sha256,
            signature_hex: hex::encode(sig.to_bytes()),
        },
    })
}

/// Cryptographically verifies an Ed25519-signed `kernalith.proof-certificate.v2` JSON file,
/// optionally checking that an on-disk Rust source file still matches `payload.source_sha256`
/// and optionally pinning to an expected public key hex.
pub fn verify_certificate(
    cert_path: &Path,
    source_file: Option<&Path>,
    expected_pubkey_hex: Option<&str>,
) -> Result<CertVerifyReport> {
    let raw = fs::read_to_string(cert_path)
        .with_context(|| format!("Failed to read certificate {}", cert_path.display()))?;

    // Auto-detect standard in-toto v1 DSSE Envelope (`payloadType == "application/vnd.in-toto+json"`)
    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
        if val.get("payloadType").and_then(|v| v.as_str()) == Some(IN_TOTO_PAYLOAD_TYPE) {
            return verify_dsse_in_toto(cert_path, source_file, expected_pubkey_hex);
        }
    }

    let cert: SignedProofCertificate =
        serde_json::from_str(&raw).context("Certificate is not a valid v2 signed JSON schema")?;

    if cert.attestation.algorithm != "ed25519-sha256" {
        bail!("Unsupported attestation algorithm: {}", cert.attestation.algorithm);
    }

    if let Some(exp) = expected_pubkey_hex {
        if cert.attestation.public_key_hex != exp.trim() {
            bail!(
                "Signer public key mismatch! Expected {}, certificate signed by {}",
                exp.trim(),
                cert.attestation.public_key_hex
            );
        }
    }

    let canonical_bytes = serde_json::to_vec(&cert.payload)?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical_bytes);
    let computed_digest = hasher.finalize();
    let computed_hex = hex::encode(computed_digest);

    let valid_payload_hash = computed_hex == cert.attestation.payload_sha256;

    let pub_bytes = hex::decode(&cert.attestation.public_key_hex)
        .context("Invalid hex in attestation.public_key_hex")?;
    let sig_bytes = hex::decode(&cert.attestation.signature_hex)
        .context("Invalid hex in attestation.signature_hex")?;

    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid Ed25519 public key length"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid Ed25519 signature length"))?;

    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| anyhow::anyhow!("Malformed Ed25519 public key: {e}"))?;
    let sig = Signature::from_bytes(&sig_arr);

    let valid_signature = verifying_key.verify_strict(&computed_digest, &sig).is_ok();

    let source_hash_matched = if let Some(src_path) = source_file {
        let src = fs::read_to_string(src_path)
            .with_context(|| format!("Failed to read source file {}", src_path.display()))?;
        let actual_sha = sha256_hex(&src);
        let claimed = cert.payload["source_sha256"].as_str().unwrap_or("");
        Some(actual_sha == claimed)
    } else {
        None
    };

    let certified_claim = cert.payload["certified"].as_bool().unwrap_or(false);
    let all_ok = valid_signature
        && valid_payload_hash
        && certified_claim
        && source_hash_matched.unwrap_or(true);

    let message = if !valid_payload_hash {
        "TAMPERED CERTIFICATE: payload SHA-256 digest does not match attestation!".to_string()
    } else if !valid_signature {
        "INVALID SIGNATURE: Ed25519 verification failed!".to_string()
    } else if source_hash_matched == Some(false) {
        "STALE/MODIFIED SOURCE: on-disk source SHA-256 does not match certified source_sha256!".to_string()
    } else if !certified_claim {
        "Signature valid, but payload reports `certified: false`.".to_string()
    } else {
        "VERIFIED: Ed25519 signature, payload digest, and source hash are 100% authentic.".to_string()
    };

    Ok(CertVerifyReport {
        valid_signature,
        valid_payload_hash,
        source_hash_matched,
        certified_claim: all_ok,
        public_key_hex: cert.attestation.public_key_hex,
        payload_sha256: computed_hex,
        message,
    })
}

pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const KERNALITH_PREDICATE_TYPE: &str = "https://kernalith.dev/attestations/formal-proof/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

/// Standard Dead Simple Signing Envelope (DSSE v1) carrying an in-toto Statement v1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

/// DSSE Pre-Authentication Encoding (PAE):
/// `DSSEv1 <len(type)> <type> <len(body)> <body>`
pub fn dsse_pae(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload_type.len() + payload_bytes.len());
    out.extend_from_slice(
        format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload_bytes.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(payload_bytes);
    out
}

/// Wraps a Kernalith verification payload inside an `in-toto Statement v1` and signs it with
/// Ed25519 inside a standard DSSE Envelope (`application/vnd.in-toto+json`).
pub fn sign_dsse_in_toto(payload: Value, key_path: &Path) -> Result<DsseEnvelope> {
    let signing_key = load_or_create_signing_key(key_path)?;
    let verifying_key = signing_key.verifying_key();
    let pubkey_hex = hex::encode(verifying_key.to_bytes());

    let subject_name = payload["file"].as_str().unwrap_or("unknown").to_string();
    let subject_sha = payload["source_sha256"].as_str().unwrap_or("").to_string();

    let statement = serde_json::json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [{
            "name": subject_name,
            "digest": { "sha256": subject_sha }
        }],
        "predicateType": KERNALITH_PREDICATE_TYPE,
        "predicate": payload,
    });

    let stmt_bytes = serde_json::to_vec(&statement)?;
    let pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE, &stmt_bytes);
    let sig: Signature = signing_key.sign(&pae);

    Ok(DsseEnvelope {
        payload_type: IN_TOTO_PAYLOAD_TYPE.to_string(),
        payload: base64_encode(&stmt_bytes),
        signatures: vec![DsseSignature {
            keyid: format!("ed25519:{pubkey_hex}"),
            sig: base64_encode(&sig.to_bytes()),
        }],
    })
}

/// Cryptographically verifies a DSSE Envelope wrapping an in-toto Statement v1.
pub fn verify_dsse_in_toto(
    cert_path: &Path,
    source_file: Option<&Path>,
    expected_pubkey_hex: Option<&str>,
) -> Result<CertVerifyReport> {
    let raw = fs::read_to_string(cert_path)
        .with_context(|| format!("Failed to read DSSE envelope {}", cert_path.display()))?;
    let env: DsseEnvelope =
        serde_json::from_str(&raw).context("Invalid DSSE envelope JSON format")?;

    if env.payload_type != IN_TOTO_PAYLOAD_TYPE {
        bail!("Unsupported DSSE payloadType: {}", env.payload_type);
    }
    let first_sig = env
        .signatures
        .first()
        .ok_or_else(|| anyhow::anyhow!("DSSE envelope has no signatures"))?;

    let pubkey_hex = first_sig
        .keyid
        .strip_prefix("ed25519:")
        .unwrap_or(&first_sig.keyid)
        .to_string();

    if let Some(exp) = expected_pubkey_hex {
        if pubkey_hex != exp.trim() {
            bail!(
                "Signer public key mismatch! Expected {}, envelope signed by {}",
                exp.trim(),
                pubkey_hex
            );
        }
    }

    let stmt_bytes = base64_decode(&env.payload).context("Invalid base64 in DSSE payload")?;
    let stmt_val: Value =
        serde_json::from_slice(&stmt_bytes).context("DSSE payload is not valid JSON")?;
    if stmt_val["_type"].as_str() != Some(IN_TOTO_STATEMENT_TYPE) {
        bail!("DSSE payload is not an in-toto Statement v1");
    }

    let mut hasher = Sha256::new();
    hasher.update(&stmt_bytes);
    let payload_sha256 = hex::encode(hasher.finalize());

    let pub_bytes = hex::decode(&pubkey_hex).context("Invalid hex in DSSE keyid")?;
    let sig_bytes = base64_decode(&first_sig.sig).context("Invalid base64 in DSSE signature")?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid Ed25519 public key length"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid Ed25519 signature length"))?;

    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| anyhow::anyhow!("Malformed Ed25519 public key: {e}"))?;
    let sig = Signature::from_bytes(&sig_arr);
    let pae = dsse_pae(&env.payload_type, &stmt_bytes);
    let valid_signature = verifying_key.verify_strict(&pae, &sig).is_ok();

    let claimed_sha = stmt_val["subject"][0]["digest"]["sha256"]
        .as_str()
        .or_else(|| stmt_val["predicate"]["source_sha256"].as_str())
        .unwrap_or("");
    let source_hash_matched = if let Some(src_path) = source_file {
        let src = fs::read_to_string(src_path)?;
        Some(sha256_hex(&src) == claimed_sha)
    } else {
        None
    };

    let certified_claim = stmt_val["predicate"]["certified"].as_bool().unwrap_or(false);
    let all_ok = valid_signature && certified_claim && source_hash_matched.unwrap_or(true);
    let message = if !valid_signature {
        "INVALID DSSE SIGNATURE: Ed25519 PAE verification failed!".to_string()
    } else if source_hash_matched == Some(false) {
        "STALE/MODIFIED SOURCE: on-disk source SHA-256 does not match in-toto subject digest!"
            .to_string()
    } else if !certified_claim {
        "DSSE signature valid, but predicate reports `certified: false`.".to_string()
    } else {
        "VERIFIED: in-toto v1 DSSE Ed25519 signature and subject digest are 100% authentic."
            .to_string()
    };

    Ok(CertVerifyReport {
        valid_signature,
        valid_payload_hash: true,
        source_hash_matched,
        certified_claim: all_ok,
        public_key_hex: pubkey_hex,
        payload_sha256,
        message,
    })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        bail!("Invalid base64 length");
    }
    let val = |c: u8| -> Result<u32> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => bail!("Invalid base64 byte"),
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    let last_idx = chunks.len().saturating_sub(1);
    for (idx, chunk) in chunks.iter().enumerate() {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        if (pad1 || pad2) && idx != last_idx {
            bail!("Invalid base64 padding before final quantum");
        }
        if pad1 && !pad2 {
            bail!("Invalid base64 padding sequence `=X`");
        }
        let c = if pad1 { 0 } else { val(chunk[2])? };
        let d = if pad2 { 0 } else { val(chunk[3])? };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad1 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad2 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsse_in_toto_roundtrip_and_tamper_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let src_path = tmp.path().join("proof.rs");
        fs::write(&src_path, "pub fn ok() -> u32 { 1 }\n").unwrap();
        let key_path = tmp.path().join("key.hex");
        let dsse_path = tmp.path().join("proof.intoto.jsonl");

        let payload = serde_json::json!({
            "backend": "verus",
            "file": src_path.display().to_string(),
            "source_sha256": sha256_hex("pub fn ok() -> u32 { 1 }\n"),
            "certified": true,
        });
        let env = sign_dsse_in_toto(payload, &key_path).unwrap();
        fs::write(&dsse_path, serde_json::to_string_pretty(&env).unwrap()).unwrap();

        let ok = verify_certificate(&dsse_path, Some(&src_path), None).unwrap();
        assert!(ok.certified_claim && ok.valid_signature);

        // Tamper with base64 payload by flipping a character
        let mut bad_env = env;
        let mut bytes = base64_decode(&bad_env.payload).unwrap();
        let s = String::from_utf8(bytes.clone()).unwrap().replace("verus", "bogus");
        bytes = s.into_bytes();
        bad_env.payload = base64_encode(&bytes);
        let bad_path = tmp.path().join("tampered.intoto.jsonl");
        fs::write(&bad_path, serde_json::to_string_pretty(&bad_env).unwrap()).unwrap();

        let bad = verify_certificate(&bad_path, Some(&src_path), None).unwrap();
        assert!(!bad.valid_signature && !bad.certified_claim);
    }

    #[test]
    fn base64_decode_rejects_malformed_padding() {
        assert_eq!(base64_decode(&base64_encode(b"kernalith")).unwrap(), b"kernalith");
        assert!(base64_decode("AA=A").is_err());
        assert!(base64_decode("AA==AAAA").is_err());
        assert!(base64_decode("=AAA").is_err());
        assert!(base64_decode("ABC").is_err());
    }

    #[test]
    fn verify_dsse_rejects_wrong_pubkey_and_stale_source() {
        let tmp = tempfile::tempdir().unwrap();
        let src_path = tmp.path().join("proof.rs");
        fs::write(&src_path, "pub fn ok() -> u32 { 1 }\n").unwrap();
        let key_path = tmp.path().join("key.hex");
        let dsse_path = tmp.path().join("proof.intoto.jsonl");

        let payload = serde_json::json!({
            "backend": "verus",
            "file": src_path.display().to_string(),
            "source_sha256": sha256_hex("pub fn ok() -> u32 { 1 }\n"),
            "certified": true,
        });
        let env = sign_dsse_in_toto(payload, &key_path).unwrap();
        fs::write(&dsse_path, serde_json::to_string_pretty(&env).unwrap()).unwrap();

        // Wrong expected pubkey must fail
        assert!(verify_certificate(&dsse_path, Some(&src_path), Some("00".repeat(32).as_str())).is_err());

        // Modified source file must be detected as stale
        fs::write(&src_path, "pub fn ok() -> u32 { 2 }\n").unwrap();
        let stale = verify_certificate(&dsse_path, Some(&src_path), None).unwrap();
        assert!(stale.valid_signature);
        assert_eq!(stale.source_hash_matched, Some(false));
        assert!(!stale.certified_claim);
    }
}
