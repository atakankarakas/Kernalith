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
