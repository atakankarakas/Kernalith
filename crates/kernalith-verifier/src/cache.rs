use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedOutcome {
    pub hash: String,
    pub tool: String,
    pub target: String,
    pub success: bool,
    pub summary: String,
    pub payload_json: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    entries: BTreeMap<String, CachedOutcome>,
}

/// Content-addressed SHA-256 verification cache stored under `.kernalith/cache.json`.
/// Prevents redundant CBMC/Z3 solver runs when AST/source + verifier flags haven't changed.
pub struct ProofCache {
    path: PathBuf,
    data: CacheFile,
}

impl ProofCache {
    pub fn open(project_root: &Path) -> Result<Self> {
        let dir = project_root.join(".kernalith");
        fs::create_dir_all(&dir).context("Failed to create .kernalith cache directory")?;
        let path = dir.join("cache.json");
        let data = if path.exists() {
            let raw = fs::read_to_string(&path).unwrap_or_default();
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            CacheFile::default()
        };
        Ok(Self { path, data })
    }

    pub fn compute_hash(tool: &str, target: &str, content: &str, flags: &[&str]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(tool.as_bytes());
        hasher.update(b"\0");
        hasher.update(target.as_bytes());
        hasher.update(b"\0");
        for f in flags {
            hasher.update(f.as_bytes());
            hasher.update(b"\0");
        }
        hasher.update(content.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    pub fn get(&self, hash: &str) -> Option<&CachedOutcome> {
        self.data.entries.get(hash)
    }

    pub fn put(&mut self, entry: CachedOutcome) -> Result<()> {
        self.data.entries.insert(entry.hash.clone(), entry);
        let serialized = serde_json::to_string_pretty(&self.data)?;
        fs::write(&self.path, serialized).context("Failed to persist proof cache")?;
        Ok(())
    }
}
