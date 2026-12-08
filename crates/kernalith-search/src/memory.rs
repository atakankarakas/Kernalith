use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedTrajectory {
    pub backend: String,
    pub task_name: String,
    #[serde(default)]
    pub spec_fingerprint: String,
    pub spec_summary: String,
    pub verified_code: String,
    pub iterations_used: usize,
    pub cost_usd: f64,
}

/// Persistent local Proof Trajectory Memory (`.kernalith/memory.jsonl`)
/// with strict anti-leakage guards:
/// - Strips benchmark suite prefixes (`MA__`, `IR__`, `AL__`, etc.) when excluding self-matches
/// - Blocks identical canonical spec SHA-256 fingerprints
/// - Blocks near-duplicate tasks (Jaccard >= 0.90) so clean evaluation never memorizes answers.
pub struct ProofMemory {
    path: PathBuf,
    entries: Vec<VerifiedTrajectory>,
}

/// Normalizes a task name to prevent prefix-aliased leakage (e.g. `MA__foo.rs` vs `foo.rs`).
pub fn canonical_task_id(task_name: &str) -> String {
    let base = Path::new(task_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(task_name)
        .to_lowercase();
    let stripped = base.strip_suffix(".rs").unwrap_or(&base);
    // Strip 2-letter benchmark project prefixes like `ma__`, `ir__`, `al__`, `nr__`, `os__`, `st__`, `ve__`, `no__`, `ac__`
    if let Some((prefix, rest)) = stripped.split_once("__") {
        if prefix.len() == 2 && prefix.chars().all(|c| c.is_ascii_alphabetic()) {
            return rest.to_string();
        }
    }
    stripped.to_string()
}

/// Computes a canonical SHA-256 fingerprint of a task's specification tokens
/// (whitespace/comment invariant) to block exact-spec leakage across renamed files.
pub fn compute_spec_fingerprint(code: &str) -> String {
    let normalized: String = code
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut h = Sha256::new();
    h.update(normalized.as_bytes());
    format!("{:x}", h.finalize())
}

impl ProofMemory {
    pub fn open(project_root: &Path) -> Result<Self> {
        let dir = project_root.join(".kernalith");
        fs::create_dir_all(&dir)?;
        let path = dir.join("memory.jsonl");
        let mut entries = Vec::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).unwrap_or_default();
            for line in raw.lines() {
                if let Ok(mut item) = serde_json::from_str::<VerifiedTrajectory>(line) {
                    if item.spec_fingerprint.is_empty() {
                        item.spec_fingerprint = compute_spec_fingerprint(&item.spec_summary);
                    }
                    entries.push(item);
                }
            }
        }
        Ok(Self { path, entries })
    }

    pub fn empty_ephemeral() -> Self {
        Self {
            path: PathBuf::new(),
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn record(&mut self, mut entry: VerifiedTrajectory) -> Result<()> {
        if entry.spec_fingerprint.is_empty() {
            entry.spec_fingerprint = compute_spec_fingerprint(&entry.spec_summary);
        }
        let canon = canonical_task_id(&entry.task_name);
        if self.entries.iter().any(|e| {
            e.backend == entry.backend
                && (canonical_task_id(&e.task_name) == canon
                    || e.spec_fingerprint == entry.spec_fingerprint)
        }) {
            return Ok(());
        }
        if !self.path.as_os_str().is_empty() {
            let line = serde_json::to_string(&entry)?;
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            writeln!(f, "{line}")?;
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Retrieves top-k structurally analogous past verified proofs while strictly blocking
    /// exact/prefixed/near-duplicate leakage of the target task.
    pub fn retrieve(
        &self,
        backend: &str,
        query_code: &str,
        exclude_task: &str,
        top_k: usize,
    ) -> Vec<&VerifiedTrajectory> {
        let q_tokens = tokenize_identifiers(query_code);
        if q_tokens.is_empty() || top_k == 0 {
            return Vec::new();
        }
        let q_canon = canonical_task_id(exclude_task);
        let q_fp = compute_spec_fingerprint(query_code);

        let mut scored: Vec<(f64, &VerifiedTrajectory)> = self
            .entries
            .iter()
            .filter(|e| {
                e.backend == backend
                    && canonical_task_id(&e.task_name) != q_canon
                    && e.spec_fingerprint != q_fp
            })
            .map(|e| {
                let e_tokens = tokenize_identifiers(&e.spec_summary);
                let inter = q_tokens.intersection(&e_tokens).count() as f64;
                let union = q_tokens.union(&e_tokens).count().max(1) as f64;
                (inter / union, e)
            })
            // Strictly exclude near-duplicates (>= 0.90) and irrelevant noise (<= 0.15)
            .filter(|(s, _)| *s > 0.15 && *s < 0.90)
            .collect();

        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        scored.into_iter().take(top_k).map(|(_, e)| e).collect()
    }
}

fn tokenize_identifiers(code: &str) -> HashSet<String> {
    const STOP: &[&str] = &[
        "use", "pub", "fn", "let", "mut", "if", "else", "for", "in", "as", "by", "proof",
        "requires", "ensures", "assert", "verus", "vstd", "prelude", "main", "int", "nat",
        "bool", "true", "false",
    ];
    let mut set = HashSet::new();
    for raw in code.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let low = raw.to_lowercase();
        if low.len() >= 2 && !STOP.contains(&low.as_str()) {
            set.insert(low.clone());
            if low.contains('_') {
                for sub in low.split('_') {
                    if sub.len() >= 2 && !STOP.contains(&sub) {
                        set.insert(sub.to_string());
                    }
                }
            }
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_prefix_aliased_and_exact_spec_leakage() {
        let dir = tempfile::tempdir().unwrap();
        let mut mem = ProofMemory::open(dir.path()).unwrap();
        let spec = "verus! { proof fn mul_assoc(x: nat, y: nat, z: nat) ensures (x * y) * z == y * (x * z) {} }";
        mem.record(VerifiedTrajectory {
            backend: "verus".into(),
            task_name: "bin_sizes__mul_assoc.rs".into(),
            spec_fingerprint: String::new(),
            spec_summary: spec.into(),
            verified_code: "assert((x * y) * z == y * (x * z)) by (nonlinear_arith);".into(),
            iterations_used: 1,
            cost_usd: 0.0,
        })
        .unwrap();

        // Prefix-aliased version of same task MUST be blocked
        let leaked = mem.retrieve("verus", spec, "MA__bin_sizes__mul_assoc.rs", 2);
        assert!(leaked.is_empty(), "exact/aliased task must never leak!");

        // Different but analogous task SHOULD still retrieve
        let analogous = mem.retrieve(
            "verus",
            "verus! { proof fn mul_comm_dist(x: nat, y: nat, z: nat, w: nat) ensures x * (y + z) == x * y + x * z && w >= 0 {} }",
            "different_task.rs",
            2,
        );
        assert_eq!(analogous.len(), 1);
    }
}
