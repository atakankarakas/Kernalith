use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedTrajectory {
    pub backend: String,
    pub task_name: String,
    pub spec_summary: String,
    pub verified_code: String,
    pub iterations_used: usize,
    pub cost_usd: f64,
}

/// Persistent local Proof Trajectory Memory (`.kernalith/memory.jsonl`).
/// Every proof verified by Kani or Verus is stored and retrieved via token-overlap
/// BM25-style scoring so Kernalith compounds intelligence with every solved task.
pub struct ProofMemory {
    path: PathBuf,
    entries: Vec<VerifiedTrajectory>,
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
                if let Ok(item) = serde_json::from_str::<VerifiedTrajectory>(line) {
                    entries.push(item);
                }
            }
        }
        Ok(Self { path, entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn record(&mut self, entry: VerifiedTrajectory) -> Result<()> {
        // Avoid duplicate storage of identical task_name + backend
        if self
            .entries
            .iter()
            .any(|e| e.backend == entry.backend && e.task_name == entry.task_name)
        {
            return Ok(());
        }
        let line = serde_json::to_string(&entry)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        self.entries.push(entry);
        Ok(())
    }

    /// Retrieves top-k past verified proofs from the same backend (excluding current task)
    /// ranked by Jaccard/token-overlap over Rust/Verus identifiers.
    pub fn retrieve(
        &self,
        backend: &str,
        query_code: &str,
        exclude_task: &str,
        top_k: usize,
    ) -> Vec<&VerifiedTrajectory> {
        let q_tokens = tokenize_identifiers(query_code);
        if q_tokens.is_empty() {
            return Vec::new();
        }
        let mut scored: Vec<(f64, &VerifiedTrajectory)> = self
            .entries
            .iter()
            .filter(|e| e.backend == backend && e.task_name != exclude_task)
            .map(|e| {
                let e_tokens = tokenize_identifiers(&e.spec_summary);
                let inter = q_tokens.intersection(&e_tokens).count() as f64;
                let union = q_tokens.union(&e_tokens).count().max(1) as f64;
                (inter / union, e)
            })
            .filter(|(s, _)| *s > 0.12)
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
    code.split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(|s| s.to_lowercase())
        .filter(|s| s.len() >= 2 && !STOP.contains(&s.as_str()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_retrieves_similar_verified_proofs() {
        let dir = tempfile::tempdir().unwrap();
        let mut mem = ProofMemory::open(dir.path()).unwrap();
        mem.record(VerifiedTrajectory {
            backend: "verus".into(),
            task_name: "seq_push_to_set.rs".into(),
            spec_summary: "s.push(x).to_set() == s.to_set().insert(x)".into(),
            verified_code: "assert(s.push(x).to_set() =~= s.to_set().insert(x));".into(),
            iterations_used: 1,
            cost_usd: 0.0,
        })
        .unwrap();

        let hits = mem.retrieve(
            "verus",
            "s.push(a).to_set() == s.to_set().insert(a)",
            "other_task.rs",
            2,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].task_name, "seq_push_to_set.rs");
    }
}
