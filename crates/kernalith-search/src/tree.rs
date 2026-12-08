use crate::memory::VerifiedTrajectory;
use crate::provider::ModelTier;
use crate::rag::{retrieve_patterns, retrieve_verus_patterns};
use crate::repair::diagnose_verus_repair_hints;
use kernalith_ast::SliceReport;
use kernalith_verifier::{KaniReport, KaniStatus, VerusReport};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BinaryHeap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchConfig {
    pub max_iterations: usize,
    pub escalate_after_stalls: usize,
    pub require_mutation_kill: bool,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            max_iterations: 12,
            escalate_after_stalls: 3,
            require_mutation_kill: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofCandidate {
    pub id: usize,
    pub parent_id: Option<usize>,
    pub depth: usize,
    pub score: i32,
    pub harness_code: String,
    pub last_diagnostic: String,
}

impl PartialEq for ProofCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.score == other.score && self.id == other.id
    }
}
impl Eq for ProofCandidate {}

impl PartialOrd for ProofCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProofCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .cmp(&other.score)
            .then_with(|| other.depth.cmp(&self.depth))
            .then_with(|| other.id.cmp(&self.id))
    }
}

/// Best-First Proof Search Tree (replaces blind linear retry loops).
/// Scores nodes strictly by deterministic verification progress and escalates
/// from $0 local models to remote frontier APIs only when progress stalls.
pub struct ProofSearchTree {
    frontier: BinaryHeap<ProofCandidate>,
    next_id: usize,
    best_score: i32,
    stalls_since_improvement: usize,
    config: SearchConfig,
}

impl ProofSearchTree {
    pub fn new(config: SearchConfig) -> Self {
        Self {
            frontier: BinaryHeap::new(),
            next_id: 1,
            best_score: i32::MIN,
            stalls_since_improvement: 0,
            config,
        }
    }

    pub fn push(
        &mut self,
        parent_id: Option<usize>,
        depth: usize,
        score: i32,
        harness_code: String,
        last_diagnostic: String,
    ) -> usize {
        let id = self.next_id;
        self.next_id += 1;

        if score > self.best_score {
            self.best_score = score;
            self.stalls_since_improvement = 0;
        } else {
            self.stalls_since_improvement += 1;
        }

        self.frontier.push(ProofCandidate {
            id,
            parent_id,
            depth,
            score,
            harness_code,
            last_diagnostic,
        });
        id
    }

    pub fn pop_best(&mut self) -> Option<ProofCandidate> {
        self.frontier.pop()
    }

    pub fn recommended_tier(&self) -> ModelTier {
        if self.stalls_since_improvement >= self.config.escalate_after_stalls {
            ModelTier::Escalation
        } else {
            ModelTier::Local
        }
    }

    /// Deterministic progress score: higher is closer to a complete, non-vacuous proof.
    pub fn score_kani_report(report: &KaniReport, gate_passed: bool) -> i32 {
        if !gate_passed {
            return -500;
        }
        match report.status {
            KaniStatus::Verified => 1000 + (report.satisfied_covers as i32 * 25),
            KaniStatus::VacuousCoverUnreachable => -200,
            KaniStatus::CompileError => -100,
            KaniStatus::SolverTimeout => -150,
            KaniStatus::Failed => {
                let passed = report.total_checks.saturating_sub(report.failed_checks) as i32;
                let failed = report.failed_checks as i32;
                (passed * 10) - (failed * 30) + (report.satisfied_covers as i32 * 15)
            }
        }
    }

    pub fn score_verus_report(report: &VerusReport, gate_passed: bool) -> i32 {
        if !gate_passed {
            return -500;
        }
        if report.verified {
            1000 + (report.verified_count as i32 * 50)
        } else {
            (report.verified_count as i32 * 40) - (report.errors_count as i32 * 60)
        }
    }
}

/// Builds a surgical Verus + Z3 CEGIS prompt preserving all locked `requires`/`ensures`
/// specifications verbatim while injecting top-k `vstd` Lemma-RAG idioms, past verified
/// trajectories from `ProofMemory`, and deterministic error-class repair hints.
pub fn build_verus_cegis_prompt(
    original_code: &str,
    prior_code: Option<&str>,
    diagnostic: Option<&str>,
    memory_hits: &[&VerifiedTrajectory],
) -> (String, String) {
    let system = r#"You are Kernalith's formal verification proof synthesis engine for Verus (Rust deductive SMT verifier).
HARD RULES (enforced strictly by Kernalith's Zero-Cheat & Spec-Preservation Gate):
1. NEVER use `admit()`, `assume(...)`, `#[verifier::external_body]`, `#[verifier::external]`, or `#[verifier::trusted]`.
2. NEVER delete, weaken, or alter ANY original function signature, `requires`, or `ensures` clause — keep them 100% verbatim!
3. ONLY fill in the proof body (`{ ... }`), add valid `assert(...)`, `assert forall |...| ... by { ... }`, `assert(...) by (nonlinear_arith) requires ...`, `assert(a =~= b)`, or `vstd` lemma calls.
4. Keep `use vstd::prelude::*;`, `fn main() {}`, and `verus! { ... }` intact.
5. Output ONLY the complete, self-contained Rust/Verus file inside a single ```rust code fence."#
        .to_string();

    let mut user = format!(
        "Original Verus task (DO NOT alter any `requires` / `ensures`):\n```rust\n{original_code}\n```\n"
    );

    let patterns = retrieve_verus_patterns(original_code, 2);
    if !patterns.is_empty() {
        user.push_str("\nVerified Verus `vstd` proof idioms:\n");
        for p in patterns {
            user.push_str(&format!(
                "// {}: {}\n```rust\n{}\n```\n",
                p.id, p.summary, p.snippet
            ));
        }
    }

    if !memory_hits.is_empty() {
        user.push_str("\nPreviously verified similar proofs from Kernalith Trajectory Memory:\n");
        for hit in memory_hits {
            user.push_str(&format!(
                "// Solved task `{}`:\n```rust\n{}\n```\n",
                hit.task_name, hit.verified_code
            ));
        }
    }

    if let Some(prev) = prior_code {
        user.push_str(&format!(
            "\nYour previous proof attempt:\n```rust\n{prev}\n```\n"
        ));
    }

    if let Some(diag) = diagnostic {
        let hints = diagnose_verus_repair_hints(diag);
        user.push_str(&format!(
            "\nVerus / Z3 failure diagnostic:\n```\n{diag}\n```\n"
        ));
        if !hints.is_empty() {
            user.push_str("\nTARGETED COMPILER/Z3 REPAIR HINTS:\n");
            for h in hints {
                user.push_str(&format!("- {h}\n"));
            }
        }
        user.push_str("\nCRITICAL REPAIR INSTRUCTIONS:\n- Fix the exact Verus syntax or Z3 proof obligation shown above.\n- Do NOT repeat the exact same broken proof body.\n- Keep ALL original `requires` and `ensures` verbatim; do NOT use `admit()` or `assume(...)`.\n- Output the complete corrected Verus file in one ```rust fence.");
    } else {
        user.push_str("\nFill in the proof body so Verus verifies with 0 errors.");
    }

    (system, user)
}

/// Builds a surgical CEGIS repair prompt using ONLY the minimal AST slice
/// and structured counterexample diagnostics (never raw 50K-line repos).
pub fn build_cegis_prompt(
    slice: &SliceReport,
    harness_name: &str,
    prior_harness: Option<&str>,
    diagnostic: Option<&str>,
) -> (String, String) {
    let system = r#"You are Kernalith's formal verification synthesis engine for Rust (Kani).
HARD RULES (enforced by AST gate & mutation testing):
1. NEVER use `kani::assume(false)`, `admit()`, `todo!()`, or alter the target function's signature.
2. Every `kani::assume(...)` MUST be paired with at least one `kani::cover!(...)` reachability probe proving the post-assumption path is reachable.
3. Prove memory safety, absence of panics/overflows, and functional postconditions across symbolic inputs using `kani::any()`.
4. Output ONLY the Rust `#[kani::proof] fn ...` block inside a ```rust code fence."#
        .to_string();

    let mut user = format!(
        "Target function: `{}`\nHarness name: `{}`\nMinimal AST dependency slice ({:.1}% context reduction):\n```rust\n{}\n```\n",
        slice.target_fn, harness_name, slice.reduction_percent, slice.sliced_code
    );

    let patterns = retrieve_patterns(&slice.sliced_code, &slice.target_fn, 1);
    if !patterns.is_empty() && prior_harness.is_none() {
        user.push_str("\nReference verified Kani idiom (adapt to the exact target function):\n");
        for p in patterns {
            user.push_str(&format!("// {}: {}\n```rust\n{}\n```\n", p.id, p.summary, p.snippet));
        }
    }

    if let Some(prev) = prior_harness {
        user.push_str(&format!(
            "\nPrevious harness candidate:\n```rust\n{prev}\n```\n"
        ));
    }
    if let Some(diag) = diagnostic {
        user.push_str(&format!(
            "\nStructured verifier counterexample / failure diagnostics:\n```\n{diag}\n```\nCRITICAL REPAIR INSTRUCTIONS:\n- NEVER repeat the exact failing assertion shown above.\n- Read the failing assertion and concrete counterexample carefully, identify the mathematical/Rust flaw (e.g. integer division truncates toward zero so `q * d <= n && n - q * d < d`, NOT `q * d == n`), and output a corrected harness where ALL checks pass AND all `kani::cover!` probes are SATISFIED."
        ));
    } else {
        user.push_str(&format!(
            "\nSynthesize a non-vacuous `#[kani::proof] fn {harness_name}()` harness that verifies `{}`.",
            slice.target_fn
        ));
    }

    (system, user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn best_first_tree_escalates_after_stalls() {
        let mut tree = ProofSearchTree::new(SearchConfig {
            max_iterations: 10,
            escalate_after_stalls: 2,
            require_mutation_kill: true,
        });
        tree.push(None, 0, 10, "a".into(), "err".into());
        assert_eq!(tree.recommended_tier(), ModelTier::Local);
        tree.push(Some(1), 1, 5, "b".into(), "err".into());
        tree.push(Some(1), 1, 8, "c".into(), "err".into());
        assert_eq!(tree.recommended_tier(), ModelTier::Escalation);
        assert_eq!(tree.pop_best().unwrap().id, 1);
    }
}
