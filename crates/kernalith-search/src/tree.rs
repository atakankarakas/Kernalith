use crate::memory::VerifiedTrajectory;
use crate::provider::ModelTier;
use crate::rag::{retrieve_patterns, retrieve_verus_patterns};
use crate::repair::{diagnose_kani_repair_hints, diagnose_verus_repair_hints};
use crate::vstd_index::VstdHit;
use kernalith_ast::{
    extract_proof_statements, list_target_proof_fns, patch_verus_fn_body, SliceReport, VerusMode,
};
use kernalith_verifier::{KaniReport, KaniStatus, VerusReport};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofTactic {
    DirectSynthesis,
    ExtensionalAndBroadcast,
    NonlinearOrBitVector,
    InductionAndHelperLemma,
    SurgicalErrorRepair,
    CompositionalCrossover,
}

impl ProofTactic {
    pub fn label(self) -> &'static str {
        match self {
            ProofTactic::DirectSynthesis => "direct",
            ProofTactic::ExtensionalAndBroadcast => "extensional+broadcast",
            ProofTactic::NonlinearOrBitVector => "nonlinear/bitvec",
            ProofTactic::InductionAndHelperLemma => "induction+lemma",
            ProofTactic::SurgicalErrorRepair => "surgical-repair",
            ProofTactic::CompositionalCrossover => "crossover",
        }
    }

    pub fn directive(self) -> &'static str {
        match self {
            ProofTactic::DirectSynthesis => {
                "Choose the cleanest minimal proof using vstd lemmas, `=~=`, or targeted `assert(...) by { ... }` blocks."
            }
            ProofTactic::ExtensionalAndBroadcast => {
                "TACTIC FOCUS: Use `broadcast use` of relevant `vstd` lemmas and pointwise extensional equality (`assert forall |x| ... by { ... }; assert(lhs =~= rhs);`)."
            }
            ProofTactic::NonlinearOrBitVector => {
                "TACTIC FOCUS: Isolate nonlinear arithmetic inside `assert(...) by (nonlinear_arith) requires ...;` or fixed-width bit ops inside `assert(...) by (bit_vector) requires ...;` and invoke `vstd::arithmetic::div_mod` lemmas."
            }
            ProofTactic::InductionAndHelperLemma => {
                "TACTIC FOCUS: Decompose the proof using structural induction (`decreases`, `drop_last()`, `remove(choose ...)`) or a small helper `proof fn` with explicit intermediate `assert(...) by { ... }` steps."
            }
            ProofTactic::SurgicalErrorRepair => {
                "TACTIC FOCUS: Keep all working assertions from the best parent candidate and repair ONLY the exact failing line/span reported by Verus/Z3."
            }
            ProofTactic::CompositionalCrossover => {
                "TACTIC FOCUS: Combine verified subgoal assertions from multiple branches to bridge the final proof obligation."
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchConfig {
    pub max_iterations: usize,
    pub escalate_after_stalls: usize,
    pub require_mutation_kill: bool,
    pub beam_width: usize,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            max_iterations: 12,
            escalate_after_stalls: 3,
            require_mutation_kill: true,
            beam_width: 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofCandidate {
    pub id: usize,
    pub parent_id: Option<usize>,
    pub depth: usize,
    pub score: i32,
    pub expansions: usize,
    pub tactic: ProofTactic,
    pub harness_code: String,
    pub last_diagnostic: String,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct FrontierEntry {
    priority: i32,
    depth: usize,
    node_id: usize,
}

impl Ord for FrontierEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.depth.cmp(&self.depth))
            .then_with(|| other.node_id.cmp(&self.node_id))
    }
}

impl PartialOrd for FrontierEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Persistent Best-First Proof Search Tree with backtracking, UCB-style expansion penalty,
/// parent-child lineage tracking, and Compositional Proof Crossover across top branches.
/// Unlike V1 (which popped and discarded the only node each iteration), every explored node
/// stays in `nodes` so failing branches automatically backtrack to the highest-scoring ancestor!
pub struct ProofSearchTree {
    nodes: Vec<ProofCandidate>,
    frontier: BinaryHeap<FrontierEntry>,
    best_score: i32,
    stalls_since_improvement: usize,
    config: SearchConfig,
}

impl ProofSearchTree {
    pub fn new(config: SearchConfig) -> Self {
        Self {
            nodes: Vec::new(),
            frontier: BinaryHeap::new(),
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
        self.push_with_tactic(
            parent_id,
            depth,
            score,
            ProofTactic::DirectSynthesis,
            harness_code,
            last_diagnostic,
        )
    }

    pub fn push_with_tactic(
        &mut self,
        parent_id: Option<usize>,
        depth: usize,
        score: i32,
        tactic: ProofTactic,
        harness_code: String,
        last_diagnostic: String,
    ) -> usize {
        let id = self.nodes.len() + 1;

        if score > self.best_score {
            self.best_score = score;
            self.stalls_since_improvement = 0;
        } else {
            self.stalls_since_improvement += 1;
        }

        self.nodes.push(ProofCandidate {
            id,
            parent_id,
            depth,
            score,
            expansions: 0,
            tactic,
            harness_code,
            last_diagnostic,
        });

        self.frontier.push(FrontierEntry {
            priority: score,
            depth,
            node_id: id,
        });
        id
    }

    /// Selects the highest-priority node to expand WITHOUT destroying it from the tree!
    /// Re-inserts it with an expansion penalty (`-40 * expansions`) so if its child stalls,
    /// the search genuinely backtracks to explore alternative branches.
    pub fn select_best_for_expansion(&mut self) -> Option<ProofCandidate> {
        let entry = self.frontier.pop()?;
        let idx = entry.node_id.saturating_sub(1);
        let node = self.nodes.get_mut(idx)?;
        node.expansions += 1;
        let cloned = node.clone();

        // Allow re-expansion up to 3 times with decreasing priority so sibling branches get explored
        if node.expansions < 3 {
            let penalized = node.score.saturating_sub((node.expansions as i32).saturating_mul(45));
            self.frontier.push(FrontierEntry {
                priority: penalized,
                depth: node.depth,
                node_id: node.id,
            });
        }
        Some(cloned)
    }

    /// Returns the top-k distinct highest-scoring nodes currently in the search tree
    /// (used for Compositional Proof Crossover across branches).
    pub fn top_k_nodes(&self, k: usize) -> Vec<&ProofCandidate> {
        let mut refs: Vec<&ProofCandidate> = self.nodes.iter().filter(|n| n.score > -400).collect();
        refs.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.depth.cmp(&b.depth)));
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for n in refs {
            if seen.insert(n.harness_code.trim().to_string()) {
                out.push(n);
                if out.len() >= k {
                    break;
                }
            }
        }
        out
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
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
            let qi_penalty = if report.total_quantifier_instantiations > 10_000 {
                -25
            } else {
                0
            };
            (report.verified_count as i32 * 40) - (report.errors_count as i32 * 60) + qi_penalty
        }
    }
}

/// **Compositional Proof Crossover:**
/// Given an original Verus task and two distinct candidate branches that each made partial progress,
/// extracts their top-level proof statements via `verus_syn`, deduplicates and merges their
/// non-contradictory `broadcast use`, `let`, lemma call, and `assert(...) by { ... }` steps
/// into a single composite proof body while keeping all original specs 100% locked!
fn is_external_verus_fn(attrs: &[String]) -> bool {
    attrs.iter().any(|a| {
        let compact = a.replace(' ', "");
        compact.contains("external_body")
            || compact.contains("verifier::external")
            || compact.contains("verifier(external")
    })
}

pub fn crossover_verus_candidates(
    original_code: &str,
    cand_a: &str,
    cand_b: &str,
) -> Option<String> {
    let targets = list_target_proof_fns(original_code).ok()?;
    let non_external: Vec<_> = targets
        .into_iter()
        .filter(|f| !is_external_verus_fn(&f.attrs))
        .collect();
    let target = non_external
        .iter()
        .find(|f| {
            f.mode == VerusMode::Proof
                && (f.body_tokens.trim() == "{ }" || f.body_tokens.trim() == "{}")
        })
        .or_else(|| non_external.iter().rev().find(|f| f.mode == VerusMode::Proof))
        .or_else(|| non_external.first())?;

    let stmts_a = extract_proof_statements(cand_a, &target.name).ok()?;
    let stmts_b = extract_proof_statements(cand_b, &target.name).ok()?;
    if stmts_a.is_empty() || stmts_b.is_empty() {
        return None;
    }

    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    // Place `broadcast use` directives first, then `let` bindings, then assertions/lemma calls
    let mut broadcasts = Vec::new();
    let mut body_stmts = Vec::new();

    for stmt in stmts_a.into_iter().chain(stmts_b) {
        let norm = stmt.split_whitespace().collect::<Vec<_>>().join(" ");
        if norm.is_empty() || !seen.insert(norm.clone()) {
            continue;
        }
        if norm.starts_with("broadcast use") {
            broadcasts.push(stmt);
        } else {
            body_stmts.push(stmt);
        }
    }

    merged.extend(broadcasts);
    merged.extend(body_stmts);
    if merged.len() < 2 {
        return None;
    }

    let combined_body = merged.join("\n");
    patch_verus_fn_body(original_code, &target.name, &combined_body).ok()
}

/// Builds a surgical Verus + Z3 CEGIS prompt preserving all locked `requires`/`ensures`
/// specifications verbatim while injecting:
/// - Real official `vstd` lemmas from `VstdIndex` (zero benchmark leakage!)
/// - General Verus proof tactic directive (`ProofTactic`)
/// - Anti-leakage past verified trajectories (`ProofMemory`)
/// - Z3 quantifier hotspot diagnostics & deterministic error-class repair hints.
pub fn build_verus_cegis_prompt(
    original_code: &str,
    prior_code: Option<&str>,
    diagnostic: Option<&str>,
    memory_hits: &[&VerifiedTrajectory],
    vstd_hits: &[VstdHit],
    tactic: ProofTactic,
) -> (String, String) {
    let system = r#"You are Kernalith's formal verification proof synthesis engine for Verus (Rust deductive SMT verifier).
HARD RULES (enforced strictly by Kernalith's `verus_syn` Zero-Cheat & Spec-Preservation Gate):
1. NEVER use `admit()`, `assume(...)`, `assume_specification`, `axiom fn`, `#[verifier::external_body]`, `#[verifier::external]`, or `#[verifier::trusted]`.
2. NEVER delete, weaken, or alter ANY original function signature, `spec fn` body, `struct`/`enum`, `requires`, or `ensures` clause — keep them 100% verbatim!
3. ONLY fill in the proof body (`{ ... }`), add valid `broadcast use ...;`, `assert(...)`, `assert forall |...| ... by { ... }`, `assert(...) by (nonlinear_arith) requires ...`, `assert(...) by (bit_vector) requires ...`, `assert(a =~= b)`, or official `vstd` lemma calls.
4. Keep `use vstd::prelude::*;`, `fn main() {}`, and `verus! { ... }` intact.
5. Output ONLY the complete, self-contained Rust/Verus file inside a single ```rust code fence."#
        .to_string();

    let mut user = format!(
        "Original Verus task (DO NOT alter any `requires`, `ensures`, `spec fn`, or types):\n```rust\n{original_code}\n```\n\n{}\n",
        tactic.directive()
    );

    if !vstd_hits.is_empty() {
        user.push_str("\nRelevant official Verus `vstd` lemmas (dynamically indexed from vstd):\n```rust\n");
        for hit in vstd_hits {
            user.push_str(&hit.lemma.prompt_snippet());
            user.push_str("\n\n");
        }
        user.push_str("```\n");
    }

    let patterns = retrieve_verus_patterns(original_code, 2);
    if !patterns.is_empty() {
        user.push_str("\nGeneral Verus tactic reminders:\n");
        for p in patterns {
            user.push_str(&format!(
                "// {}: {}\n```rust\n{}\n```\n",
                p.id, p.summary, p.snippet
            ));
        }
    }

    if !memory_hits.is_empty() {
        user.push_str("\nAnalogous previously verified trajectories:\n");
        for hit in memory_hits {
            user.push_str(&format!(
                "// Analogous task `{}`:\n```rust\n{}\n```\n",
                hit.task_name, hit.verified_code
            ));
        }
    }

    if let Some(prev) = prior_code {
        user.push_str(&format!(
            "\nBest parent proof candidate:\n```rust\n{prev}\n```\n"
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
        user.push_str("\nCRITICAL REPAIR INSTRUCTIONS:\n- Fix the exact Verus syntax, trigger, or Z3 proof obligation shown above.\n- Do NOT repeat the exact same broken proof body.\n- Keep ALL original `requires` and `ensures` verbatim; do NOT use `admit()` or `assume(...)`.\n- Output the complete corrected Verus file in one ```rust fence.");
    } else {
        user.push_str("\nFill in the proof body so Verus verifies with 0 errors.");
    }

    (system, user)
}

/// Builds a surgical CEGIS repair prompt using ONLY the minimal AST slice
/// and structured counterexample diagnostics (zero benchmark-specific leakage).
pub fn build_cegis_prompt(
    slice: &SliceReport,
    harness_name: &str,
    prior_harness: Option<&str>,
    diagnostic: Option<&str>,
) -> (String, String) {
    let harness_fn_name = harness_name.rsplit("::").next().unwrap_or(harness_name);
    let system = r#"You are Kernalith's formal verification synthesis engine for Rust (Kani).
HARD RULES (enforced by Kernalith's Adversarial CFG Gate & Anti-Vacuous Mutation Engine):
1. NEVER use `kani::assume(false)`, `admit()`, `todo!()`, `#[kani::unwind(1)]`, `#[kani::stub]`, or silent `if !cond { return; }` vacuity.
2. NEVER alter the target function's signature.
3. Every `kani::assume(...)` MUST be followed (strictly AFTER the assumption and target call!) by at least one `kani::cover!(...)` reachability probe proving non-vacuity.
4. Assert strong functional postconditions and boundary invariants so injected AST mutations FAIL verification.
5. Use standard Rust `assert!(...)` / `assert_eq!(...)` — NEVER `kani::assert!` (does not exist). For slices `&[T]`, allocate a fixed array `let buf: [u8; 8] = kani::any();` and slice `&buf[..len]`. For 64-bit `/` or `%`, bound symbolic operands (e.g. `u16` cast up or `<= 256`) so CBMC solves in <10s without harness overflow.
6. Output ONLY the Rust `#[kani::proof] fn ...` block inside a ```rust code fence."#
        .to_string();

    let mut user = format!(
        "Target function: `{}`\nHarness function name: `{}`\nMinimal AST dependency slice ({:.1}% context reduction):\n```rust\n{}\n```\n",
        slice.target_fn, harness_fn_name, slice.reduction_percent, slice.sliced_code
    );

    let patterns = retrieve_patterns(&slice.sliced_code, &slice.target_fn, 1);
    if !patterns.is_empty() && prior_harness.is_none() {
        user.push_str("\nGeneral Kani proof structure:\n");
        for p in patterns {
            user.push_str(&format!("// {}: {}\n```rust\n{}\n```\n", p.id, p.summary, p.snippet));
        }
    }

    if let Some(prev) = prior_harness {
        user.push_str(&format!(
            "\nBest parent harness candidate:\n```rust\n{prev}\n```\n"
        ));
    }
    if let Some(diag) = diagnostic {
        let kani_hints = diagnose_kani_repair_hints(diag);
        user.push_str(&format!(
            "\nStructured verifier counterexample / failure diagnostics:\n```\n{diag}\n```\n"
        ));
        if !kani_hints.is_empty() {
            user.push_str("\nTARGETED KANI/CBMC REPAIR HINTS:\n");
            for h in kani_hints {
                user.push_str(&format!("- {h}\n"));
            }
        }
        user.push_str(&format!(
            "\nCRITICAL REPAIR INSTRUCTIONS:\n- Fix the exact failing check, counterexample, or surviving mutant shown above.\n- Ensure every `kani::cover!` appears AFTER all `kani::assume(...)` calls and is SATISFIED.\n- Output ONLY the corrected `#[kani::proof] fn {harness_fn_name}()` block in one ```rust fence."
        ));
    } else {
        user.push_str(&format!(
            "\nSynthesize a non-vacuous, mutation-killing `#[kani::proof] fn {harness_fn_name}()` harness that verifies `{}`.",
            slice.target_fn
        ));
    }

    (system, user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_best_first_tree_backtracks_and_escalates() {
        let mut tree = ProofSearchTree::new(SearchConfig {
            max_iterations: 10,
            escalate_after_stalls: 2,
            require_mutation_kill: true,
            beam_width: 2,
        });
        let id1 = tree.push(None, 0, 20, "best_parent".into(), "err1".into());
        assert_eq!(tree.recommended_tier(), ModelTier::Local);
        // Select best_parent without destroying it
        let picked = tree.select_best_for_expansion().unwrap();
        assert_eq!(picked.id, id1);
        // Push two worse children -> tree stalls -> escalates AND retains ancestor
        tree.push(Some(id1), 1, -100, "worse_child_1".into(), "err2".into());
        tree.push(Some(id1), 1, -120, "worse_child_2".into(), "err3".into());
        assert_eq!(tree.recommended_tier(), ModelTier::Escalation);
        assert_eq!(tree.node_count(), 3);
        // Backtracks to `best_parent` (score 20 - 45 = -25 > -100)!
        let next = tree.select_best_for_expansion().unwrap();
        assert_eq!(next.id, id1);
    }

    #[test]
    fn crossover_merges_distinct_verified_subgoals() {
        let orig = r#"
use vstd::prelude::*;
verus! {
    proof fn goal(x: int, y: int)
        requires x > 0, y > 0,
        ensures x + y > 1,
    {}
}
"#;
        let a = r#"
use vstd::prelude::*;
verus! {
    proof fn goal(x: int, y: int)
        requires x > 0, y > 0,
        ensures x + y > 1,
    {
        assert(x >= 1);
    }
}
"#;
        let b = r#"
use vstd::prelude::*;
verus! {
    proof fn goal(x: int, y: int)
        requires x > 0, y > 0,
        ensures x + y > 1,
    {
        assert(y >= 1);
    }
}
"#;
        let merged = crossover_verus_candidates(orig, a, b).expect("crossover should succeed");
        assert!(merged.contains("x >= 1"));
        assert!(merged.contains("y >= 1"));
        assert!(merged.contains("ensures x + y > 1"));
    }

    #[test]
    fn crossover_skips_external_body_helpers_and_targets_empty_proof() {
        let orig = r#"
use vstd::prelude::*;
verus! {
    #[verifier::external_body]
    proof fn helper_ext() ensures true {}

    proof fn target_goal(x: int, y: int)
        requires x > 0, y > 0,
        ensures x + y > 1,
    {}
}
"#;
        let a = r#"
use vstd::prelude::*;
verus! {
    #[verifier::external_body]
    proof fn helper_ext() ensures true {}

    proof fn target_goal(x: int, y: int)
        requires x > 0, y > 0,
        ensures x + y > 1,
    {
        assert(x >= 1);
    }
}
"#;
        let b = r#"
use vstd::prelude::*;
verus! {
    #[verifier::external_body]
    proof fn helper_ext() ensures true {}

    proof fn target_goal(x: int, y: int)
        requires x > 0, y > 0,
        ensures x + y > 1,
    {
        assert(y >= 1);
    }
}
"#;
        let merged = crossover_verus_candidates(orig, a, b)
            .expect("crossover should target empty proof fn and skip external_body helper");
        assert!(merged.contains("x >= 1"));
        assert!(merged.contains("y >= 1"));
        assert!(merged.contains("proof fn helper_ext() ensures true {}"));
    }
}
