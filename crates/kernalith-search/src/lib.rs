pub mod memory;
pub mod provider;
pub mod rag;
pub mod repair;
pub mod tier0;
pub mod tree;
pub mod vstd_index;

pub use memory::{canonical_task_id, compute_spec_fingerprint, ProofMemory, VerifiedTrajectory};
pub use provider::{LlmClient, LlmConfig, LlmResponse, ModelTier};
pub use rag::{retrieve_patterns, retrieve_verus_patterns, ProofPattern};
pub use repair::{
    diagnose_esbmc_repair_hints, diagnose_flux_repair_hints, diagnose_kani_repair_hints,
    diagnose_kmir_repair_hints, diagnose_verifast_repair_hints, diagnose_verus_repair_hints,
    houdini_prune_ghost_lines,
};
pub use tier0::{
    generate_tier0_verus_candidates, run_tier0_verus_parallel, Tier0Candidate, Tier0Outcome,
};
pub use tree::{
    build_cegis_prompt, build_verus_cegis_prompt, crossover_verus_candidates, ProofCandidate,
    ProofSearchTree, ProofTactic, SearchConfig,
};
pub use vstd_index::{parse_verifast_rsspec, VstdHit, VstdIndex, VstdLemma};
