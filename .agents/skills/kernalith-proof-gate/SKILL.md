---
name: kernalith-proof-gate
description: >-
  Run Kernalith V3.0 formal verification, Aider-style PageRank RepoMap, AST proof slicing,
  Zero-Cheat Gate auditing (Kani, Verus, VeriFast), mutation testing, security auditing, and
  Ed25519 or in-toto DSSE cryptographic certification. Use for any verification or proof task
  inside the Kernalith repository or Rust crates verified by Kernalith.
---

# Kernalith V3.0 Proof Gate Workflow

Kernalith V3.0 exposes 14 MCP tools (via the `kernalith` MCP server) and matching CLI commands (`/Users/atakankarakas/.cargo/bin/kernalith`).

## End-to-End Verification Sequence

1. **Map and slice context first (cut token waste)**:
   - Workspace architecture overview: `kernalith repo-map crates/ --max-files 15` (MCP: `kernalith_repo_map`).
   - Minimal transitive proof slice: `kernalith slice path/to/file.rs --fn target_fn` (MCP: `kernalith_slice`).
2. **Run the Zero-Cheat Gate before trusting any proof**:
   - Single file: `kernalith --json gate path/to/file.rs` (MCP: `kernalith_gate`).
   - VeriFast `verified/` proof directory: `kernalith --json gate path/to/verified --pin-manifest pin.json` (or `--write-pin-manifest pin.json`).
   - Blocks Kani vacuity/bypasses (`KRN-001`..`KRN-013`), Verus cheats and invalid syntax (`KRN-101`..`KRN-108`), and VeriFast ghost cheats, escape hatches, normal-form evasion, source inclusion, unchecked `type_pred_def`, and tampered directory pins (`KRN-201`..`KRN-210`).
3. **Run the target verifier backend**:
   - Verus: `kernalith verify-verus file.rs --rlimit 20` (MCP: `kernalith_verify_verus`).
   - Kani crate: `kernalith verify --manifest-path Cargo.toml --harness my_harness` (MCP: `kernalith_verify_kani`).
   - Rust stdlib Kani: `kernalith verify-std --std-path path/to/library --harness my_harness` (MCP: `kernalith_verify_std`).
   - VeriFast: `kernalith verify-verifast file.rs` (MCP: `kernalith_verify_verifast`) plus `kernalith refinement-check --original orig.rs --verified ver.rs` (MCP: `kernalith_refinement_check`).
   - Flux / Creusot / RAPx: `verify-flux`, `verify-creusot`, `verify-rapx`.
4. **Diagnose failures deterministically before retrying**:
   - `kernalith diagnose --backend verus|verifast|kani --diagnostic "<raw error>"` (MCP: `kernalith_diagnose_repair`).
   - Search 1,074+ official `vstd` lemmas and optional VeriFast `.rsspec` directories via `kernalith index-vstd --query "..."` (MCP: `kernalith_search_vstd`).
5. **Audit proof non-vacuity and supply-chain health**:
   - AST mutation testing: `kernalith mutate file.rs --fn target_fn` (MCP: `kernalith_mutate`).
   - Supply-chain audit: `kernalith security-audit --manifest-path Cargo.toml` (MCP: `kernalith_security_audit`).
6. **Issue and verify cryptographic proof certificates**:
   - Kernalith v2 Ed25519 certificate: `kernalith certify --file file.rs --out proof.cert.json`.
   - Standard in-toto v1 DSSE Envelope (`application/vnd.in-toto+json`): `kernalith certify --dsse --file file.rs --out proof.intoto.jsonl`.
   - Verify either format: `kernalith verify-cert --cert proof.intoto.jsonl --file file.rs` (MCP: `kernalith_verify_cert`).
