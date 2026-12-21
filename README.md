# Kernalith V3.1

**Multi-Backend Formal Verification Engine, Adversarial Proof Gate, Supply-Chain Auditor & Cryptographic Attestation Toolkit for Critical Rust Systems.**

Kernalith turns critical Rust systems code (`unsafe` blocks, allocators, sorting networks, UTF-8 `String` internals, numeric primitives, OS kernels, storage engines) into **machine-checked, mutation-killed, Ed25519 and in-toto DSSE certified proofs** across all 6 core `verify-rust-std` CI verifiers (**AWS Kani (`verify-std`)**, **VeriFast + `refinement-checker`**, **ESBMC**, **KMIR**, **Flux**, **RAPx**) plus **Verus + Z3**, **Creusot**, **Aeneas/Charon**, and **Hax**, while blocking vacuous proofs at CI time and slashing LLM proof-synthesis cost via a 0-token deterministic **Tier-0 Parallel Auto-Prover**.

---

## What's New in V3.0 / V3.1 (Ecosystem & `verify-rust-std` Integrations)

1. **VeriFast Anti-Tampering (`KRN-201`..`KRN-210`), Maintainer Rubric (`KRN-014`..`KRN-016`) & VeruSAGE Syntax Pre-Checker (`KRN-108`):**
   - Audits `//@` and `/*@ ... @*/` VeriFast annotations to block `assume(...)`, `admit`, vacuous `req false;`, unproven bodyless axiom `lem`/`lemma` declarations, escape hatches (`#[verifast::trusted]`, `assume_correct`, `__VeriFast_wrapper`, `allow_assume`, `ignore_ref_creation`, `trusted_safe_trait_contract`), CLI escape-hatch flag injection, normal-form evasion (trailing `//@` after code, nested `/*`/`*/`, unbalanced blocks, deceptive Unicode/bidi whitespace), `#[path]`/`include!*`, unchecked crate-local `type_pred_def`/`type_proj_def`, and missing `on_unwind_ens` on `unsafe fn`.
   - Audits whole VeriFast `verified/` proof directories (`kernalith gate <DIR> --pin-manifest <JSON>` / `--write-pin-manifest <JSON>`), rejecting symlinks, dotfiles, and unexpected files while cryptographically pinning `.rsspec` files, keyword counts, and sorted-line SHA-256 hashes (`KRN-210`).
   - Enforces `verify-rust-std` maintainer static checks (`--strict-std`): blocks `#[cfg(not(kani))]`/`#[cfg(kani)]` production body swaps (`KRN-014`), detects decorative/orphaned contracts missing `#[kani::proof_for_contract(...)]` (`KRN-015`), and rejects vacuous `requires(false)` / `loop_invariant(true)` contracts (`KRN-016`).
   - Catches LLM Lean/Dafny syntax hallucinations inside `verus!{}` (`fix x;`, `intro x;`, `choose x: T ensuring`, `reveal opaque spec fn`) in 0ms before invoking Verus.
2. **Aider-Inspired PageRank Workspace RepoMap (`kernalith repo-map` / `kernalith_repo_map`):**
   - Builds a cross-file Rust/Verus symbol reference graph (including inline `mod` and `const` items), runs 20 iterations of deterministic PageRank (`d = 0.85`), and outputs a compact token-budgeted map of high-centrality files and types.
3. **Unified 1,744-Lemma BM25 Index (`vstd` + Official VeriFast RustBelt `.rsspec`) & 6-Backend Repair Advisor:**
   - Bundles and auto-indexes **1,074 official Verus `vstd` lemmas** (`data/verus-vstd`) plus **670 official VeriFast RustBelt `.rsspec` prelude lemmas/predicates** (`data/verifast-rsspec`, MIT-licensed from `verifast/verifast` `0a83dba42d`, excluding `assume`) for unified zero-leakage BM25 retrieval.
   - Deterministic repair diagnostics across 6 backends (`verus`, `verifast`, `kani`, `esbmc`, `kmir`, `flux`) covering AutoVerus/VeruSAGE 18-class Verus errors, Kani `-Z uninit-checks`/`-Z valid-value-checks`/`-Z loop-contracts`, clean-room `houdini_prune_ghost_lines`, and Tier-0 `integer_ring`/`reveal_with_fuel`/`vstd::bits` tactics.
4. **Full `verify-rust-std` Multi-Backend Runners, Ecosystem Catalog & Supply-Chain Audit:**
   - Adds `verify-esbmc` (CBMC GOTO binaries matching `scripts/run-esbmc.sh`), `verify-kmir` (native or Docker `runtimeverificationinc/kmir`), `verify-aeneas` (`charon` + `aeneas`), `verify-hax` (`cargo hax`), `verify-std --uninit-checks --valid-value-checks` (aligned with `scripts/run-kani.sh` `--no-assert-contracts --object-bits 12`), `verify-rapx` with `result: UNSOUND` rejection, `kernalith ecosystem` (35 curated GitHub Rust verification repos with live probes), and `security-audit` with `cargo-careful`/`cargo-geiger`/`cargo-vet` probes.
5. **Standard in-toto v1 Statement + DSSE Envelope (`kernalith certify --dsse`):**
   - Emits RFC-compliant `application/vnd.in-toto+json` DSSE envelopes signed with Ed25519 PAE alongside backward-compatible `kernalith.proof-certificate.v2` certificates, auto-detected by `kernalith verify-cert`.
6. **17-Tool Native Rust MCP Server (`kernalith mcp`):**
   - Exposes 17 JSON-RPC 2.0 tools (`kernalith_slice`, `kernalith_repo_map`, `kernalith_gate`, `kernalith_verify_kani`, `kernalith_verify_verus`, `kernalith_verify_std`, `kernalith_verify_verifast`, `kernalith_refinement_check`, `kernalith_verify_flux`, `kernalith_verify_esbmc`, `kernalith_verify_kmir`, `kernalith_search_vstd`, `kernalith_diagnose_repair`, `kernalith_mutate`, `kernalith_security_audit`, `kernalith_verify_cert`, `kernalith_ecosystem`).

---

## Core Architecture (V2.0 Foundation)

1. **Compiler-Grade `verus_syn` AST Engine & Multi-File Workspace Slicer (`kernalith-ast`):**
   - Real `verus_syn` AST parsing for `verus!{}` blocks, transitive **Verus Minimal Proof Slicing** (`slice_verus_function`), surgical body patching (`patch_verus_fn_body`), and multi-file Cargo workspace slicing (`slice_workspace_function` via `cargo_metadata` + `walkdir`) alongside 2026 nightly `core`/`std` RFC 3762/3323 normalization (**81%–97.6%** context reduction).
2. **Adversarial CFG/AST Proof Gate (`KRN-001`..`KRN-107`, Zero False Positives):**
   - **Kani (`KRN-001`..`KRN-013`):** Blocks `assume(false)`, `admit()`, signature tampering, missing `kani::cover!`, **cover-before-assume ordering bypasses (`KRN-008`)**, **silent early-return vacuity (`KRN-009`)**, **trivial `#[kani::unwind(0/1)]` truncation (`KRN-010`)**, **unverified `#[kani::stub]` (`KRN-011`)**, **unbounded `loop{}` (`KRN-012`)**, and **empty `#[kani::should_panic]` (`KRN-013`)**.
   - **Verus (`KRN-101`..`KRN-107`):** `verus_syn`-powered AST audit (zero false positives on variables named `external`/`trusted`) blocking `admit()`, `Expr::Assume`, `#[verifier::external_body]`/`trusted`, `assume_specification`, `axiom fn`, `ensures false`, plus full `spec fn` body & `struct`/`enum`/`const` lock (`KRN-104`) and sound synthesis delta checking (`audit_verus_candidate_delta`).
   - Verified against a **10-technique red-team adversarial bypass suite** in `cargo test`.
3. **Zero-Leakage Official `vstd` BM25 Lemma Index (`kernalith index-vstd`):**
   - Indexes **1,074 official Verus `vstd` lemmas** (`pub proof fn` / `pub broadcast proof fn`) directly from official `vstd` sources with BM25 retrieval (`.kernalith/vstd_index.json`).
   - All hardcoded benchmark solutions purged from `rag.rs`; `ProofMemory` hardened with `canonical_task_id`, SHA-256 `spec_fingerprint`, near-duplicate exclusion (`>= 0.90` Jaccard), and `--no-memory` strict cold-start evaluation mode.
4. **Tier-0 Parallel Auto-Prover + Persistent Best-First Proof Tree + Compositional Crossover (`kernalith-search`):**
   - Runs 100% domain-general deterministic Verus tactics (`nonlinear_arith`, `bit_vector`, `compute`, `div_mod`/`mul`/`power` broadcasts, `=~=`/`=~~=`, full `vstd` broadcast groups, opaque `reveal`, `<==>` split, `forall` witness intro, dynamic `VstdIndex` broadcasts) in parallel across CPU cores at **\$0.00 / 0 LLM tokens** before invoking any LLM.
   - Persistent arena Proof Search Tree with genuine backtracking (`select_best_for_expansion` + expansion penalties), multi-tactic rotation, domain-general Kani + Verus repair diagnostics, and AST-level **Compositional Proof Crossover** across top-2 branches.
5. **Multi-Backend `verify-rust-std` Verifiers & Process-Group Isolation (`kernalith-verifier`):**
   - `Kani` + direct `verify-std` runner (exact AWS CI flags `-Z function-contracts -Z mem-predicates -Z float-lib -Z c-ffi -Z loop-contracts -Z quantifiers -Z stubbing`), `Verus --output-json --profile` (Z3 quantifier-instantiation hotspot parsing), `VeriFast`, `Flux`, and `Miri`.
   - Unix process-group isolation (`process_group(0)` + `kill -9 -pgid`) prevents orphaned `cbmc`/`z3` solver leaks on wall-clock timeouts.
6. **Parallel Anti-Vacuous Mutation Kill for Both Kani & Verus (`kernalith-mutate`):**
   - Unified AST mutator covering boundary/arithmetic, bitwise (`<<`, `>>`, `&`, `|`, `^`), `checked_*` -> `wrapping_*`, **`unsafe` raw pointer OOB (`.add(n)` -> `.add(n+1)`)**, and Verus `exec fn` mutation testing (`--verus`), executed in parallel via Rayon.
7. **Ed25519 Cryptographically Signed Proof-Carrying Certificates (`kernalith.proof-certificate.v2`):**
   - Real Ed25519 signing (`ed25519-dalek`) binding `source_sha256`, `cargo_lock_sha256`, `git_commit`, exact `rustc`/`kani`/`verus` versions, AST gate status, verifier check counts, and mutation-kill ratio, verified offline with `kernalith verify-cert` (detects payload tampering and stale source files).
8. **14-Tool Native AI-Agent MCP Proof Gate Server (`kernalith mcp`):**
   - Zero-dependency JSON-RPC 2.0 stdio server exposing `kernalith_slice`, `kernalith_repo_map`, `kernalith_gate` (single file or VeriFast directory with optional `pin_manifest`), `kernalith_verify_kani`, `kernalith_verify_verus`, `kernalith_verify_std`, `kernalith_verify_verifast`, `kernalith_refinement_check`, `kernalith_verify_flux`, `kernalith_search_vstd`, `kernalith_diagnose_repair`, `kernalith_mutate`, `kernalith_security_audit`, and `kernalith_verify_cert`.

---

## 15-Second Live Demo

```bash
# Install the native V3.0 release binary to ~/.cargo/bin/kernalith
cargo install --path crates/kernalith-cli --force

# Run the complete 8-stage local verification, mutation-kill & Ed25519 certification demo ($0 cost)
./scripts/demo.sh
```

`./scripts/demo.sh` verifies live on your machine:
1. Toolchain diagnostics (`rustc`, `kani`, `verus`, `z3`, `ollama`)
2. AST Minimal Proof Slicing on `examples/ring_buffer/src/lib.rs` (`push`)
3. `kernalith gate` catching vacuous AI-slop (`KRN-005`) in `<10ms`
4. Live AWS Kani verification (`154/154` checks, `3/3` covers)
5. Live parallel AST Mutation Kill comparison (**2/2 killed** on real proof vs. **0/1 rejected** on AI-slop)
6. Live Verus + Z3 deductive verification on `examples/verus_allocator/src/main.rs` (`5/5` verified) + Verus `exec fn` mutation kill
7. Official `vstd` BM25 lemma index search (`1,074` lemmas)
8. Ed25519 Proof Certificate issuance & cryptographic verification (`kernalith verify-cert`)

---

## CLI Reference (All 28 Subcommands)

```bash
kernalith doctor                                                   # Check rustc, kani, verus, z3, cvc5, verifast, esbmc, kmir, flux, creusot, rapx, charon, aeneas, hax, audit/deny/careful/geiger/vet/mutants
kernalith ecosystem [--category <CAT>]                             # List 35 verified GitHub Rust verification repos + live local tool availability
kernalith repo-map [DIR] [--max-files 20] [--max-chars 12000]      # Aider-inspired PageRank architectural symbol map
kernalith slice <FILE> --fn <FN> [--workspace-manifest <TOML>]     # Minimal transitive Rust/Verus AST dependency slice
kernalith gate <FILE|VERIFAST_DIR> [--strict-std] [--pin-manifest] # Adversarial Kani (KRN-001..016) + Verus (KRN-101..108) + VeriFast (KRN-201..210) Gate
kernalith diagnose --backend verus|verifast|kani|esbmc|kmir|flux --diagnostic <E>
kernalith security-audit --manifest-path Cargo.toml                # Rust supply-chain & static analysis audit (clippy, audit, deny, careful, geiger, vet, unsafe count)
kernalith mutate <FILE> --fn <FN> [--manifest-path <TOML> --harness <H> | --verus]
kernalith verify --manifest-path <TOML> --harness <H>              # Cached Kani verification + Miri pre-filter
kernalith verify-std --std-path <DIR> --harness <H> [--uninit-checks] [--valid-value-checks]
kernalith verify-verus <FILE> [--fn <FN>] [--rlimit 20]            # Live Verus `--output-json --profile` + Zero-Cheat Gate
kernalith verify-verifast <FILE>                                   # Zero-Cheat Gate + hardened VeriFast separation-logic verifier runner
kernalith refinement-check --original <A.rs> --verified <B.rs>     # VeriFast MIR refinement equivalence check
kernalith verify-esbmc --binary <GOTO.out> --function <SYM>        # ESBMC v8.8+ GOTO verifier (matches verify-rust-std/scripts/run-esbmc.sh)
kernalith verify-kmir --script <RUN.sh> [--negative]               # KMIR symbolic MIR verifier (native or Docker runtimeverificationinc/kmir)
kernalith verify-flux --manifest-path <TOML>                       # Flux refinement-type verifier runner
kernalith verify-creusot --manifest-path <TOML>                    # Creusot deductive Why3 verifier runner
kernalith verify-rapx --manifest-path <TOML>                       # Artisan-Lab RAPx MIR UAF/leak/unsoundness analyzer
kernalith verify-aeneas --manifest-path <TOML> [--backend lean]    # Charon + Aeneas LLBC extraction to Lean 4/Coq/F*/HOL4
kernalith verify-hax --manifest-path <TOML> [--backend lean]       # Hax extraction to Lean/F*/Coq/ProVerif
kernalith index-vstd [--vstd-dir <DIR>] [--query <Q>]              # Build/search unified 1,744-lemma `vstd` + VeriFast `.rsspec` BM25 index
kernalith prove --file <FILE> --fn <FN> --manifest-path <TOML> --harness <H>
kernalith bench --file <FILE> --manifest-path <TOML> --fns <A,B,C>
kernalith prove-verus <FILE> [--max-iters 5] [--rlimit 20] [--no-memory]
kernalith bench-verus --files <F1,F2> [--max-iters N] [--no-memory] [--report-out MD]
kernalith certify --file <FILE> [--dsse] --out <CERT.json>         # Ed25519 v2 Proof Certificate or in-toto v1 DSSE Envelope
kernalith verify-cert --cert <CERT.json> [--file <SRC.rs>]         # Verify Ed25519 v2 OR in-toto v1 DSSE signature & source SHA-256
kernalith mcp                                                      # Start 17-tool JSON-RPC 2.0 MCP stdio server
```

---

## Live Upstream Submissions (`verify-rust-std` & `verifast`)

Real standard library proofs and verifier fixes submitted upstream as of **2026-12-19**:

| Upstream PR | Target | Scope & Verification | Negative Suite | CI Status |
|---|---|---|---|---|
| `model-checking/verify-rust-std#842` | Challenge 4 (`alloc::collections::btree::node`) | 34/34 targets (unbounded & generic, VeriFast + `refinement-checker`) | 26/26 rejected (21 VF + 5 RC) | 17/17 passing |
| `model-checking/verify-rust-std#837` | Challenge 16 (`core::iter::adapters`) | 378 verified functions (unbounded & generic, VeriFast + `refinement-checker`) | 36/36 rejected | 17/17 passing |
| `model-checking/verify-rust-std#840` | Challenge 17 (`core::slice` + `rotate.rs`) | 37/37 targets + `rotate.rs` (316 verified functions, real bodies) | 44/44 rejected (39 VF + 5 RC) | 17/17 passing |
| `model-checking/verify-rust-std#836` | Challenge 18 (`core::slice::iter`) | 94/94 targets + `as_slice` (465 verified functions, 0 `leak` bypasses) | 29/29 rejected | 17/17 passing |
| `model-checking/verify-rust-std#833` | Anti-vacuity `kani::cover!` probes | Reachability probes for `NonNull` and `memchr` harnesses | N/A | Approved (`feliperodri`), awaiting 2nd approval |
| `verifast/verifast#1083`..`#1118` | Upstream VeriFast for Rust (28 PRs + 4 issues) | Soundness fixes (`#1084`, `#1091`), MIR/const-generic/trait fixes, and design issues (`#1092`, `#1115`, `#1116`, `#1117`) | VeriFast Rust/C/Java test suites | Open |

---

## Machine-Verified `verify-rust-std` Bounty Proof Packs ([`bounties/`](bounties/README.md))

Audited live against `model-checking/verify-rust-std` on **2026-12-08** (full 31-challenge tracker in [`docs/02-verify-rust-std-target-playbook.md`](docs/02-verify-rust-std-target-playbook.md); **\$140,000+ USD** genuinely unaccepted pool remaining):

| Bounty Pack | Target Challenge | Bounty | Machine Verification | Anti-Vacuous Mutation Kill | Ed25519 Cert |
|---|---|---:|---|---|---|
| [`bounties/challenge-30-int-log10/`](bounties/challenge-30-int-log10/) | **#30 (`#728`)** `int_log10`, `ilog2`, `ilog10`, `NonZero` | TBD | **10 / 10 Kani VERIFIED** (unbounded `u8..u128`, `usize`, `i8..i128`, `isize`) | `3/3 (100%)` `u32_impl` (`4/4` `u8_impl`) | `proof.cert.json` (`VALID`) |
| [`bounties/challenge-08-smallsort/`](bounties/challenge-08-smallsort/) | **#8 (`#56`)** `core::slice::sort::shared::smallsort` | **\$10,000** | **8 / 8 Kani VERIFIED** (Knuth Zero-One Principle for `sort9/13_optimal`) + **3 / 3 Verus VERIFIED** (unbounded `Multiset` permutation + sortedness) | `4/4 (100%)` Kani (`unsafe-ptr` OOB killed!) + `4/4 (100%)` Verus | `kani.cert.json` + `verus.cert.json` (`VALID`) |
| [`bounties/challenge-10-string/`](bounties/challenge-10-string/) | **#10 (`#61`)** `alloc::string::String` memory & UTF-8 safety | **\$10,000** | **7 / 7 Kani VERIFIED** (3,707 CBMC checks, 15/15 covers, RFC 3629 UTF-8) + **4 / 4 Verus VERIFIED** (unbounded UTF-8 preservation) | `4/4 (100%)` Kani (`insert_str`) | `kani.cert.json` + `verus.cert.json` (`VALID`) |

**Upstream Credibility Audit (`kernalith gate` on 167 merged upstream harnesses):** Flagged **9 concrete anti-vacuity violations** across `library/core/src/ptr/non_null.rs` (3 `KRN-009` silent early-return guards + 4 `KRN-005` missing covers), `library/core/src/slice/ascii.rs` (`KRN-005`), and `library/core/src/slice/memchr.rs` (`KRN-005`).

---

## Honest Zero-Leakage V2.0 Benchmark Results (`--no-memory`, Zero Hardcoded Hints)

> **Scientific Integrity Note:** In V1.0, `rag.rs` contained task-specific examples that contaminated small-suite scores. In V2.0, **all hardcoded benchmark answers were purged**, `ProofMemory` enforces anti-leakage fingerprinting, and every benchmark below ran in strict cold-start (`--no-memory`) mode.

### 1. Official 100-Task `VeruSAGE-Bench` (`tasks-sampled-100`, Tier-0 Deterministic Prover Only, 0 LLM Tokens)
Report: [`benchmarks/results/verusage-100-v2-tier0-clean.md`](benchmarks/results/verusage-100-v2-tier0-clean.md)
- **Result:** **7 / 100 (7.0%) VERIFIED at \$0.0000 and 0 LLM tokens** in **136.0s** (`1.36s/task` across all 100 tasks):
  - **6 unseen 0-token Tier-0 wins** spanning 4 real systems (`IronKV`, `Mimalloc`, `Atmosphere OS`) across 5 distinct deterministic tactics:
    - `OS__process_manager__container_tree__new_container_preserve_tree_inv_2.rs` (`tier0-vstd-full-groups`, **9 fns verified**, 2.1s)
    - `MA__layout__segment_start_mult8.rs` (`tier0-compute`, **8 fns verified**, 1.2s)
    - `MA__commit_mask__lemma_is_bit_set.rs` (`tier0-bit-vector`, **7 fns verified**, 1.6s)
    - `MA__bin_sizes__lemma_div_is_ordered.rs` (`tier0-nonlinear-arith`, 2 fns, 1.1s)
    - `MA__layout__two_mul_with_bit1.rs` (`tier0-nonlinear-arith`, 2 fns, 1.3s)
    - `IR__seq_is_unique__singleton_seq_to_set_is_singleton_set.rs` (`tier0-std-broadcast-ext-eq`, 1 fn, 1.1s)
  - `+ 1` baseline-verified task (`AL__a_submap_of_a_finite_map_is_finite.rs`).
- **Context vs. 2026 Leaderboard:** SOTA frontier-API agents (VeruSAGE Opus 4.5: 93.9% at \$13.65/task; Sonnet 4.5: 80.9% at \$5.61/task; AutoVerus o4-mini: 19.8% at \$0.74/task) spend \$0.52–\$13.65 per task. Kernalith V2.0 solves 7% of the benchmark at **\$0.0000 / 0 tokens** in `<2s` BEFORE paying a single cent to frontier APIs.

### 2. Local 7B Cold-Start Ceiling (`qwen2.5-coder:7b` Only, Zero Leakage, \$0.00)
- **Compact `VeruSAGE-Bench` (`--no-memory`, 13 completed tasks):** **4 / 13 (30.8%)** verified via Tier-0 + baseline; local 7B added **0** marginal solves on multi-step inductive Verus proofs (blocked cleanly by `KRN-104` / Z3 errors).
- **Zero-Leakage Kani `examples/std_contracts` (`rag.rs` purged, 4 tasks):** **0 / 4** solved autonomously by local 7B alone (`ring_advance` reached 13 checks / 2 covers with 1 unreachable cover caught; `align_up_pow2` reached 20 checks; `div_nonzero_unchecked`/`checked_split_slice` timed out at 20s and were cleanly terminated via process-group isolation).
- **Engineering Takeaway:** Pure local 7B models are great for fast syntax triage, while production autonomous synthesis pairs Kernalith's **0-token Tier-0 + `VstdIndex` + Adversarial Gate + Process-Group Isolation** with frontier-model escalation (`KERNALITH_API_URL` / `KERNALITH_API_MODEL` / `KERNALITH_API_KEY`).

---

## CI/CD & MCP Integration

- **Actions-Free Local & Colab CI:** Run `bash scripts/ci-local.sh` locally or inside [`notebooks/kernalith_v2_colab.ipynb`](notebooks/kernalith_v2_colab.ipynb) (Linux x86_64). Set `GITHUB_STATUS_TOKEN` (fine-grained PAT with `statuses:write`) to post a commit status check directly to GitHub without GitHub Actions.
- **GitHub Actions Proof Gate (Manual):** [`.github/workflows/kernalith-proof-gate.yml`](.github/workflows/kernalith-proof-gate.yml) uses `workflow_dispatch` and calls `bash scripts/ci-local.sh`.
- **AI Coding Agent MCP Config** (Claude Code / Cursor / Antigravity):

```json
{
  "mcpServers": {
    "kernalith": {
      "command": "kernalith",
      "args": ["mcp"]
    }
  }
}
```

---

## Workspace Architecture

| Path | Role |
|---|---|
| `crates/kernalith-ast` | `syn` + `verus_syn` AST engines, 2026 nightly normalizer, Rust/Verus/workspace slicers, PageRank RepoMap, Adversarial Gate (`KRN-001`..`KRN-016`, `KRN-101`..`KRN-108`, `KRN-201`..`KRN-210`) & VeriFast directory pinning |
| `crates/kernalith-mutate` | Unified AST mutator (arithmetic, bitwise, `checked_*`, `unsafe` raw-ptr OOB, Verus `exec fn`) for parallel Anti-Vacuous Mutation Kill |
| `crates/kernalith-verifier` | SHA-256 cache + `Kani`, `verify-std`, `Verus`, `VeriFast`, `refinement-checker`, `ESBMC`, `KMIR`, `Flux`, `Creusot`, `RAPx`, `Aeneas/Charon`, `Hax`, `Miri`, `security-audit`, and 35-repo GitHub ecosystem catalog |
| `crates/kernalith-search` | Tier-0 parallel auto-prover, unified 1,744-lemma `vstd` + VeriFast `.rsspec` BM25 index, persistent Best-First tree, Compositional Crossover, 6-backend repair advisor, anti-leakage memory |
| `crates/kernalith-cli` | 28-command CLI, Ed25519 + in-toto v1 DSSE `certify`/`verify-cert`, 17-tool JSON-RPC 2.0 MCP server, red-team & cryptographic integration tests |
| `data/` | Official zero-leakage Verus `vstd` (`data/verus-vstd/`) and VeriFast RustBelt `.rsspec` prelude (`data/verifast-rsspec/`) |
| `bounties/` | Machine-verified, mutation-killed, Ed25519-certified `verify-rust-std` bounty packs (`#30`, `#8`, `#10`) |
| `examples/` | `ring_buffer` (valid vs. AI-slop), `std_contracts`, `verus_allocator` |
| `benchmarks/results/` | Zero-leakage V2.0 VeruSAGE-Bench & Kani scoreboards |
| `scripts/demo.sh` | Executable 8-stage end-to-end verification, mutation-kill & Ed25519 certification demo |
| `docs/` | Strategic thesis (`01`), live 2026-12-08 `verify-rust-std` playbook (`02`), SF launch & grant kit (`03`), handoff guide (`04`) |
