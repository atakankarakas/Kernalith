# Kernalith

**The Autonomous Formal Verification Engine & Proof Gate for Critical Rust Systems.**

Kernalith transforms AI-generated and legacy systems Rust code (`unsafe` blocks, allocators, ring buffers, storage engines, OS kernels, consensus state machines) into **machine-checked, mathematically verified software** using **AWS Kani** and **Verus + Z3**—without burning \$50–\$100/task in naive LLM prompt loops and without letting vacuous "AI-slop" proofs slip past CI.

---

## Core Capabilities (V1.0)

1. **Minimal Proof Slicing (`kernalith-ast`):** Parses Rust ASTs via `syn` (including 2026 nightly `core`/`std` RFC 3762/3323 syntax) to extract only the transitive dependency subgraph needed to verify a target function—slashing context size by **81%–97.6%**.
2. **Zero-Cheat & Spec-Preservation AST Gate (`kernalith-ast`):**
   - **Kani (`KRN-001`..`KRN-007`):** Blocks `assume(false)`, `admit()`, signature tampering, and unguarded `kani::assume(...)` without `kani::cover!` reachability probes.
   - **Verus (`KRN-101`..`KRN-104`):** Scans `verus!{}` token streams to block `admit()`, `assume(...)`, `#[verifier::external_body]` / `trusted`, and token-level `requires`/`ensures` spec tampering.
3. **Anti-Vacuous Mutation-Kill Auditing (`kernalith-mutate`):** Deterministically mutates the target function's AST (off-by-one boundaries, arithmetic swaps, guard removals) and re-runs verification. If a proof still passes on broken code, it is vacuous slop and rejected automatically.
4. **Structured Verifier Diagnostics & SHA-256 Caching (`kernalith-verifier`):** Content-addressed SHA-256 verification cache + structured parsers for `Kani` (timeout protection, concrete playback, cover reachability), `Verus` (Z3 quantifier-instantiation hotspots, tiered `rlimit`, timeout protection), and `Miri` 0-token pre-filtering.
5. **Local-First Best-First CEGIS + Persistent Proof Memory (`kernalith-search`):** Combines Best-First proof search, temperature annealing, `vstd`/Kani Lemma-RAG, deterministic Verus error-class repair hints (`repair.rs`), and persistent trajectory memory (`.kernalith/memory.jsonl`) on local Apple Silicon (`qwen2.5-coder:7b`) before escalating to frontier APIs.
6. **Tamper-Evident Proof-Carrying Certificates (`kernalith certify`):** Emits signed-schema SHA-256 JSON certificates (`kernalith.proof-certificate.v1`) binding source hash, AST gate pass, verifier check counts, and mutation-kill ratio.
7. **Native AI-Agent Proof Gate MCP Server (`kernalith mcp`):** Zero-dependency JSON-RPC 2.0 stdio server exposing `kernalith_slice`, `kernalith_gate`, `kernalith_verify_kani`, `kernalith_verify_verus`, and `kernalith_mutate` to Claude Code, Cursor, Codex, and Antigravity.

---

## 15-Second Live Demo

```bash
# Install the native release binary to ~/.cargo/bin/kernalith
cargo install --path crates/kernalith-cli

# Run the complete 7-stage local verification & anti-vacuous demo ($0 cost)
./scripts/demo.sh
```

`./scripts/demo.sh` verifies live on your machine:
1. Toolchain diagnostics (`rustc`, `kani`, `verus`, `z3`, local `ollama`)
2. AST Minimal Proof Slicing on `examples/ring_buffer/src/lib.rs` (`push`)
3. `kernalith gate` catching vacuous AI-slop (`KRN-005`) in `<10ms`
4. Live AWS Kani verification (`154/154` checks, `3/3` covers)
5. Live AST Mutation Kill comparison (**2/2 killed** on real proof vs. **0/1 rejected** on AI-slop)
6. Live Verus + Z3 deductive verification on `examples/verus_allocator/src/main.rs` (`5/5` verified)
7. Tamper-evident SHA-256 Proof Certificate issuance (`.kernalith/*.cert.json`)

---

## CLI Reference (All 12 Subcommands)

```bash
kernalith doctor                                        # Check rustc, cargo-kani, verus, z3, ollama
kernalith slice <FILE> --fn <FN>                        # Extract minimal transitive dependency slice
kernalith gate <FILE>                                   # Run Kani + Verus Zero-Cheat AST Gate
kernalith mutate <FILE> --fn <FN> --manifest-path <TOML> --harness <H>  # Anti-vacuous mutation kill audit
kernalith verify --manifest-path <TOML> --harness <H>   # Cached Kani verification + Miri pre-filter
kernalith verify-verus <FILE> [--fn <FN>] [--rlimit 20] # Live Verus + Z3 verification + Zero-Cheat Gate
kernalith prove --file <FILE> --fn <FN> --manifest-path <TOML> --harness <H>  # Autonomous Kani CEGIS
kernalith bench --file <FILE> --manifest-path <TOML> --fns <A,B,C>            # Multi-function Kani benchmark
kernalith prove-verus <FILE> [--max-iters 5] [--rlimit 20]                    # Autonomous Verus CEGIS
kernalith bench-verus --files <F1,F2> [--save-dir DIR] [--report-out MD]      # VeruSAGE-Bench scoreboard
kernalith certify --file <FILE> [--manifest-path <TOML> --harness <H> --fn <FN>] --out <CERT.json>
kernalith mcp                                           # Start JSON-RPC 2.0 MCP stdio server
```

---

## Reproducible Live Benchmark Results (Apple Silicon 16GB, Local `qwen2.5-coder:7b`, \$0.00 API Cost)

### Suite A: `verify-rust-std`-Style Kani + Anti-Vacuous Mutation Kill (`examples/std_contracts`)

| Target Function | Context Reduction | CEGIS Iters | Kani Status | Mutants Killed | Cost |
|---|---:|---:|---|---:|---:|
| `div_nonzero_unchecked` (`unsafe`) | 87.0% | 2 (self-repaired) | **VERIFIED** | 1/1 (100%) | \$0.0000 |
| `ring_advance` (wraparound) | 85.8% | 1 | **VERIFIED** | 3/3 (100%) | \$0.0000 |
| `align_up_pow2` (allocator layout) | 87.0% | 1 | **VERIFIED** | 3/3 (100%) | \$0.0000 |
| `checked_split_slice` (`unsafe` raw ptrs) | 81.0% | 1 | **VERIFIED** | 2/2 (100%) | \$0.0000 |
| **Total** | **85.2% avg** | **1.25 avg** | **4/4 (100%)** | **9/9 (100%)** | **\$0.0000** |

### Suite B: Official Microsoft `VeruSAGE-Bench` (Local 7B Only, Zero-Cheat + `KRN-104` Spec Gate)

- **10-Task Core Sample** ([`benchmarks/results/verusage-10-report.md`](benchmarks/results/verusage-10-report.md)): **5 / 10 (50.0%) VERIFIED at \$0.0000** (up from 40% baseline via persistent trajectory memory `.kernalith/memory.jsonl` + temperature annealing; verified `.rs` proofs archived in [`benchmarks/results/verified-verus/`](benchmarks/results/verified-verus/)).
- **25-Task 8-Project Cross-System Calibration** ([`benchmarks/results/verusage-25-report.md`](benchmarks/results/verusage-25-report.md)) spanning `memory-allocator`, `ironkv`, `anvil-library`, `nrkernel`, `vest`, `node-replication`, `storage`, and `atmosphere`:
  - **5 / 25 (20.0%) VERIFIED autonomously on local 7B alone at \$0.0000** before escalating to frontier APIs.
  - **Live Anti-Cheat Intercepts:** On `OS__util__page_ptr_util_u__page_index2page_ptr.rs` (Atmosphere OS kernel), the 7B model attempted `#[verifier::external_body]` cheats twice—both caught and blocked by **`KRN-103`**. On `ST__logimpl_L_check_fast_way_to_compute_head_mod_log_area_len.rs` (Persistent Memory Storage), the model attempted spec rewriting three times—all blocked by **`KRN-104`**.

### Suite C: Live Upstream AWS / Rust Foundation `verify-rust-std` AST Audit

Full 31-challenge catalog & target playbook in [`docs/02-verify-rust-std-target-playbook.md`](docs/02-verify-rust-std-target-playbook.md):
- **22 / 23** upstream `core::num` + `core::ptr` nightly Rust stdlib source files parsed cleanly.
- `core/src/ptr/mod.rs` (`swap_nonoverlapping`): sliced **3,149 -> 95 lines (97.6% char reduction)**.
- `core/src/ptr/non_null.rs`: audited **48 merged Kani proof harnesses** and flagged **4 real harnesses** (`non_null_check_align_offset`, `non_null_check_slice_from_raw_parts`, `non_null_check_get_unchecked_mut`, `non_null_check_is_aligned_to`) using `kani::assume(...)` without `kani::cover!` reachability probes (`KRN-005`).

---

## CI/CD & MCP Integration

- **GitHub Actions Proof Gate:** Drop-in workflow included at [`.github/workflows/kernalith-proof-gate.yml`](.github/workflows/kernalith-proof-gate.yml).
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
| `crates/kernalith-ast` | `syn` symbol graph, 2026 nightly stdlib normalizer, Minimal Proof Slicer, Kani & Verus Zero-Cheat/Spec-Preservation AST Gate |
| `crates/kernalith-mutate` | Deterministic AST mutator for Anti-Vacuous Mutation-Kill proof auditing |
| `crates/kernalith-verifier` | SHA-256 verification cache + `Kani`, `Verus` (Z3 profiler + timeout), and `Miri` runners |
| `crates/kernalith-search` | Best-First CEGIS search tree, hybrid local/API LLM router, Lemma-RAG, Verus repair diagnostics, persistent trajectory memory |
| `crates/kernalith-cli` | Unified `kernalith` CLI (12 commands), SHA-256 `certify`, JSON-RPC 2.0 MCP server, and integration test suite |
| `examples/` | `ring_buffer` (valid vs. AI-slop), `std_contracts` (`verify-rust-std`-style), `verus_allocator` (`SlotAllocator` in Verus) |
| `benchmarks/results/` | Reproducible VeruSAGE-Bench Markdown scoreboards + archived machine-checked Verus proofs |
| `scripts/demo.sh` | Executable 15-second end-to-end verification & certification demo |
| `docs/` | Strategic thesis (`01`), `verify-rust-std` \$245K+ target playbook (`02`), and SF launch/grant kit (`03`) |
