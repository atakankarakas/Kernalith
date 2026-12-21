# Rust Formal Verification GitHub Ecosystem & `verify-rust-std` Strategy (2026-12-21)

Live survey conducted on **2026-12-21** against `model-checking/verify-rust-std` and GitHub's Rust formal verification ecosystem (65+ active repositories audited; 35 integrated/cataloged inside `kernalith ecosystem`).

## 1. Live `model-checking/verify-rust-std` Open Challenge Audit

### Your Active PRs

| PR | Target | Reward | Status & CI (2026-12-21) | Primary Rivals |
|---|---|---:|---|---|
| `#836` | Ch18 (`core::slice::iter`) | \$10,000 | `MERGEABLE`, `REVIEW_REQUIRED`, 21/21 pass (0 fail), 29/29 negative | `#845` (`tonygair`, partial 70/84 VeriFast); `#744` (`v3risec`, CI `partition 3` FAILED); `#651` (`MavenRain`, bounded Kani, `CHANGES_REQUESTED`) |
| `#837` | Ch16 (`core::iter::adapters`) | \$10,000 | `MERGEABLE`, `REVIEW_REQUIRED`, 21/21 pass (0 fail), 36/36 negative | `#632` (`v3risec`, 24/25 Kani + 1 VeriFast, 21/21 pass, `CHANGES_REQUESTED`); `#549` (`kasimte`, Kani, still blocked on `kani#4993`); `#807` (`EmreKaplaner`, Kani-only 24/25); `#602` (`MavenRain`, `CONFLICTING`) |
| `#842` | Ch4 (`alloc::collections::btree::node`) | \$10,000 | `MERGEABLE`, `REVIEW_REQUIRED`, 21/21 pass (0 fail), 26/26 negative | `#684` (`v3risec`, also patched VeriFast with 2 translator `#assume(false)`, 21/21 pass, `CHANGES_REQUESTED`); `#844` (`tonygair`, partial 24/34); `#838` (`ZakirG`, Kani) |
| `#840` | Ch17 (`core::slice` + `rotate.rs`) | \$10,000 | `MERGEABLE`, `REVIEW_REQUIRED`, 21/21 pass (0 fail, synced post-`#797`), 44/44 negative | `#742` (`paulocsanz`, `Accepted Solution`, `CHANGES_REQUESTED`, `CONFLICTING`, only 17/37 real bodies); `#839` (`ZakirG`, Kani) |
| `#833` | Anti-vacuity `kani::cover!` probes | Maintenance | `MERGEABLE`, `APPROVED` (`feliperodri`), awaiting 2nd approval | None (do not push commits) |

### Full Open Challenge Scan (Remaining Open Targets)

| Challenge | Reward | Live Leader / Status | Stock-Tool Hedge Opportunity? |
|---|---:|---|---|
| **Ch26 (`alloc::rc`: `Rc`, `Weak`, `UniqueRc`)** | **\$10,000** | **`#582` (`v3risec`) is ALREADY `APPROVED` by `feliperodri` (2026-11-02) + labeled `Accepted Solution` + `MERGEABLE`** (waiting on `#733` ruling); `#868` (`svenco31415`) opened Dec 21; `#661` (`kasimte`, `CONFLICTING`). | **Do NOT target.** Already `APPROVED` + `Accepted Solution` (`#582`). |
| **Ch2 (`core::intrinsics`)** | \$10,000 | `#649` already merged; `feliperodri` finishing `#775` (`-Z uninit-checks`) and `#777` (`-Z valid-value-checks`). | Closed in practice. |
| **Ch29 (`alloc::boxed`)** | \$15,000 | `#669` (`kasimte`) already reviewed by `feliperodri` as strong (`9/9` unsafe, `46/46` safe) after `kani#4778` landed; currently `CONFLICTING`. | Low margin unless `#669` is abandoned. |
| **Ch10 (`alloc::string::String`)** | \$10,000 | `#725` (`v3risec`) reworked Nov 26 using stock VeriFast 26.10 + Kani (21/21 pass); `#702` (`Talha-Dmr`, patched Kani). | Crowded with a passing stock VeriFast PR (`#725`). |
| **Ch8 (`smallsort`)** | \$10,000 | `#762` (`haoran-ding`, stock VeriFast 26.10, 21/21 pass), `#846` (`tonygair`), `#752` (`Tiramisu-Cake`). | Crowded (`#762` already stock VeriFast green). |
| **Ch13 (`CStr`)** | \$10,000 | `#829` (`YuguangTong`, stock VeriFast 26.10, 21/21 pass), `#798` (`larkindaniel`). | Crowded (`#829` already stock VeriFast green). |
| **Ch27 (`alloc::sync::Arc`)** | \$10,000 | `#817` (`YuguangTong`, stock VeriFast 26.10 + Kani for `dyn Any`, 21/21 pass), `#869` (`svenco31415`). | Crowded (`#817` already stock VeriFast green). |
| **Ch20, Ch25, Ch30, Ch31** | Various | Already `Accepted Solution` or `APPROVED` (`#740`, `#681`, `#749`, `#758`). | Closed in practice. |
| **Ch7, Ch21, Ch22, Ch23, Ch24, Ch28** | \$5k-\$25k | Multiple active green VeriFast/Verus/Flux PRs (`#825`, `#843`, `#849`, `#804`, `#851`, `#850`). | Highly contested. |

### Maintainer Acceptance Rubric Extracted from Live Reviews

From `feliperodri` and `patricklam` reviews on `#668`, `#669`, `#681`, `#684`, `#725`, `#740`, `#742`, `#749`, `#758`:
1. Unbounded and generic-`T` requirements are strictly enforced when stated in the challenge spec (bounded `#[kani::unwind]` or monomorphized harnesses alone are rejected on Ch4, Ch10, Ch16, Ch17, Ch18).
2. Zero production body changes and zero `#[cfg(not(kani))]` / `#[cfg(kani)]` body swaps (`KRN-014`).
3. Zero decorative/orphaned contracts: every contracted function needs a matching `#[kani::proof_for_contract(...)]` (`KRN-015`), and no vacuous `requires(false)` or `loop_invariant(true)` (`KRN-016`).
4. Local mutation testing is run manually by reviewers on candidate proofs (catching weak assertions and `should_panic` masks).
5. On `#740`, `feliperodri` gave `Accepted Solution` while holding approval until upstream tool PRs (`kani#4947`, `kani#5071`) merge. The ruling on `#280` (source-built patched VeriFast) plus `#733` (immutable bytes) and `#734` (generic `T`) remains pending.

---

## 2. GitHub Rust Formal Verification Ecosystem Integrated into Kernalith V3.1

All 35 curated repositories are queryable live via `kernalith ecosystem` and MCP `kernalith_ecosystem`.

### Core `verify-rust-std` CI Backends (6/6 Integrated)

| Tool | GitHub Repository | Stars (2026-12-21) | Kernalith V3.1 Integration |
|---|---|---:|---|
| **Kani** | `model-checking/kani` | 3,954 | `verify`, `verify-std` (`--no-assert-contracts --object-bits 12`, `--uninit-checks`, `--valid-value-checks`), `mutate`, `prove`, `certify`, `diagnose`, `KRN-001`..`016` |
| **VeriFast** | `verifast/verifast` | 545 | `verify-verifast` (Zero-Cheat Gate + CLI cheat-flag blocker), `refinement-check`, `gate <DIR>` SHA-256 pinning (`KRN-201`..`210`), **670 official `.rsspec` lemmas bundled in `data/verifast-rsspec/`** |
| **ESBMC** | `esbmc/esbmc` | 565 | `verify-esbmc` (direct CBMC GOTO binary checking matching `scripts/run-esbmc.sh`), `diagnose --backend esbmc`, MCP `kernalith_verify_esbmc` |
| **Flux** | `flux-rs/flux` (+ `ucsd-progsys/liquid-fixpoint`) | 957 | `verify-flux`, `diagnose --backend flux`, MCP `kernalith_verify_flux` |
| **KMIR** | `runtimeverification/mir-semantics` | 59 | `verify-kmir` (native or Docker `runtimeverificationinc/kmir`), `diagnose --backend kmir`, MCP `kernalith_verify_kmir` |
| **RAPx** | `safer-rust/RAPx` | 240 | `verify-rapx` (aligned with `rapx.yml`: rejects `result: UNSOUND` even on exit 0) |

### Deductive Verifiers, MIR Extractors & Proof Assistants

| Tool | GitHub Repository | Stars | Kernalith V3.1 Integration |
|---|---|---:|---|
| **Verus** | `verus-lang/verus` (+ `verus-spec-check`, `verusfmt`, `verus-analyzer`) | 4,428 | `verify-verus`, `prove-verus`, `bench-verus`, `mutate --verus`, `certify`, `verus_syn` gate (`KRN-101`..`108`), **1,074 official `vstd` lemmas indexed** |
| **Creusot** | `creusot-rs/creusot` | 2,032 | `verify-creusot` |
| **Aeneas + Charon** | `AeneasVerif/aeneas` (1,549) + `AeneasVerif/charon` (562) | 2,111 | `verify-aeneas` (LLBC extraction + Lean 4/Coq/F*/HOL4 translation) |
| **Hax** | `pereq-dev/hax` | 533 | `verify-hax` (`cargo hax into lean|fstar|coq|proverif`) |
| **Prusti / Rocq-of-Rust / RefinedRust** | `prusti/prusti` (1,859), `formal-land/rocq-of-rust` (1,220), `YuriyKrasilnikov/refinedrust-dev` | 3,081 | Tracked in `kernalith ecosystem` + `doctor` probes |
| **Solvers** | `Z3Prover/z3` (13,164), `cvc5/cvc5` (1,424), `diffblue/cbmc` (1,214) | 15,802 | `doctor` + Verus Z3 QI profiling |

### UB Oracles, Static Analysis, Proof Synthesis & Supply Chain

- **UB & Safety Tagging:** `rust-lang/miri` (6,842, `verify` pre-filter), `RalfJung/cargo-careful` (510, `security-audit`/`doctor`), `BurtonQin/lockbud` (598, `doctor`), `safer-rust/safety-tags` (RFC 3842 `#[safety::requires]` recognized in `KRN-015`/`KRN-016`), `minirust/minirust` (1,030).
- **LLM Proof Synthesis & Benchmarks:** `microsoft/verus-proof-synthesis` (AutoVerus 18-class taxonomy + Houdini pruner integrated in `repair.rs`), `daphne-zhukeyu/verusage-hands-off` (VeruSAGE tactics + `KRN-108` syntax pre-check), `cmu-l3/alphaverus` (persistent Best-First tree search + crossover), `Beneficial-AI-Foundation/vericoding`.
- **Mutation, Fuzzing & Supply Chain:** `sourcefrog/cargo-mutants` (1,451), `camshaft/bolero` (274), `rustsec/rustsec` (`cargo-audit`, 2,019), `EmbarkStudios/cargo-deny` (2,539), `geiger-rs/cargo-geiger` (1,673), `mozilla/cargo-vet` (1,025), `obi1kenobi/cargo-semver-checks` (1,716), `keiichiw/proofs-rs`.
