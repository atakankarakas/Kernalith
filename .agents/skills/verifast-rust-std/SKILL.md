---
name: verifast-rust-std
description: >-
  Write, audit, and debug VeriFast for Rust separation-logic proofs and `verify-rust-std`
  standard library verification PRs with MIR `refinement-checker` compliance. Use when editing
  VeriFast `//@` or `/*@ ... @*/` annotations, predicates, lemmas, or `verify-rust-std` targets.
---

# VeriFast for Rust and `verify-rust-std` Proof Workflow

Distilled from `verifast/verifast`, `verifast/rust-unsafe-tutorial`, `model-checking/verify-rust-std`, and Kernalith V3.0 VeriFast Gate (`KRN-201`..`KRN-206`).

## Zero-Cheat and Reviewer-Readiness Rules

1. **Run `kernalith gate` on every VeriFast file**:
   - Zero `assume(...)` (`KRN-201`), zero `admit` (`KRN-202`), zero vacuous `req false;` on non-diverging functions (`KRN-203`), zero unproven bodyless `lemma` axioms (`KRN-204`), and zero `#[verifast::trusted]` bypasses (`KRN-206`).
   - Always include explicit `on_unwind_ens` clauses on `unsafe fn` contracts (`KRN-205`).
2. **Preserve `refinement-checker` MIR equivalence**:
   - Keep executable Rust control flow, branches, and expressions identical to `original/`.
   - Place all proof hints, ghost opens/closes, and arithmetic lemmas strictly inside `//@` or `/*@ ... @*/` annotations.
   - Never relax `refinement-checker` to hide executable edits; prove equivalence with `kernalith refinement-check`.
3. **Dual `debug-assertions` verification**:
   - Always verify under BOTH `-C debug-assertions=on` and `-C debug-assertions=off` (matching `verify-rust-std` CI workflows).
4. **Minimize tool/stdlib patches**:
   - Keep VeriFast or `std/lib.rsspec` patches minimal, scoped, and backed by negative soundness regression tests proving no unsoundness was introduced.

## Common VeriFast Separation-Logic Repair Patterns

Call `kernalith_diagnose_repair` (`backend: "verifast"`) on raw errors:
- **No matching heap chunk**: fold or unfold the required predicate (`open pred(...);`, `close pred(...);`, `open_points_to(p);`, `close_points_to(p);`) or merge fractional permissions (`merge_fractions`).
- **Borrow / lifetime mismatch**: `open_full_borrow(k, 'a, P);` before accessing borrowed ownership, restore with `close_full_borrow`, and end lifetimes in reverse nesting order with `end_lifetime('a)`.
- **Pointer offset overflow**: establish `0 <= count * size_of::<T>() <= isize::MAX` and allocation bounds before raw pointer `.add`/`.sub`/`.offset`.
- **Nested projection lexer conflict**: write `< <T as Trait>::Item>` with a space between angle brackets so VeriFast does not lex `<<` as shift-left.
- **Nonlinear integer arithmetic**: invoke VeriFast prelude arithmetic lemmas (`mul_mono_l`, `div_rem_nonneg`) via ghost calls inside `/*@ ... @*/`.
