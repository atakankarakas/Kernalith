---
name: verus-proof-synthesis
description: >-
  Synthesize, debug, and repair Verus deductive formal proofs in Rust using AutoVerus and
  VeruSAGE error taxonomies, Tier-0 SMT tactics, vstd lemma search, and Zero-Cheat Gate checks.
  Use whenever writing or repairing `verus! { ... }` specifications, lemmas, or exec proofs.
---

# Verus Proof Synthesis and Repair Playbook

Distilled from `microsoft/verus-proof-synthesis` (AutoVerus + VeruSAGE, MIT), `verus-lang/verus` (MIT), and Kernalith V3.0 `kernalith-search`.

## Hard Soundness Rules (Enforced by `KRN-101`..`KRN-108`)

- Never add `admit()`, `assume(...)`, `axiom fn`, `assume_specification`, or `#[verifier::external_body]` to make a failing proof pass.
- Never weaken or edit `requires`, `ensures`, or `spec fn` bodies of the verification target.
- Avoid LLM-hallucinated Lean/Dafny syntax (`KRN-108`):
  - No `fix x;` or `intro x;` (variables in `assert forall |x| ... by { ... }` are already in scope).
  - No `choose x: T ensuring ...`; use `let x = choose|x: T| cond;`.
  - No `reveal opaque spec fn foo;`; use `reveal(foo);` or `reveal_with_fuel(foo, 3);`.
  - Use commas (not semicolons) between `requires`, `ensures`, and `decreases` clauses.

## Ordered Proof Tactic Ladder (Cheap to Deep)

1. **Isolated SMT theories**:
   - Nonlinear integer math: `assert(P) by (nonlinear_arith) requires H1, H2;` (note: starts from an empty context except `requires`).
   - Modular/polynomial integer math: `assert(P) by (integer_ring);`.
   - Fixed-width bitwise/shift ops: `assert(P) by (bit_vector) requires bounds;`.
   - Bounded concrete evaluation: `assert(P) by (compute);`.
2. **Collection extensionality**:
   - `Set`: `assert forall |a: A| lhs.contains(a) <==> rhs.contains(a) by { ... }; assert(lhs =~= rhs);`
   - `Seq`: prove `lhs.len() == rhs.len()` and pointwise `lhs[i] == rhs[i]`, then `assert(lhs =~= rhs);`
   - `Map`: prove `lhs.dom() =~= rhs.dom()` and pointwise `lhs[k] == rhs[k]`, then `assert(lhs =~= rhs);`
3. **Scoped broadcast and unfolding**:
   - Query `kernalith_search_vstd` for exact `vstd` lemma paths before inventing helper lemmas.
   - Reveal opaque specs with `reveal(fn_name);` or recursive specs with `reveal_with_fuel(rec_fn, 3);`.
4. **Structural induction**:
   - On `nat`: recurse on `n - 1` with `decreases n`.
   - On `Seq`: base `s.len() == 0`, step `lemma(s.drop_last()); assert(s =~= s.drop_last().push(s.last()));`.
   - On finite `Set`: base `s.is_empty()`, step `let a = s.choose(); lemma(s.remove(a));`.

## AutoVerus / VeruSAGE Error Repair Routing

When Verus fails, call `kernalith_diagnose_repair` (`backend: "verus"`) and apply targeted fixes:
- `InvFailFront` vs `InvFailEnd`: check pre-loop base facts separately from body preservation and frame invariants.
- `PreCondFailVecLen`: add `0 <= i < v.len()` and `v.len() == old(v).len()` loop invariants.
- `RustAssert`: replace Rust `assert!(...)` with Verus `assert(...)`.
- `ExecinGhost`: replace `exec` calls inside ghost code with `@` views or `spec fn`s.
- `TriggerInference`: annotate the primary quantifier term with `#[trigger]`.
- `Z3 rlimit/timeout`: split into scoped `assert(subgoal) by { ... }` blocks and remove broad `broadcast use` imports.
- Stale speculative assertions: prune failing ghost `assert`/`invariant` lines (Houdini discipline) without touching specs.
