---
name: kani-verify-std
description: >-
  Author and audit non-vacuous AWS Kani CBMC proof harnesses and `verify-rust-std` safety
  contracts (`#[safety::requires]`, `#[kani::proof_for_contract]`). Use when proving Rust
  code or standard library unsafe functions with Kani.
---

# Kani CBMC and `verify-rust-std` Proof Workflow

Distilled from `model-checking/kani`, `model-checking/verify-rust-std`, and Kernalith V3.0 Adversarial Gate (`KRN-001`..`KRN-013`).

## Anti-Vacuity Gate Checklist (`KRN-001`..`KRN-013`)

Every `#[kani::proof]` or `#[kani::proof_for_contract(...)]` harness must pass `kernalith gate`:
- Never use `kani::assume(false)` (`KRN-002`), `std::process::exit`, `unreachable_unchecked`, or infinite loops without breaks (`KRN-012`).
- Every harness containing `kani::assume(...)` must include post-dominating `kani::cover!(...)` probes placed AFTER all `kani::assume(...)` calls and the target function call (`KRN-005`, `KRN-008`).
- Never use early `if !cond { return; }` guards to silently discard inputs without post-guard `kani::cover!` (`KRN-009`).
- Never use trivial `#[kani::unwind(0)]` or `#[kani::unwind(1)]` (`KRN-010`), or unverified `#[kani::stub(...)]` (`KRN-011`, use `#[kani::stub_verified(...)]` only).
- Never use empty `#[kani::should_panic]` harnesses (`KRN-013`).

## CBMC Tractability Patterns

1. **Avoid unbounded 64-bit `/` and `%` in assertions**:
   Express power-of-two divisibility as `(val & (pow2 - 1)) == 0`, use checked arithmetic (`checked_add`, `checked_mul`), or bound symbolic inputs when verifying helper properties.
2. **Symbolic slices and raw pointers**:
   Slices `&[T]` do not implement `kani::Arbitrary`. Back them with a fixed-size array (`let buf: [u8; 8] = kani::any(); let len: usize = kani::any(); kani::assume(len <= buf.len());`) or `kani::PointerGenerator`, and cover both `len == 0` and `len == buf.len()`.
3. **Rust standard library (`verify-rust-std`)**:
   Run with official contract flags via `kernalith verify-std --std-path path/to/library --harness <name>`.
4. **Anti-Vacuous Mutation Kill Audit**:
   Run `kernalith mutate file.rs --fn target_fn --manifest-path Cargo.toml --harness <name>` to prove injected bugs are actually killed by the harness.
