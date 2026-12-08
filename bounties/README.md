# Kernalith V2.0 — Machine-Verified `verify-rust-std` Bounty Proof Packs

Every proof pack in this directory targets a **genuinely unaccepted** challenge in [`model-checking/verify-rust-std`](https://github.com/model-checking/verify-rust-std) (verified live against GitHub PRs and `Accepted Solution` labels on 2026-12-08).

All packs pass:
1. **Kernalith V2.0 Adversarial AST/CFG Gate** (`KRN-001`..`KRN-107`, 0 violations, post-dominating `kani::cover!` reachability probes, zero cheats).
2. **100% Machine-Checked Verification** (`Kani 0.68.0 / CBMC 6.11.0` and `Verus 0.2026.12.06 / Z3 5.5.0`).
3. **100% Parallel Anti-Vacuous Mutation Kill** (every injected AST bug — including `unsafe` raw-pointer OOB `.add(n)` -> `.add(n+1)` — caught and killed).
4. **Ed25519 Signed Proof-Carrying Certificates** (`kernalith.proof-certificate.v2`) binding `source_sha256`, `cargo_lock_sha256`, `git_commit`, toolchain versions, AST gate status, verification counts, and mutation kill scores.

---

## Proof Pack Summary

| Bounty Pack | Upstream Challenge | Bounty | Kani Harnesses | Verus Unbounded Proofs | Mutation Kill | Ed25519 Certificates |
|---|---|---:|---|---|---|---|
| [`challenge-30-int-log10/`](challenge-30-int-log10/) | **#30 (`#728`)** `core::num::imp::int_log10`, `ilog2`, `ilog10`, `NonZero` | TBD | **10 / 10 VERIFIED** (unbounded `u8..u128`, `usize`, `i8..i128`, `isize`) | N/A (Kani is already 100% unbounded!) | `3/3 (100%)` `u32_impl` (`4/4` `u8_impl`) | `proof.cert.json` (`VALID`) |
| [`challenge-08-smallsort/`](challenge-08-smallsort/) | **#8 (`#56`)** `core::slice::sort::shared::smallsort` | **\$10,000** | **8 / 8 VERIFIED** (incl. Knuth Zero-One Principle polymorphic proofs for `sort9_optimal` & `sort13_optimal`) | **3 / 3 VERIFIED** (`verus/insertion_sort_unbounded.rs`: arbitrary-length sortedness + `Multiset` permutation) | `4/4 (100%)` Kani (`unsafe-ptr` OOB killed!) + `4/4 (100%)` Verus | `kani.cert.json` + `verus.cert.json` (`VALID`) |
| [`challenge-10-string/`](challenge-10-string/) | **#10 (`#61`)** `alloc::string::String` memory & UTF-8 safety | **\$10,000** | **7 / 7 VERIFIED** (3,707 CBMC checks, 15/15 covers, RFC 3629 UTF-8 across `pop`, `remove`, `insert`, `insert_str`, `split_off`, `from_utf16le`, `into_boxed_str`) | **4 / 4 VERIFIED** (`verus/utf8_string_unbounded.rs`: arbitrary-length UTF-8 validity preservation for `insert_str`, `split_off`, `remove`, `replace_range`) | `4/4 (100%)` Kani (`insert_str`) | `kani.cert.json` + `verus.cert.json` (`VALID`) |

**Combined Total:** **25 / 25 Kani harnesses + 7 / 7 Verus unbounded proofs verified (0 failures), 100% mutation kill, 5 / 5 Ed25519 certificates `VALID`.**

---

## One-Command Local Verification

Run these commands from the repository root to independently re-verify every proof pack and cryptographic certificate:

```bash
# 1. Verify all 5 Ed25519 Proof-Carrying Certificates (instant cryptographic + SHA-256 source lock check)
kernalith verify-cert --cert bounties/challenge-30-int-log10/proof.cert.json
kernalith verify-cert --cert bounties/challenge-08-smallsort/kani.cert.json
kernalith verify-cert --cert bounties/challenge-08-smallsort/verus.cert.json
kernalith verify-cert --cert bounties/challenge-10-string/kani.cert.json
kernalith verify-cert --cert bounties/challenge-10-string/verus.cert.json

# 2. Re-run Kani formal verification across all 25 harnesses
cargo kani --manifest-path bounties/challenge-30-int-log10/Cargo.toml --output-format=terse --jobs 4
cargo kani --manifest-path bounties/challenge-08-smallsort/Cargo.toml --output-format=terse --jobs 4
cargo kani --manifest-path bounties/challenge-10-string/Cargo.toml --output-format=terse --jobs 4

# 3. Re-run Verus unbounded proofs across all 7 deductive proofs
verus bounties/challenge-08-smallsort/verus/insertion_sort_unbounded.rs
verus bounties/challenge-10-string/verus/utf8_string_unbounded.rs
```

---

## Upstream `model-checking/verify-rust-std` Submission Roadmap

To submit cleanly under your own GitHub account (`gh auth status`), execute in order:

1. **PR 0 — Zero-Risk Credibility PR (Anti-Vacuity Fixes Caught by Kernalith V2.0):**
   - Add post-dominating `kani::cover!` reachability probes to the 9 upstream harnesses flagged by `kernalith gate`:
     - `library/core/src/ptr/non_null.rs` (7 violations: `KRN-009` on `non_null_check_addr`, `non_null_check_align_offset`, `non_null_check_align_offset_negative`; `KRN-005` on `non_null_check_align_offset`, `non_null_check_slice_from_raw_parts`, `non_null_check_get_unchecked_mut`, `non_null_check_is_aligned_to`)
     - `library/core/src/slice/ascii.rs` (`KRN-005`: `check_is_ascii`)
     - `library/core/src/slice/memchr.rs` (`KRN-005`: `check_memchr_aligned_equiv_naive`)
   - Mirrors merged upstream PR `#831` (*"Fix vacuous `should_panic` harnesses for `Duration`"*).
2. **PR 1 — Challenge 30 (`#728`, Fastest Complete Win):**
   - Fork `model-checking/verify-rust-std`, sync `rust-toolchain.toml` (`nightly-2026-11-21`), and port the 10 unbounded Kani harnesses from `bounties/challenge-30-int-log10/src/lib.rs` into `library/core/src/num/int_log10.rs` and `library/core/src/num/uint_macros.rs` / `int_macros.rs` / `nonzero.rs`.
   - Verify with exact AWS CI flags via:
     ```bash
     kernalith verify-std --std-path <fork>/library --harness verify::check_u32_impl_exact
     ```
3. **PR 2 — Challenge 8 (`#56`, \$10,000 `SmallSort`):**
   - Port the 8 Kani harnesses (including Knuth's Zero-One Principle polymorphic proofs for `sort9_optimal` and `sort13_optimal`) into `library/core/src/slice/sort/shared/smallsort.rs`.
   - For the unbounded arbitrary-length requirement on `insertion_sort_shift_left`, either translate the verified loop invariants from `verus/insertion_sort_unbounded.rs` into approved VeriFast separation-logic annotations (`kernalith verify-verifast`) or submit alongside a Verus Tool Application PR.
4. **PR 3 — Challenge 10 (`#61`, \$10,000 `String`):**
   - Port the 7 Kani harnesses (`pop`, `remove`, `insert`, `insert_str`, `split_off`, `from_utf16le`, `into_boxed_str`) into `library/alloc/src/string.rs` and pair with VeriFast unbounded UTF-8 invariants translated directly from `verus/utf8_string_unbounded.rs` (resolving the unboundedness objection in competing PR `#558`).
