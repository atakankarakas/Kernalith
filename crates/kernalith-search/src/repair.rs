/// Deterministic, error-class-driven Verus repair advice.
/// Combines Microsoft Research AutoVerus (`veval.py` 18-class taxonomy) and VeruSAGE
/// repair actions (`verusage/agents/`) into concrete, actionable repair directives.
pub fn diagnose_verus_repair_hints(diagnostic: &str) -> Vec<&'static str> {
    let lower = diagnostic.to_lowercase();
    let mut hints = Vec::new();

    if lower.contains("no method named `spec_index`") && lower.contains("set<") {
        hints.push(
            "SET INDEXING ERROR: `Set<A>` is NOT indexable with `s[i]`. Use `s.contains(a)` and `choose |a: A| s.contains(a) && f(a) == b` for `Set::map`, then prove `assert(lhs =~= rhs)`.",
        );
    }
    if lower.contains("no method named `spec_sub`") && lower.contains("seq<") {
        hints.push(
            "SEQ SUBTRACTION ERROR: `Seq<A>` has no `-` operator. Use `s.subrange(start, end)` or index into `(prefix + s)[prefix.len() + i]`.",
        );
    }
    if lower.contains("invariant not satisfied before loop") {
        hints.push(
            "LOOP INVARIANT ENTRY (InvFailFront): The loop invariant does not hold at loop entry. Weaken the invariant to match initial variable values, guard index invariants with `0 <= i <= n`, or add a pre-loop `assert(...)` establishing base facts.",
        );
    }
    if lower.contains("invariant not satisfied at end of loop body") {
        hints.push(
            "LOOP INVARIANT PRESERVATION (InvFailEnd): The loop invariant fails after one iteration. Add a missing frame invariant for unchanged variables, carry previous bounds (`old(v).len()`), or insert intermediate `assert(...)` inside the loop body bridging iteration `i` to `i + 1`.",
        );
    }
    if lower.contains("decreases not satisfied at end of loop")
        || lower.contains("decreases not satisfied at continue")
    {
        hints.push(
            "TERMINATION DECREASES FAILURE (DecFail): The `decreases` measure did not strictly decrease on every loop path/continue. Ensure the loop counter progresses before `continue` and use a bounded non-negative measure such as `decreases n - i`.",
        );
    }
    if lower.contains("loop must have a decreases clause")
        || (lower.contains("decreases") && lower.contains("missing"))
    {
        hints.push(
            "MISSING LOOP DECREASES (LoopNoDec): Add an explicit `decreases` clause (e.g. `decreases len - i`) to prove loop termination.",
        );
    }
    if lower.contains("possible arithmetic underflow/overflow") {
        hints.push(
            "ARITHMETIC OVERFLOW/UNDERFLOW (ArithmeticFlow): Bound integer variables in `requires` or loop `invariant` (e.g. `0 <= i <= n`, `sum <= i * MAX`), or perform ghost reasoning in unbounded `int` before casting.",
        );
    }
    if lower.contains("precondition not satisfied")
        && (lower.contains("vec.view().len()") || lower.contains("i <") || lower.contains("index"))
    {
        hints.push(
            "VEC/SLICE BOUNDS PRECONDITION (PreCondFailVecLen): Add `0 <= i < v.len()` (and `v.len() == old(v).len()` if unchanged) as explicit loop invariants so Z3 knows indexing is in bounds.",
        );
    } else if lower.contains("precondition not satisfied") {
        hints.push(
            "PRECONDITION NOT SATISFIED (PreCondFail): Inspect the callee's `requires` clauses and prove each clause right before the call via `assert(...) by { ... }`, or call `reveal(spec_fn)` if a predicate is opaque.",
        );
    }
    if lower.contains("panic is not supported") || lower.contains("meant to use verus's `assert`") {
        hints.push(
            "RUST ASSERT MACRO IN VERUS (RustAssert): Replace Rust's `assert!(...)` / `assert_eq!(...)` macro with Verus proof statement `assert(...)` inside `proof { ... }`.",
        );
    }
    if lower.contains("cannot call function with mode exec") {
        hints.push(
            "EXEC IN GHOST MODE (ExecinGhost): Ghost/spec/proof code cannot invoke `exec` functions. Use the `@` view operator (`v@`, `s@`) or a `spec fn` equivalent instead.",
        );
    }
    if lower.contains("unexpected proof block") {
        hints.push(
            "UNEXPECTED PROOF BLOCK (UnxProofBlock): You are already inside a `proof fn` or `proof { ... }` context; write proof statements directly without nesting `proof { ... }`.",
        );
    }
    if lower.contains("could not automatically infer triggers") {
        hints.push(
            "Z3 TRIGGER ERROR: Mark the primary term in `forall |x| ...` with `#[trigger]`, e.g. `assert forall |v: A| #[trigger] s.count(v) == 0 by { ... };` (or prove via `assert(s =~= Seq::empty())`).",
        );
    }
    if lower.contains("bit_vector") && (lower.contains("unsupported") || lower.contains("not allowed"))
    {
        hints.push(
            "BIT-VECTOR ISOLATION ERROR: `by (bit_vector)` only accepts fixed-width integer bitwise/shift/comparison expressions without `int`/`Seq`/spec calls. Extract pure fixed-width variables into `assert(...) by (bit_vector) requires ...;`.",
        );
    }
    if lower.contains("opaque") || lower.contains("fuel") {
        hints.push(
            "OPAQUE/RECURSIVE SPEC UNFOLDING: Add `reveal(fn_name);` for `#[verifier::opaque]` specs or `reveal_with_fuel(rec_fn, 3);` for recursive `spec fn`s.",
        );
    }
    if lower.contains("mismatched types") {
        hints.push(
            "TYPE MISMATCH: Check `int` vs `nat` vs `usize` casts (`as int`), and note `s.map(f)` on `Set<A>` takes `spec_fn(A) -> B` and returns `Set<B>`. For `s.map(f).contains(y)`, witness `let x = choose |x: A| s.contains(x) && f(x) == y;`.",
        );
    }
    if lower.contains("type annotations needed") {
        hints.push(
            "TYPE ANNOTATION ERROR: Explicitly annotate quantified variables (`|a: A|`, `|i: int|`) and empty collections (`Set::<A>::empty()`, `Seq::<A>::empty()`).",
        );
    }
    if lower.contains("rlimit") || lower.contains("timed out") {
        hints.push(
            "Z3 RLIMIT/TIMEOUT: Split the proof into smaller `assert(P) by { ... }` sub-goals, use `assert(...) by (integer_ring)` or `by (nonlinear_arith) requires ...;`, and remove overly broad `broadcast use` groups.",
        );
    }
    if lower.contains("split assertion")
        || lower.contains("split postcondition")
        || lower.contains("assertion failed")
        || lower.contains("postcondition not satisfied")
    {
        hints.push(
            "PROOF GAP: Use `assert(lhs =~= rhs)` for `Set`/`Seq`/`Map` equality, prove `<==>` in two separate `if A { ... }` / `if B { ... }` branches, or decompose with `assert forall |x| ... by { ... }` and explicit witnesses (`choose`).",
        );
    }

    hints
}

/// Deterministic, error-class-driven VeriFast for Rust & `refinement-checker` repair advice.
/// Distilled from production `verify-rust-std` separation-logic proof engineering.
pub fn diagnose_verifast_repair_hints(diagnostic: &str) -> Vec<&'static str> {
    let lower = diagnostic.to_lowercase();
    let mut hints = Vec::new();

    if lower.contains("no matching heap chunk") {
        hints.push(
            "VERIFAST HEAP CHUNK MISMATCH: Required separation-logic predicate/points-to chunk is folded or has a mismatched argument/fraction. Call `open <pred>(...);`, `open_points_to(ptr);`, or `close <pred>(...);` (or `merge_fractions`) right before the failing step.",
        );
    }
    if lower.contains("lifetime_token") || lower.contains("full_borrow") || lower.contains("frac_borrow")
    {
        hints.push(
            "VERIFAST BORROW/LIFETIME ERROR: Open the borrow with `open_full_borrow(k, 'a, P);` before accessing inner ownership, then restore with `close_full_borrow` and end lifetimes via `end_lifetime('a)` in reverse nesting order.",
        );
    }
    if lower.contains("refinement") || lower.contains("mir") || lower.contains("not refined") {
        hints.push(
            "REFINEMENT-CHECKER MIR DIVERGENCE: Keep executable Rust control flow, branches, and operator structure identical to `original/`; place all proof hints strictly inside `/*@ ... @*/` or `//@` ghost annotations.",
        );
    }
    if lower.contains("on_unwind_ens") || lower.contains("unwind") {
        hints.push(
            "VERIFAST UNWIND POSTCONDITION: Functions calling potentially panicking operations must satisfy `on_unwind_ens`. Restore invariants or provide `on_unwind_ens` resource cleanup on every unwinding call site.",
        );
    }
    if lower.contains("addwithoverflow")
        || lower.contains("subwithoverflow")
        || lower.contains("overflow")
        || lower.contains("isize::max")
    {
        hints.push(
            "VERIFAST POINTER/INT OVERFLOW: Prove offset arithmetic stays within `0 <= count * size_of::<T>() <= isize::MAX` (and non-wrapping within the allocation) before raw pointer `add`/`sub`/`offset` calls.",
        );
    }
    if lower.contains("<<") || lower.contains("parse error") || lower.contains("unexpected token") {
        hints.push(
            "VERIFAST LEXER/SYNTAX NOTE: Separate nested angle brackets in associated-type projections (`< <T as Trait>::Item>`) so VeriFast's lexer does not tokenize `<<` as a left-shift operator.",
        );
    }
    if lower.contains("const generic") || lower.contains("const n: usize") {
        hints.push(
            "VERIFAST CONST-GENERIC LIMITATION (verifast#1048): VeriFast has partial support for `const N: usize` generics in array/slice specs; check whether an explicit predicate parameter or specialization is required.",
        );
    }
    if lower.contains("cannot prove") || lower.contains("assertion") {
        hints.push(
            "VERIFAST ARITHMETIC/PREDICATE GAP: Add intermediate `//@ assert ...;` lemmas or call `mul_mono_l` / `div_rem_nonneg` from VeriFast's prelude to guide Z3 over nonlinear multiplication/division.",
        );
    }

    hints
}

/// Deterministic, error-class-driven Kani & CBMC repair advice (100% domain-general).
/// Translates Kani API mistakes, overflow checks, unwind bounds, and CBMC timeouts into surgical repair hints.
pub fn diagnose_kani_repair_hints(diagnostic: &str) -> Vec<&'static str> {
    let lower = diagnostic.to_lowercase();
    let mut hints = Vec::new();

    if lower.contains("cannot find `assert` in `kani`") || lower.contains("kani::assert") {
        hints.push(
            "KANI API ERROR: `kani::assert!` does not exist in Kani. Use standard Rust `assert!(...)` and `assert_eq!(...)`.",
        );
    }
    if lower.contains("attempt to add with overflow")
        || lower.contains("attempt to subtract with overflow")
        || lower.contains("attempt to multiply with overflow")
    {
        hints.push(
            "ARITHMETIC OVERFLOW IN HARNESS: Symbolic inputs reached `MAX`/`0` edge values and overflowed an expression in your harness or assertion. Add realistic symbolic bounds via `kani::assume(...)` (e.g. `<= 1024`) or use `checked_add`/`wrapping_add` in harness postcondition checks.",
        );
    }
    if lower.contains("unwinding assertion") {
        hints.push(
            "KANI UNWIND BOUND TOO SMALL: Increase `#[kani::unwind(N)]` strictly above the maximum loop iteration count (+1 for loop exit check) or tighten the symbolic loop bound via `kani::assume(...)`.",
        );
    }
    if lower.contains("dereference failure") || lower.contains("pointer outside object bounds") {
        hints.push(
            "KANI POINTER BOUNDS FAILURE: Construct valid symbolic allocations using a fixed-size stack array or `kani::PointerGenerator`, ensure alignment and `len * size_of::<T>() <= isize::MAX`, and check `kani::mem::can_dereference`.",
        );
    }
    if lower.contains("solver timeout") || lower.contains("timed out") {
        hints.push(
            "CBMC SOLVER TIMEOUT: Unbounded 64-bit `/` or `%` explodes SAT bit-blasting in CBMC. Bound symbolic operands via smaller integer types cast up (e.g. `let a = kani::any::<u16>() as u64;`) or `kani::assume(a <= 256 && b <= 32)`, or check algebraic/bitwise equivalents.",
        );
    }
    if lower.contains("unsatisfiable") || lower.contains("unreachable") {
        hints.push(
            "VACUOUS COVER ERROR: A `kani::cover!` probe was UNSATISFIABLE/UNREACHABLE because your `kani::assume(...)` preconditions contradicted the cover condition. Relax or align assumptions so the cover condition is genuinely reachable.",
        );
    }
    if lower.contains("arbitrary") && lower.contains("not implemented") {
        hints.push(
            "KANI ARBITRARY ERROR: Slices `&[T]` do not implement `kani::Arbitrary`. Allocate a fixed-size array `let buf: [u8; 8] = kani::any(); let len: usize = kani::any(); kani::assume(len <= buf.len());` and pass `&buf[..len]`.",
        );
    }
    if lower.contains("uninitialized") || lower.contains("uninit-checks") || lower.contains("padding") {
        hints.push(
            "KANI UNINIT MEMORY CHECK (`-Z uninit-checks`): Reading padding bytes or uninitialized `MaybeUninit`/union slots fails under `-Z uninit-checks`. Initialize all active bytes before typed reads or guard with explicit byte-level initialization invariants.",
        );
    }
    if lower.contains("valid-value") || lower.contains("invalid value") || lower.contains("validity invariant") {
        hints.push(
            "KANI VALID-VALUE CHECK (`-Z valid-value-checks`): A typed read produced a bit pattern violating Rust type validity (`bool`, `char`, `NonZero`, `NonNull`, enum discriminant). Ensure preconditions enforce valid bit patterns before `transmute`/`read`.",
        );
    }
    if lower.contains("is assignable") || lower.contains("loop contract") || lower.contains("loop_invariant") {
        hints.push(
            "KANI LOOP CONTRACT / ASSIGNS FAILURE (`-Z loop-contracts`): Kani/CBMC DFCC requires every variable modified inside a loop to be tracked in the loop assigns set and preserved by `#[kani::loop_invariant(...)]` (and avoid trivial `loop_invariant(true)`).",
        );
    }
    if lower.contains("object-bits") || lower.contains("object size") {
        hints.push(
            "CBMC OBJECT-BITS LIMIT: Pass `--cbmc-args --object-bits 12` (matching `verify-rust-std/scripts/run-kani.sh`) when harnesses allocate many symbolic objects.",
        );
    }

    hints
}

/// Deterministic repair hints for **ESBMC** (`esbmc/esbmc` v8.8+ on CBMC GOTO binaries).
pub fn diagnose_esbmc_repair_hints(diagnostic: &str) -> Vec<&'static str> {
    let lower = diagnostic.to_lowercase();
    let mut hints = Vec::new();

    if lower.contains("reachability_check") || lower.contains("cover") {
        hints.push(
            "ESBMC COVER/REACHABILITY CLASS: Pass `--ignore-property-class reachability_check --ignore-property-class cover` (matching `verify-rust-std/scripts/run-esbmc.sh`); failed reachability/cover checks indicate reachable paths, not UB.",
        );
    }
    if lower.contains("dereference failure") || lower.contains("invalid pointer") {
        hints.push(
            "ESBMC DEREFERENCE FAILURE: Pointer arithmetic escaped object bounds or dereferenced NULL/dangling memory. Tighten contract preconditions (`ptr.is_aligned()`, `len * size_of::<T>() <= isize::MAX`).",
        );
    }
    if lower.contains("arithmetic overflow") || lower.contains("overflow") {
        hints.push(
            "ESBMC ARITHMETIC OVERFLOW: Constrain symbolic integer operands in contract `requires` or replace raw `+`/`-`/`*` with checked/wrapping operations.",
        );
    }
    if lower.contains("unwinding assertion") || lower.contains("unwind") {
        hints.push(
            "ESBMC UNWIND BOUND: Increase `--unwind N` or enable `--k-induction` for unbounded loop verification.",
        );
    }

    hints
}

/// Deterministic repair hints for **KMIR** (`runtimeverification/mir-semantics` symbolic Rust MIR execution).
pub fn diagnose_kmir_repair_hints(diagnostic: &str) -> Vec<&'static str> {
    let lower = diagnostic.to_lowercase();
    let mut hints = Vec::new();

    if lower.contains("unsupported") || lower.contains("intrinsic") {
        hints.push(
            "KMIR UNSUPPORTED MIR/INTRINSIC: Check whether the intrinsic or MIR terminator is modeled in the pinned `runtimeverificationinc/kmir` image version.",
        );
    }
    if lower.contains("branch") || lower.contains("timeout") || lower.contains("depth") {
        hints.push(
            "KMIR SYMBOLIC PATH EXPLOSION: Split the proof into smaller function-level claims or constrain intermediate branch invariants to bound symbolic path splitting.",
        );
    }
    if lower.contains("refuted") || lower.contains("failed") || lower.contains("postcondition") {
        hints.push(
            "KMIR PROOF REFUTED: Inspect the symbolic counterexample configuration from K/Booster and strengthen precondition bounds or fix edge-case overflow/NaN/bit-width handling.",
        );
    }

    hints
}

/// Deterministic repair hints for **Flux** (`flux-rs/flux` liquid refinement types for Rust).
pub fn diagnose_flux_repair_hints(diagnostic: &str) -> Vec<&'static str> {
    let lower = diagnostic.to_lowercase();
    let mut hints = Vec::new();

    if lower.contains("e0999") || lower.contains("refinement type error") {
        hints.push(
            "FLUX REFINEMENT TYPE ERROR (E0999): Strengthen `#[flux_rs::sig(...)]` preconditions, add struct `#[flux_rs::refined_by(...)]` field indices, or expose helper lemma calls so liquid-fixpoint/Z3 can discharge the arithmetic/length constraint.",
        );
    }
    if lower.contains("arithmetic") || lower.contains("overflow") || lower.contains("non-linear") {
        hints.push(
            "FLUX NONLINEAR/OVERFLOW CONSTRAINT: Liquid-fixpoint works best in linear integer arithmetic; isolate nonlinear multiplication/division behind explicit `#[flux_rs::trusted]` math axioms or checked bounds.",
        );
    }
    if lower.contains("fold") || lower.contains("unfold") || lower.contains("strong reference") {
        hints.push(
            "FLUX STRONG/MUTABLE REFERENCE INVARIANT: Ensure mutable borrows restore refined type invariants before the borrow ends (`&mut T` strong updates).",
        );
    }

    hints
}

fn has_balanced_delims(s: &str) -> bool {
    let mut parens = 0i32;
    let mut braces = 0i32;
    let mut brackets = 0i32;
    for ch in s.chars() {
        match ch {
            '(' => parens += 1,
            ')' => {
                parens -= 1;
                if parens < 0 {
                    return false;
                }
            }
            '{' => braces += 1,
            '}' => {
                braces -= 1;
                if braces < 0 {
                    return false;
                }
            }
            '[' => brackets += 1,
            ']' => {
                brackets -= 1;
                if brackets < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    parens == 0 && braces == 0 && brackets == 0
}

/// Clean-room AutoVerus Houdini pruner (`autoverus/houdini.py`):
/// Removes ONLY complete single-line failing ghost `assert(...)` or standalone `invariant`
/// lines identified by 1-based line numbers while refusing to delete executable statements,
/// `requires`, `ensures`, or partial lines of multi-line proof blocks.
/// Returns `(pruned_source, removed_count)`.
pub fn houdini_prune_ghost_lines(source: &str, failing_1based_lines: &[usize]) -> (String, usize) {
    let lines: Vec<&str> = source.lines().collect();
    let mut removed = 0usize;
    let mut kept = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        let is_complete_assert = (trimmed.starts_with("assert(")
            || trimmed.starts_with("assert ")
            || trimmed.starts_with("//@ assert "))
            && trimmed.ends_with(';')
            && has_balanced_delims(trimmed);
        let is_standalone_invariant = trimmed.starts_with("invariant ")
            && has_balanced_delims(trimmed)
            && lines
                .get(idx + 1..)
                .and_then(|rest| rest.iter().map(|l| l.trim()).find(|l| !l.is_empty()))
                .is_some_and(|next| {
                    next.starts_with('{')
                        || next.starts_with("decreases")
                        || next.starts_with("invariant")
                        || next.starts_with("ensures")
                });
        let is_safe_ghost_line = (is_complete_assert || is_standalone_invariant)
            && !trimmed.contains("requires")
            && !trimmed.contains("ensures")
            && !trimmed.contains("fn ");
        if failing_1based_lines.contains(&line_no) && is_safe_ghost_line {
            removed += 1;
            continue;
        }
        kept.push(*line);
    }
    let mut out = kept.join("\n");
    if source.ends_with('\n') {
        out.push('\n');
    }
    (out, removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_autoverus_and_verifast_and_kani_errors_to_concrete_hints() {
        let h1 = diagnose_verus_repair_hints(
            "error: could not automatically infer triggers for this quantifier",
        );
        assert!(h1.iter().any(|h| h.contains("#[trigger]")));

        let h2 = diagnose_verus_repair_hints(
            "error[E0599]: no method named `spec_index` found for struct `vstd::set::Set<A>`",
        );
        assert!(h2.iter().any(|h| h.contains("choose")));

        let h3 = diagnose_verus_repair_hints(
            "error: invariant not satisfied before loop\npossible arithmetic underflow/overflow",
        );
        assert!(h3.iter().any(|h| h.contains("InvFailFront")));
        assert!(h3.iter().any(|h| h.contains("ArithmeticFlow")));

        let hvf = diagnose_verifast_repair_hints(
            "No matching heap chunk: points_to(p, _) and lifetime_token('a)",
        );
        assert!(hvf.iter().any(|h| h.contains("HEAP CHUNK")));
        assert!(hvf.iter().any(|h| h.contains("BORROW/LIFETIME")));

        let hk = diagnose_kani_repair_hints(
            "error[E0433]: cannot find `assert` in `kani`\nunwinding assertion loop 0\nCheck that var_12 is assignable\nfailed -Z uninit-checks on padding",
        );
        assert!(hk.iter().any(|h| h.contains("assert!(...)")));
        assert!(hk.iter().any(|h| h.contains("UNWIND BOUND")));
        assert!(hk.iter().any(|h| h.contains("LOOP CONTRACT")));
        assert!(hk.iter().any(|h| h.contains("UNINIT MEMORY")));

        let hesbmc = diagnose_esbmc_repair_hints("Violated property: dereference failure");
        assert!(hesbmc.iter().any(|h| h.contains("DEREFERENCE FAILURE")));

        let hkmir = diagnose_kmir_repair_hints("KMIR proof refuted on postcondition");
        assert!(hkmir.iter().any(|h| h.contains("PROOF REFUTED")));

        let hflux = diagnose_flux_repair_hints("error[E0999]: refinement type error");
        assert!(hflux.iter().any(|h| h.contains("E0999")));
    }

    #[test]
    fn houdini_prunes_only_failing_ghost_lines_and_preserves_specs() {
        let src = "proof fn f(x: int)\n    ensures x >= 0,\n{\n    assert(x == 999);\n    assert(x >= 0);\n}\n";
        let (pruned, count) = houdini_prune_ghost_lines(src, &[2, 4]);
        assert_eq!(count, 1, "must NOT delete ensures line 2");
        assert!(pruned.contains("ensures x >= 0,"));
        assert!(!pruned.contains("assert(x == 999);"));
        assert!(pruned.contains("assert(x >= 0);"));
    }

    #[test]
    fn houdini_does_not_corrupt_multiline_assert_or_invariant_header() {
        let src = "fn f(n: usize) {\n    let mut i = 0;\n    while i < n\n        invariant\n            0 <= i <= n,\n        decreases n - i,\n    {\n        assert(i <= n) by {\n            i = i;\n        };\n        i += 1;\n    }\n}\n";
        let (pruned, count) = houdini_prune_ghost_lines(src, &[4, 8]);
        assert_eq!(
            count, 0,
            "must NOT partially delete bare `invariant` header or multi-line `assert(...) by {{`"
        );
        assert_eq!(pruned, src);
    }
}
