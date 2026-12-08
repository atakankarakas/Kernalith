use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProofPattern {
    pub id: &'static str,
    pub tags: &'static [&'static str],
    pub summary: &'static str,
    pub snippet: &'static str,
}

/// Domain-general Kani proof engineering tactics (zero benchmark-specific answers).
const BUILTIN_PATTERNS: &[ProofPattern] = &[
    ProofPattern {
        id: "kani-contract-and-cover",
        tags: &["unsafe", "requires", "ensures", "contract", "unchecked", "assume", "nonzero"],
        summary: "General pattern: pair symbolic domain assumptions with post-dominating kani::cover! probes placed AFTER assumptions and function call",
        snippet: r#"#[kani::proof]
fn verify_target_template() {
    let x: u32 = kani::any();
    let y: u32 = kani::any();
    kani::assume(precondition(x, y));
    let out = target_fn(x, y);
    // Post-dominating reachability probes (proves assumptions are non-vacuous):
    kani::cover!(edge_case_a(x, y), "edge case A reachable");
    kani::cover!(edge_case_b(x, y), "edge case B reachable");
    assert!(postcondition(x, y, out));
}"#,
    },
    ProofPattern {
        id: "kani-pointer-generator",
        tags: &["ptr", "nonnull", "raw", "slice", "from_raw_parts", "copy", "offset", "unsafe"],
        summary: "General pattern: construct valid symbolic pointer backing using a fixed-size array or PointerGenerator and verify length/content preservation",
        snippet: r#"#[kani::proof]
fn verify_raw_slice_template() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let input = &buf[..len];
    let res = target_fn(input);
    kani::cover!(len == 0, "empty input reachable");
    kani::cover!(len == buf.len(), "full buffer reachable");
    // Assert structural and boundary invariants on `res`
}"#,
    },
    ProofPattern {
        id: "kani-bitwise-cbmc-fast",
        tags: &["align", "pow2", "is_power_of_two", "shift", "ilog", "bit", "mask", "overflow", "checked"],
        summary: "General pattern: avoid unbounded 64-bit symbolic `%` or `/` in CBMC assertions; express power-of-two/bitwise properties with `&`, `<<`, `>>`, and checked arithmetic",
        snippet: r#"// In CBMC/Kani, prefer bitwise checks over unbounded symbolic `%` or `/`:
// - Power-of-two divisibility: `(val & (pow2 - 1)) == 0`
// - Bounds without overflow: `val.checked_add(delta)` or widened `u128` checks
// - Cover both `Some(...)` and `None` branches with `kani::cover!` AFTER the call"#,
    },
    ProofPattern {
        id: "kani-std-proof-for-contract",
        tags: &["proof_for_contract", "invariant", "safety", "stub_verified", "core", "alloc"],
        summary: "Rust stdlib (`verify-rust-std`) idiom: attach #[safety::requires] / #[safety::ensures] and prove via #[kani::proof_for_contract(...)]",
        snippet: r#"#[cfg_attr(kani, kani::requires(/* safety precondition */))]
#[cfg_attr(kani, kani::ensures(|result| /* postcondition */))]
pub unsafe fn target_std_fn(...) { ... }

#[cfg(kani)]
mod verify {
    use super::*;
    #[kani::proof_for_contract(target_std_fn)]
    pub fn check_target_std_fn() {
        // Construct symbolic inputs covering full valid domain
    }
}"#,
    },
];

/// Domain-general Verus proof tactic skeletons (zero benchmark-specific answers).
/// Concrete lemma retrieval is performed dynamically by `VstdIndex` over official `vstd` sources.
const VERUS_PATTERNS: &[ProofPattern] = &[
    ProofPattern {
        id: "verus-extensional-equality",
        tags: &["set", "seq", "map", "multiset", "to_set", "union", "insert", "filter", "subrange"],
        summary: "Tactic: prove collection equality (`Seq`/`Set`/`Map`/`Multiset`) via extensional equality `=~=` and pointwise `assert forall`",
        snippet: r#"// Tactic: Pointwise extensional equality (`=~=`)
// 1. For Set<A>: prove `assert forall |a: A| lhs.contains(a) <==> rhs.contains(a) by { ... }; assert(lhs =~= rhs);`
// 2. For Seq<A>: prove `assert(lhs.len() == rhs.len()); assert forall |i: int| 0 <= i < lhs.len() implies lhs[i] == rhs[i] by { ... }; assert(lhs =~= rhs);`
// 3. For Map<K,V>: prove `assert(lhs.dom() =~= rhs.dom()); assert forall |k: K| lhs.contains_key(k) implies lhs[k] == rhs[k] by { ... }; assert(lhs =~= rhs);`"#,
    },
    ProofPattern {
        id: "verus-nonlinear-and-bitvec",
        tags: &["mul", "div", "mod", "*", "/", "%", "pow", "shift", "<<", ">>", "&", "|", "u64", "usize", "int", "nat"],
        summary: "Tactic: isolate nonlinear integer arithmetic in `by (nonlinear_arith) requires ...` and bitwise facts in `by (bit_vector) requires ...`",
        snippet: r#"// Tactic: Isolated SMT solver theories
// Nonlinear arithmetic:
assert(/* arithmetic fact */) by (nonlinear_arith)
    requires /* ONLY the minimal local hypotheses needed */;
// Bit-vector arithmetic (for fixed-width u8/u16/u32/u64/u128/usize bitwise ops):
assert(/* bitwise fact */) by (bit_vector)
    requires /* minimal bounds */;
// Note: `by (nonlinear_arith)` starts with an EMPTY context except its `requires` clause!"#,
    },
    ProofPattern {
        id: "verus-structural-induction",
        tags: &["decreases", "rec", "len", "finite", "fold", "count", "sum", "prefix", "drop_last", "remove"],
        summary: "Tactic: structural induction on `Seq::drop_last()`, `Set::remove(choose |x| s.contains(x))`, or `nat` with explicit `decreases`",
        snippet: r#"// Tactic: Structural induction in a proof fn with `decreases`
// On Seq: base case `if s.len() == 0 { assert(s =~= Seq::empty()); }`
//         step case `else { let init = s.drop_last(); lemma(init); assert(s =~= init.push(s.last())); }`
// On finite Set: base case `if s.is_empty() { assert(s =~= Set::empty()); }`
//         step case `else { let a = s.choose(); lemma(s.remove(a)); assert(s =~= s.remove(a).insert(a)); }`"#,
    },
    ProofPattern {
        id: "verus-quantifier-triggers",
        tags: &["forall", "exists", "choose", "trigger", "broadcast", "<==>", "==>"],
        summary: "Tactic: prevent Z3 quantifier blowups with explicit `#[trigger]`, scoped `assert(...) by { ... }`, and `if P { ... }` guards for `<==>`",
        snippet: r#"// Tactic: Clean quantifier instantiation & biconditionals
// - Annotate quantifiers explicitly: `assert forall |x: T| #[trigger] pred(x) implies goal(x) by { ... };`
// - For `<==>` goals `A <==> B`, prove both directions separately with `if A { ... }` and `if B { ... }`
// - To extract existential witnesses: `let w = choose |w: T| cond(w);`"#,
    },
];

/// Zero-leakage tactic retriever over abstract Verus proof idioms.
pub fn retrieve_verus_patterns(code: &str, top_k: usize) -> Vec<&'static ProofPattern> {
    let haystack = code.to_lowercase();
    let mut scored: Vec<(usize, &'static ProofPattern)> = VERUS_PATTERNS
        .iter()
        .map(|p| {
            let score = p.tags.iter().filter(|t| haystack.contains(**t)).count();
            (score, p)
        })
        .filter(|(s, _)| *s > 0)
        .collect();

    scored.sort_by_key(|a| std::cmp::Reverse(a.0));
    scored.into_iter().take(top_k).map(|(_, p)| p).collect()
}

/// Zero-leakage tactic retriever over abstract Kani proof idioms.
pub fn retrieve_patterns(code: &str, target_fn: &str, top_k: usize) -> Vec<&'static ProofPattern> {
    let haystack = format!("{} {}", target_fn.to_lowercase(), code.to_lowercase());
    let mut scored: Vec<(usize, &'static ProofPattern)> = BUILTIN_PATTERNS
        .iter()
        .map(|p| {
            let score = p.tags.iter().filter(|t| haystack.contains(**t)).count();
            (score, p)
        })
        .filter(|(s, _)| *s > 0)
        .collect();

    scored.sort_by_key(|a| std::cmp::Reverse(a.0));
    scored.into_iter().take(top_k).map(|(_, p)| p).collect()
}
