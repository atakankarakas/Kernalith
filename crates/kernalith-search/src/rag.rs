use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ProofPattern {
    pub id: &'static str,
    pub tags: &'static [&'static str],
    pub summary: &'static str,
    pub snippet: &'static str,
}

const BUILTIN_PATTERNS: &[ProofPattern] = &[
    ProofPattern {
        id: "kani-nonzero-unsafe",
        tags: &["unsafe", "nonzero", "div", "divisor", "unreachable_unchecked", "u32", "u64"],
        summary: "Proving unsafe non-zero precondition with bounded CBMC domain + kani::cover! + exact multiplication identity",
        snippet: r#"#[kani::proof]
fn verify_div_nonzero_example() {
    let n: u32 = kani::any();
    let d: u32 = kani::any();
    kani::assume(d != 0 && d <= 255 && n <= 4096);
    kani::cover!(d == 1, "unit divisor reachable");
    kani::cover!(n == 0, "zero numerator reachable");
    let q = unsafe { div_nonzero_unchecked(n, d) };
    assert!(q <= n);
    assert!(q * d <= n && n - q * d < d);
}"#,
    },
    ProofPattern {
        id: "kani-ring-wraparound",
        tags: &["ring", "head", "step", "capacity", "wrap", "index", "advance", "option", "usize"],
        summary: "Proving bounded wraparound arithmetic for both Some and None branches with cover probes (CBMC-fast)",
        snippet: r#"#[kani::proof]
fn verify_ring_advance_example() {
    let cap: usize = kani::any();
    let head: usize = kani::any();
    let step: usize = kani::any();
    kani::assume(cap <= 32 && head <= 40 && step <= 40);
    kani::cover!(cap == 0, "zero capacity returns None");
    kani::cover!(cap > 0 && head < cap && step <= cap && head + step >= cap, "wraparound branch");
    let res = ring_advance(head, step, cap);
    if cap == 0 || head >= cap || step > cap {
        assert!(res.is_none());
    } else {
        let next = res.unwrap();
        assert!(next < cap);
        let expected = if head + step < cap { head + step } else { head + step - cap };
        assert_eq!(next, expected);
    }
}"#,
    },
    ProofPattern {
        id: "kani-align-pow2",
        tags: &["align", "pow2", "is_power_of_two", "mask", "checked_add", "layout", "addr"],
        summary: "Proving power-of-two memory alignment using CBMC-fast bitwise divisibility `(v & (align - 1)) == 0`",
        snippet: r#"#[kani::proof]
fn verify_align_up_example() {
    let addr: usize = kani::any();
    let align: usize = kani::any();
    kani::cover!(align == 8 && addr == 13, "typical alignment");
    kani::cover!(!align.is_power_of_two(), "invalid alignment");
    match align_up_pow2(addr, align) {
        Some(v) => {
            assert!(align > 0 && align.is_power_of_two());
            assert!(v >= addr);
            assert_eq!(v & (align - 1), 0);
            assert!(v - addr < align);
        }
        None => {
            assert!(align == 0 || !align.is_power_of_two() || addr.checked_add(align - 1).is_none());
        }
    }
}"#,
    },
    ProofPattern {
        id: "kani-slice-raw-parts",
        tags: &["slice", "split", "from_raw_parts", "ptr", "unsafe", "mid", "len"],
        summary: "Proving unsafe slice split with symbolic fixed array backing, length preservation, and element equality",
        snippet: r#"#[kani::proof]
fn verify_slice_split_example() {
    let arr: [u8; 8] = kani::any();
    let len: usize = kani::any();
    let mid: usize = kani::any();
    kani::assume(len <= arr.len());
    let s = &arr[..len];
    kani::cover!(mid == 0 && len > 0, "split at start");
    kani::cover!(mid == len && len > 0, "split at end");
    kani::cover!(mid > len, "out of bounds returns None");
    match checked_split_slice(s, mid) {
        Some((l, r)) => {
            assert!(mid <= len);
            assert_eq!(l.len(), mid);
            assert_eq!(r.len(), len - mid);
            if mid > 0 { assert_eq!(l[0], s[0]); }
            if mid < len { assert_eq!(r[0], s[mid]); }
        }
        None => assert!(mid > len),
    }
}"#,
    },
];

const VERUS_PATTERNS: &[ProofPattern] = &[
    ProofPattern {
        id: "verus-set-seq-extensional",
        tags: &["to_set", "set", "seq", "push", "insert", "union", "contains", "map", "filter", "singleton"],
        summary: "Proving Set/Seq/Map equality in Verus using extensional equality `=~=` and element membership reasoning",
        snippet: r#"// In Verus, prove Set/Seq/Map equality via extensional equality `=~=`:
// Example 1: s.push(x).to_set() =~= s.to_set().insert(x)
assert forall |a| s.push(x).to_set().contains(a) <==> s.to_set().insert(x).contains(a) by {
    if a == x {
        assert(s.push(x)[s.len() as int] == x);
    } else if s.push(x).contains(a) {
        let i = choose |i: int| 0 <= i < s.push(x).len() && s.push(x)[i] == a;
        assert(s[i] == a);
    } else if s.contains(a) {
        let i = choose |i: int| 0 <= i < s.len() && s[i] == a;
        assert(s.push(x)[i] == a);
    }
};
assert(s.push(x).to_set() =~= s.to_set().insert(x));"#,
    },
    ProofPattern {
        id: "verus-seq-induction",
        tags: &["seq", "len", "add", "subrange", "drop_last", "filter", "fold_left", "count", "prefix", "suffix", "<==>"],
        summary: "Proving Seq equality, prefix/suffix cancellation, and `<==>` biconditionals via `if` guards + `=~=`",
        snippet: r#"// NOTE: Verus `Seq<A>` supports `+` (concat) and `.subrange(lo, hi)`, NOT `-`!
// For `<==>` biconditional `ensures s1 == s2 <==> lhs == rhs`:
// ALWAYS guard the reverse direction with `if lhs == rhs { ... }`!
if s1 + suffix == s2 + suffix {
    assert(s1.len() == s2.len());
    assert forall |i: int| 0 <= i < s1.len() implies s1[i] == s2[i] by {
        assert((s1 + suffix)[i] == s1[i]);
        assert((s2 + suffix)[i] == s2[i]);
    };
    assert(s1 =~= s2);
}"#,
    },
    ProofPattern {
        id: "verus-nonlinear-arith",
        tags: &["div", "mul", "mod", "/", "*", "%", "sub", "distribute", "assoc", "int", "nat", "u64", "usize"],
        summary: "Proving nonlinear integer multiplication/division/modulo in Verus using `assert(...) by (nonlinear_arith)` and `vstd::arithmetic::div_mod`",
        snippet: r#"// For multiplication / distributivity / associativity:
assert((a * b) * c == a * (b * c)) by (nonlinear_arith);
// For integer division like `x / (y * 2) == (x / y) / 2` (with y > 0):
// Use `assert(...) by (nonlinear_arith) requires y > 0, x >= 0;`
// Or split `let q = x / y; let r = x % y;` and prove:
assert(x == q * y + r && 0 <= r < y) by (nonlinear_arith) requires y > 0;
assert(x / (y * 2) == q / 2) by (nonlinear_arith)
    requires y > 0, x == q * y + r, 0 <= r < y;"#,
    },
    ProofPattern {
        id: "verus-set-map-union-insert",
        tags: &["map", "insert", "union", "set", "choose", "singleton", "to_set", "add", "addition"],
        summary: "Proving Set::map / Set::union / singleton Seq::to_set / (s1+s2).to_set() via `assert forall` + `choose` witness + `=~=`",
        snippet: r#"// 1) Set::map with insert or union (NEVER index Set with s[i]!):
// For `s.insert(x).map(f) =~= s.map(f).insert(f(x))` or `(s1.union(s2)).map(f) =~= s1.map(f).union(s2.map(f))`:
assert forall |y: B| lhs.contains(y) <==> rhs.contains(y) by {
    if lhs.contains(y) {
        let x: A = choose |x: A| /* source set contains x */ && f(x) == y;
        assert(rhs.contains(y));
    }
    if rhs.contains(y) {
        // split by case (`y == f(x)` or witness `choose |a: A| s.contains(a) && f(a) == y`)
    }
};
assert(lhs =~= rhs);

// 2) Singleton Seq `s.len() == 1` => `s.to_set() =~= set![s[0]]`:
// Witness `assert(s.contains(s[0]))` and for any `a` in `s.to_set()`, `let i = choose |i: int| 0 <= i < s.len() && s[i] == a; assert(i == 0);`.

// 3) `(s1 + s2).to_set() =~= s1.to_set().union(s2.to_set())`:
// For `a` in `(s1 + s2).to_set()`, witness index `i`: if `i < s1.len()` then `s1[i] == a`, else `s2[i - s1.len()] == a`."#,
    },
    ProofPattern {
        id: "verus-seq-count-empty",
        tags: &["count", "zero", "len", "empty", "trigger", "forall", "filter"],
        summary: "Proving Seq empty/count properties cleanly with explicit `#[trigger]` or `s =~= Seq::empty()`",
        snippet: r#"// When `s.len() == 0`, prove `s =~= Seq::empty()`, then `s.count(v)` or `s.filter(p)` reduces immediately:
assert(s =~= Seq::empty());
assert forall |v: A| #[trigger] s.count(v) == 0 by {
    assert(s.len() == 0);
};"#,
    },
    ProofPattern {
        id: "verus-multiset-empty-count",
        tags: &["multiset", "count", "len", "zero", "empty", "forall"],
        summary: "Proving Multiset len/count properties via `Multiset::empty()` and `=~=` extensional equality",
        snippet: r#"// In Verus `vstd::multiset::Multiset<V>`:
// `m =~= Multiset::empty()` iff `forall |v| m.count(v) == 0`.
if forall |v: V| m.count(v) == 0 {
    assert(m =~= Multiset::empty());
    assert(m.len() == 0);
}
if m.len() == 0 {
    assert forall |v: V| m.count(v) == 0 by {
        if m.count(v) > 0 {
            assert(m.remove(v).len() + 1 == m.len());
        }
    };
}"#,
    },
    ProofPattern {
        id: "verus-map-finite",
        tags: &["map", "dom", "finite", "submap", "values", "remove", "insert", "injective"],
        summary: "Proving Map/Set finiteness or domain properties via `lemma_len_subset` / `submap_of` / `=~=`",
        snippet: r#"// For Map domain / finiteness:
// `m1.submap_of(m2)` implies `m1.dom().subset_of(m2.dom())`.
assert(m1.dom().subset_of(m2.dom()));
vstd::set_lib::lemma_set_subset_finite(&m2.dom(), &m1.dom());"#,
    },
];

/// Zero-cost local keyword/tag retriever over proven Verus `vstd` proof patterns.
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

/// Zero-cost local keyword/tag retriever over proven Kani/Verus proof patterns.
/// Injects only top-k relevant patterns into the CEGIS prompt so small local models (7B)
/// synthesize valid, non-vacuous, mutation-killing proofs in 1-2 iterations.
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
