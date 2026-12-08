/// Deterministic, error-class-driven Verus repair advice.
/// Converts raw Rust/Verus/Z3 error messages into surgical, concrete code-level guidance
/// so small local models (7B) do not loop on the same compiler/trigger mistake.
pub fn diagnose_verus_repair_hints(diagnostic: &str) -> Vec<&'static str> {
    let lower = diagnostic.to_lowercase();
    let mut hints = Vec::new();

    if lower.contains("no method named `spec_index`") && lower.contains("set<") {
        hints.push(
            "SET INDEXING ERROR: `Set<A>` is NOT indexable with `s[i]`! Use `s.contains(a)` and `choose |a: A| s.contains(a) && f(a) == b` for `Set::map`, then prove `assert(lhs =~= rhs)`.",
        );
    }
    if lower.contains("no method named `spec_sub`") && lower.contains("seq<") {
        hints.push(
            "SEQ SUBTRACTION ERROR: `Seq<A>` has NO `-` operator! Use `s.subrange(start, end)` or index into `(prefix + s)[prefix.len() + i]`.",
        );
    }
    if lower.contains("could not automatically infer triggers") {
        hints.push(
            "Z3 TRIGGER ERROR: Mark the main term in `forall |x| ...` with `#[trigger]`: e.g. `assert forall |v: A| #[trigger] s.count(v) == 0 by { ... };` (or prove via `assert(s =~= Seq::empty())`).",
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
            "Z3 RLIMIT/TIMEOUT: Split the proof into smaller `assert(P) by { ... }` sub-goals or isolate nonlinear math inside `assert(...) by (nonlinear_arith) requires ...;`.",
        );
    }
    if lower.contains("assertion failed") || lower.contains("postcondition not satisfied") {
        hints.push(
            "PROOF GAP: Use `assert(lhs =~= rhs)` for `Set`/`Seq`/`Map` equality, or introduce an `assert forall |x| lhs.contains(x) <==> rhs.contains(x) by { ... }` block with explicit witnesses (`assert(s[0] == a)` for singleton seqs, `choose` for `Set::map`, `s1[i]` / `s2[i]` for `s1 + s2`).",
        );
    }

    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_trigger_and_set_index_errors_to_concrete_hints() {
        let h1 = diagnose_verus_repair_hints(
            "error: could not automatically infer triggers for this quantifier",
        );
        assert!(h1.iter().any(|h| h.contains("#[trigger]")));

        let h2 = diagnose_verus_repair_hints(
            "error[E0599]: no method named `spec_index` found for struct `vstd::set::Set<A>`",
        );
        assert!(h2.iter().any(|h| h.contains("choose")));
    }
}
