use crate::vstd_index::VstdIndex;
use kernalith_ast::{
    audit_verus_candidate_delta, audit_verus_spec_preservation, extract_proof_statements,
    extract_verus_functions, list_target_proof_fns, patch_verus_fn_body, GatePolicy, VerusMode,
};
use kernalith_verifier::{run_verus, VerusReport};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0Candidate {
    pub tactic_name: String,
    pub candidate_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0Outcome {
    pub solved: bool,
    pub winning_tactic: Option<String>,
    pub verified_code: Option<String>,
    pub report: Option<VerusReport>,
    pub tactics_tried: usize,
}

fn is_external_fn(attrs: &[String]) -> bool {
    attrs.iter().any(|a| {
        let compact = a.replace(' ', "");
        compact.contains("external_body")
            || compact.contains("verifier::external")
            || compact.contains("verifier(external")
    })
}

fn is_opaque_fn(attrs: &[String]) -> bool {
    attrs
        .iter()
        .any(|a| a.replace(' ', "").contains("opaque"))
}

/// Generates 100% domain-general, zero-leakage, 0-token deterministic Verus proof candidates
/// from the parsed `verus_syn` specification (`requires` / `ensures`) and dynamic `VstdIndex`.
pub fn generate_tier0_verus_candidates(
    original_code: &str,
    vstd_index: &VstdIndex,
) -> Vec<Tier0Candidate> {
    let Ok(targets) = list_target_proof_fns(original_code) else {
        return Vec::new();
    };
    let non_external: Vec<_> = targets
        .into_iter()
        .filter(|f| !is_external_fn(&f.attrs))
        .collect();

    // Pick the primary empty/stub proof fn (excluding `#[verifier::external_body]`),
    // falling back to the last non-external `proof fn` with `ensures`.
    let target = non_external
        .iter()
        .find(|f| {
            f.mode == VerusMode::Proof
                && (f.body_tokens.trim() == "{ }" || f.body_tokens.trim() == "{}")
        })
        .or_else(|| {
            non_external
                .iter()
                .rev()
                .find(|f| f.mode == VerusMode::Proof)
        });

    let Some(tfn) = target else {
        return Vec::new();
    };
    let Some(ensures_raw) = &tfn.ensures else {
        return Vec::new();
    };

    // Preserve any existing proof prefix statements already in the task scaffold (e.g. `reveal(Seq::filter);`)
    let existing_prefix = extract_proof_statements(original_code, &tfn.name)
        .ok()
        .filter(|stmts| !stmts.is_empty() && stmts.len() <= 3)
        .map(|stmts| format!("{}\n", stmts.join("\n")))
        .unwrap_or_default();

    let ensures_clauses = split_top_level_commas(ensures_raw);
    let req_clause = tfn
        .requires
        .as_deref()
        .map(|r| r.trim().trim_end_matches(',').to_string())
        .filter(|r| !r.is_empty());

    // Collect opaque spec functions declared in this file so we can reveal them generically
    let opaque_specs: Vec<String> = extract_verus_functions(original_code)
        .unwrap_or_default()
        .into_iter()
        .filter(|f| f.mode == VerusMode::Spec && is_opaque_fn(&f.attrs) && f.impl_type.is_none())
        .map(|f| f.name)
        .take(4)
        .collect();

    let needs_seq_filter_reveal =
        (ensures_raw.contains(".filter(") || ensures_raw.contains(". filter ("))
            && !existing_prefix.contains("Seq::filter")
            && !existing_prefix.contains("Seq :: filter");
    let seq_filter_reveal = if needs_seq_filter_reveal {
        "reveal(Seq::filter);\n"
    } else {
        ""
    };

    let mut tactics: Vec<(&str, String)> = Vec::new();

    // Tactic 1: Nonlinear arithmetic isolation (`by (nonlinear_arith)` with and without `requires`)
    if ensures_raw.contains('*')
        || ensures_raw.contains('/')
        || ensures_raw.contains('%')
        || ensures_raw.contains('+')
        || ensures_raw.contains('-')
    {
        let mut body_req = existing_prefix.clone();
        let mut body_bare = existing_prefix.clone();
        for clause in &ensures_clauses {
            if let Some(req) = &req_clause {
                body_req.push_str(&format!(
                    "assert({clause}) by (nonlinear_arith)\n    requires {req};\n"
                ));
            } else {
                body_req.push_str(&format!("assert({clause}) by (nonlinear_arith);\n"));
            }
            body_bare.push_str(&format!("assert({clause}) by (nonlinear_arith);\n"));
        }
        tactics.push(("tier0-nonlinear-arith", body_req));
        if req_clause.is_some() {
            tactics.push(("tier0-nonlinear-bare", body_bare));
        }
    }

    // Tactic 2: Bit-vector theory isolation (`by (bit_vector)`)
    if ensures_raw.contains("<<")
        || ensures_raw.contains(">>")
        || ensures_raw.contains('&')
        || ensures_raw.contains('|')
        || ensures_raw.contains('^')
    {
        let mut body = existing_prefix.clone();
        for clause in &ensures_clauses {
            if let Some(req) = &req_clause {
                body.push_str(&format!(
                    "assert({clause}) by (bit_vector)\n    requires {req};\n"
                ));
            } else {
                body.push_str(&format!("assert({clause}) by (bit_vector);\n"));
            }
        }
        tactics.push(("tier0-bit-vector", body));
    }

    // Tactic 3: Arithmetic div_mod + mul + power broadcast groups
    if ensures_raw.contains('/')
        || ensures_raw.contains('%')
        || ensures_raw.contains('*')
        || ensures_raw.contains("pow")
    {
        let mut body = format!(
            "{existing_prefix}broadcast use vstd::arithmetic::div_mod::group_div_basics, vstd::arithmetic::div_mod::group_mod_properties, vstd::arithmetic::mul::group_mul_properties, vstd::arithmetic::power::group_pow_properties;\n"
        );
        for clause in &ensures_clauses {
            if let Some(req) = &req_clause {
                body.push_str(&format!(
                    "assert({clause}) by (nonlinear_arith)\n    requires {req};\n"
                ));
            } else {
                body.push_str(&format!("assert({clause}) by (nonlinear_arith);\n"));
            }
        }
        tactics.push(("tier0-div-mod-broadcast", body));
    }

    // Tactic 3b (VeruSAGE integer_ring): Modular/polynomial arithmetic via `by (integer_ring)`
    if ensures_raw.contains('%') || ensures_raw.contains('*') {
        let mut body = existing_prefix.clone();
        for clause in &ensures_clauses {
            body.push_str(&format!("assert({clause}) by (integer_ring);\n"));
        }
        tactics.push(("tier0-integer-ring", body));
    }

    // Tactic 3c (VeruSAGE reveal_with_fuel): Bounded unfolding for opaque/recursive spec functions
    if !opaque_specs.is_empty() {
        let mut body = existing_prefix.clone();
        for op in &opaque_specs {
            body.push_str(&format!("reveal_with_fuel({op}, 3);\n"));
        }
        for clause in &ensures_clauses {
            body.push_str(&format!("assert({clause});\n"));
        }
        tactics.push(("tier0-reveal-with-fuel", body));
    }

    // Tactic 3d (VeruSAGE vstd::bits + vstd::math broadcast): Bitwise & min/max/abs properties
    if ensures_raw.contains("<<")
        || ensures_raw.contains(">>")
        || ensures_raw.contains("min(")
        || ensures_raw.contains("max(")
        || ensures_raw.contains("abs(")
    {
        let mut body = format!(
            "{existing_prefix}broadcast use vstd::bits::group_bits_axioms, vstd::math::group_math_properties;\n"
        );
        for clause in &ensures_clauses {
            body.push_str(&format!("assert({clause});\n"));
        }
        tactics.push(("tier0-bits-math-broadcast", body));
    }

    // Tactic 4: Constant / bounded evaluation (`by (compute)`)
    if ensures_raw.contains("<<")
        || ensures_raw.contains(">>")
        || ensures_raw.contains('%')
        || ensures_raw.contains('/')
        || ensures_raw.chars().any(|c| c.is_ascii_digit())
    {
        let mut body = existing_prefix.clone();
        for clause in &ensures_clauses {
            body.push_str(&format!("assert({clause}) by (compute);\n"));
        }
        tactics.push(("tier0-compute", body));
    }

    // Tactic 5: Extensional equality (`=~=` and `=~~=`) — handles both `L == R` and `P ==> (L == R)`
    let mut ext_lines = Vec::new();
    let mut deep_ext_lines = Vec::new();
    for clause in &ensures_clauses {
        if let Some((lhs, rhs)) = split_top_level_eq(clause) {
            ext_lines.push(format!("assert(({lhs}) =~= ({rhs}));"));
            deep_ext_lines.push(format!("assert(({lhs}) =~~= ({rhs}));"));
        } else if let Some((cond, conseq)) = split_top_level_implies(clause) {
            if let Some((lhs, rhs)) = split_top_level_eq(&conseq) {
                ext_lines.push(format!("if {cond} {{ assert(({lhs}) =~= ({rhs})); }}"));
                deep_ext_lines.push(format!("if {cond} {{ assert(({lhs}) =~~= ({rhs})); }}"));
            }
        }
    }
    if !ext_lines.is_empty() {
        tactics.push((
            "tier0-ext-eq",
            format!("{existing_prefix}{seq_filter_reveal}{}", ext_lines.join("\n")),
        ));
        tactics.push((
            "tier0-std-broadcast-ext-eq",
            format!(
                "{existing_prefix}{seq_filter_reveal}broadcast use vstd::seq_lib::group_seq_properties, vstd::seq::group_seq_lemmas, vstd::set_lib::group_set_properties, vstd::set_lib::group_set_lib_default, vstd::map_lib::group_map_properties, vstd::map_lib::group_map_extra, vstd::multiset::group_multiset_properties;\n{}",
                ext_lines.join("\n")
            ),
        ));
        tactics.push((
            "tier0-deep-ext-eq",
            format!(
                "{existing_prefix}{seq_filter_reveal}broadcast use vstd::seq_lib::group_seq_properties, vstd::seq::group_seq_lemmas, vstd::set_lib::group_set_properties, vstd::map_lib::group_map_properties;\n{}",
                deep_ext_lines.join("\n")
            ),
        ));
    } else {
        // Comprehensive vstd broadcast groups even when goal is not a top-level equality
        // (e.g. `.finite()`, `.contains(...)`, `forall|...| ...`)
        tactics.push((
            "tier0-vstd-full-groups",
            format!(
                "{existing_prefix}{seq_filter_reveal}broadcast use vstd::seq_lib::group_seq_properties, vstd::seq::group_seq_lemmas, vstd::set_lib::group_set_properties, vstd::set_lib::group_set_lib_default, vstd::map_lib::group_map_properties, vstd::map_lib::group_map_extra, vstd::multiset::group_multiset_properties;\n"
            ),
        ));
    }

    // Tactic 6: Auto-reveal local `#[verifier::opaque]` spec functions
    if !opaque_specs.is_empty() {
        let mut body = existing_prefix.clone();
        for sp in &opaque_specs {
            body.push_str(&format!("reveal({sp});\n"));
        }
        body.push_str(
            "broadcast use vstd::seq_lib::group_seq_properties, vstd::set_lib::group_set_properties, vstd::map_lib::group_map_properties;\n",
        );
        if !ext_lines.is_empty() {
            body.push_str(&ext_lines.join("\n"));
        }
        tactics.push(("tier0-opaque-reveal", body));
    }

    // Tactic 7: Dynamic `VstdIndex` broadcast lemma injection (zero-leakage stdlib search)
    let vstd_hits = vstd_index.search(original_code, 8);
    let broadcast_paths: Vec<String> = vstd_hits
        .iter()
        .filter(|h| h.lemma.is_broadcast && h.lemma.impl_type.is_none())
        .take(3)
        .map(|h| h.lemma.full_path())
        .collect();
    if !broadcast_paths.is_empty() {
        let mut body = format!(
            "{existing_prefix}{seq_filter_reveal}broadcast use {};\n",
            broadcast_paths.join(", ")
        );
        if !ext_lines.is_empty() {
            body.push_str(&ext_lines.join("\n"));
        } else {
            for clause in &ensures_clauses {
                body.push_str(&format!("assert({clause});\n"));
            }
        }
        tactics.push(("tier0-vstd-broadcast-rag", body));
    }

    // Tactic 8: Biconditional `<==>` directional split + extensionality
    if ensures_raw.contains("<==>") {
        let mut iff_lines = Vec::new();
        for clause in &ensures_clauses {
            if let Some((lhs, rhs)) = split_top_level_iff(clause) {
                iff_lines.push(format!(
                    "if {lhs} {{ assert({rhs}); }}\nif {rhs} {{ assert({lhs}); }}"
                ));
            }
        }
        if !iff_lines.is_empty() {
            let body = format!(
                "{existing_prefix}broadcast use vstd::seq_lib::group_seq_properties, vstd::set_lib::group_set_properties, vstd::map_lib::group_map_properties;\n{}\n",
                iff_lines.join("\n")
            );
            tactics.push(("tier0-iff-split", body));
        }
    }

    // Tactic 9: Universal quantifier witness introduction (`assert forall|...| P implies Q by { ... }`)
    let mut forall_lines = Vec::new();
    for clause in &ensures_clauses {
        if let Some((binders, lhs, rhs)) = split_forall_implies(clause) {
            let inner = if let Some((el, er)) = split_top_level_eq(&rhs) {
                format!("assert(({el}) =~= ({er}));")
            } else {
                String::new()
            };
            forall_lines.push(format!(
                "assert forall|{binders}| {lhs} implies {rhs} by {{\n    {inner}\n}};"
            ));
        }
    }
    if !forall_lines.is_empty() {
        tactics.push((
            "tier0-forall-intro",
            format!(
                "{existing_prefix}{seq_filter_reveal}broadcast use vstd::seq_lib::group_seq_properties, vstd::set_lib::group_set_properties, vstd::map_lib::group_map_properties;\n{}",
                forall_lines.join("\n")
            ),
        ));
    }

    let mut out = Vec::new();
    for (name, body) in tactics.into_iter().take(16) {
        if let Ok(patched) = patch_verus_fn_body(original_code, &tfn.name, &body) {
            // Double-check our own Delta Zero-Cheat + Spec Preservation Gate before invoking Verus!
            let gate_ok = audit_verus_candidate_delta(original_code, &patched, &GatePolicy::default())
                .map(|v| v.is_empty())
                .unwrap_or(false);
            let spec_ok = audit_verus_spec_preservation(original_code, &patched)
                .map(|v| v.is_empty())
                .unwrap_or(false);
            if gate_ok && spec_ok {
                out.push(Tier0Candidate {
                    tactic_name: name.to_string(),
                    candidate_code: patched,
                });
            }
        }
    }
    out
}

/// Executes all Tier-0 deterministic Verus proof tactics **in parallel across CPU cores** via Rayon
/// at `$0.00` token cost before invoking any LLM.
pub fn run_tier0_verus_parallel(
    original_code: &str,
    task_name: &str,
    rlimit: u32,
    vstd_index: &VstdIndex,
    tmp_dir: &Path,
) -> Tier0Outcome {
    let candidates = generate_tier0_verus_candidates(original_code, vstd_index);
    let tactics_tried = candidates.len();
    if candidates.is_empty() {
        return Tier0Outcome {
            solved: false,
            winning_tactic: None,
            verified_code: None,
            report: None,
            tactics_tried: 0,
        };
    }

    // Use a fast rlimit cap for Tier-0 screening so deterministic checks finish in ~1-2s
    let fast_rlimit = rlimit.min(15);
    let safe_task_name = Path::new(task_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("task.rs");

    let results: Vec<(Tier0Candidate, Option<VerusReport>)> = candidates
        .into_par_iter()
        .enumerate()
        .map(|(i, cand)| {
            let p = tmp_dir.join(format!("tier0_{i}_{safe_task_name}"));
            if fs::write(&p, &cand.candidate_code).is_err() {
                return (cand, None);
            }
            let rep = run_verus(&p, None, fast_rlimit, None).ok();
            let _ = fs::remove_file(&p);
            (cand, rep)
        })
        .collect();

    for (cand, rep_opt) in results {
        if let Some(rep) = rep_opt {
            if rep.verified {
                return Tier0Outcome {
                    solved: true,
                    winning_tactic: Some(cand.tactic_name),
                    verified_code: Some(cand.candidate_code),
                    report: Some(rep),
                    tactics_tried,
                };
            }
        }
    }

    Tier0Outcome {
        solved: false,
        winning_tactic: None,
        verified_code: None,
        report: None,
        tactics_tried,
    }
}

/// Returns true if a `|` at the current position can open a Verus quantifier/closure binder
/// (rather than being a bitwise OR operator like `x | y`).
fn can_open_binder_pipe(prefix: &str) -> bool {
    let trimmed = prefix.trim_end();
    if trimmed.is_empty() {
        return true;
    }
    let last_char = trimmed.chars().next_back().unwrap_or(' ');
    if matches!(
        last_char,
        '(' | '[' | '{' | ',' | '=' | '>' | '<' | '!' | '&' | '|' | ';' | ':'
    ) {
        return true;
    }
    if last_char.is_ascii_alphanumeric() || last_char == '_' {
        let word_start = trimmed
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .map(|idx| idx + 1)
            .unwrap_or(0);
        let word = &trimmed[word_start..];
        return matches!(word, "forall" | "exists" | "choose" | "move");
    }
    false
}

fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    loop {
        if !(cur.starts_with('(') && cur.ends_with(')')) {
            return cur;
        }
        let bytes = cur.as_bytes();
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 && i + 1 < bytes.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            cur = cur[1..cur.len() - 1].trim();
        } else {
            return cur;
        }
    }
}

fn split_top_level_commas(exprs: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_pipes = false;
    let chars: Vec<char> = exprs.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        match ch {
            '|' => {
                // Skip logical `||` without toggling binder-pipe state
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    cur.push('|');
                    cur.push('|');
                    i += 2;
                    continue;
                }
                if depth == 0 {
                    if in_pipes {
                        in_pipes = false;
                    } else if can_open_binder_pipe(&cur) {
                        in_pipes = true;
                    }
                }
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ',' if depth == 0 && !in_pipes => {
                let t = cur.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
        i += 1;
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

fn split_top_level_iff(clause: &str) -> Option<(String, String)> {
    let trimmed = strip_outer_parens(clause);
    if trimmed.starts_with("forall") || trimmed.starts_with("exists") {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'<' if depth == 0
                && bytes[i + 1] == b'='
                && bytes[i + 2] == b'='
                && bytes[i + 3] == b'>' =>
            {
                let lhs = trimmed[..i].trim().to_string();
                let rhs = trimmed[i + 4..].trim().to_string();
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs, rhs));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_implies(clause: &str) -> Option<(String, String)> {
    let trimmed = strip_outer_parens(clause);
    if trimmed.starts_with("forall") || trimmed.starts_with("exists") || trimmed.contains("<==>") {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'=' if depth == 0 && bytes[i + 1] == b'=' && bytes[i + 2] == b'>' => {
                let lhs = trimmed[..i].trim().to_string();
                let rhs = trimmed[i + 3..].trim().to_string();
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs, rhs));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_forall_implies(clause: &str) -> Option<(String, String, String)> {
    let trimmed = strip_outer_parens(clause);
    let rest = trimmed
        .strip_prefix("forall")?
        .trim_start()
        .strip_prefix('|')?;
    let end_pipe = rest.find('|')?;
    let binders = rest[..end_pipe].trim().to_string();
    let body = strip_outer_parens(&rest[end_pipe + 1..]);
    let (lhs, rhs) = split_top_level_implies(body)?;
    Some((binders, lhs, rhs))
}

fn split_top_level_eq(clause: &str) -> Option<(String, String)> {
    let clause = strip_outer_parens(clause);
    // Avoid splitting `<==>` or `==>` or `!=` or `<=` or `>=`
    if clause.contains("<==>") || clause.contains("==>") {
        return None;
    }
    let bytes = clause.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'=' if depth == 0 && bytes[i + 1] == b'=' => {
                let prev = if i > 0 { bytes[i - 1] } else { b' ' };
                let next = if i + 2 < bytes.len() { bytes[i + 2] } else { b' ' };
                if prev != b'!'
                    && prev != b'<'
                    && prev != b'>'
                    && prev != b'='
                    && next != b'='
                    && next != b'>'
                {
                    let lhs = clause[..i].trim().to_string();
                    let rhs = clause[i + 2..].trim().to_string();
                    if !lhs.is_empty() && !rhs.is_empty() {
                        return Some((lhs, rhs));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_top_level_commas_handles_bitwise_or_and_quantifier_binders() {
        let clauses = split_top_level_commas(
            "x | y == z, forall|a: int, b: int| a + b == b + a, p || q",
        );
        assert_eq!(
            clauses,
            vec![
                "x | y == z",
                "forall|a: int, b: int| a + b == b + a",
                "p || q"
            ]
        );
    }

    #[test]
    fn split_top_level_iff_ignores_quantified_and_parenthesized_inner_iff() {
        assert_eq!(
            split_top_level_iff("forall|x: int| (p(x) <==> q(x))"),
            None
        );
        assert_eq!(
            split_top_level_iff("(a && b) <==> (c || d)"),
            Some(("(a && b)".to_string(), "(c || d)".to_string()))
        );
    }

    #[test]
    fn split_forall_implies_handles_parenthesized_body() {
        let parsed = split_forall_implies("forall|i: int| (0 <= i < n ==> a[i] == b[i])")
            .expect("should parse parenthesized forall implies");
        assert_eq!(parsed.0, "i: int");
        assert_eq!(parsed.1, "0 <= i < n");
        assert_eq!(parsed.2, "a[i] == b[i]");
    }
}
