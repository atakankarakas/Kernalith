use anyhow::Result;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprCall, ExprUnsafe, ItemFn, Lit};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateViolation {
    pub rule_id: String,
    pub severity: Severity,
    pub function: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatePolicy {
    pub require_cover_with_assume: bool,
    pub forbid_unsafe_in_proofs: bool,
    pub forbid_external_body: bool,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            require_cover_with_assume: true,
            forbid_unsafe_in_proofs: false,
            forbid_external_body: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateReport {
    pub passed: bool,
    pub harnesses_checked: usize,
    pub violations: Vec<GateViolation>,
}

fn attr_is_kani_proof(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("kani::proof")
}

fn attr_is_external_body(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("verifier::external_body")
        || text.contains("verifier::external")
        || text.contains("verifier::trusted")
}

fn expr_is_bool_false(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Lit(syn::ExprLit {
            lit: Lit::Bool(b),
            ..
        }) if !b.value
    )
}

fn path_string(expr: &Expr) -> String {
    expr.to_token_stream().to_string().replace(' ', "")
}

struct FnAuditor<'a> {
    fn_name: String,
    is_proof_harness: bool,
    policy: &'a GatePolicy,
    assume_count: usize,
    cover_count: usize,
    violations: &'a mut Vec<GateViolation>,
}

impl<'ast, 'a> Visit<'ast> for FnAuditor<'a> {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let callee = path_string(&node.func);

        // Rule KRN-001: Forbid assume(false) / kani::assume(false) / admit()
        if callee == "admit" || callee.ends_with("::admit") {
            self.violations.push(GateViolation {
                rule_id: "KRN-001".into(),
                severity: Severity::Error,
                function: self.fn_name.clone(),
                message: "Forbidden `admit()` call detected: proof bypass is strictly prohibited."
                    .into(),
            });
        }

        if callee == "assume" || callee.ends_with("::assume") {
            self.assume_count += 1;
            if let Some(first_arg) = node.args.first() {
                if expr_is_bool_false(first_arg) {
                    self.violations.push(GateViolation {
                        rule_id: "KRN-002".into(),
                        severity: Severity::Error,
                        function: self.fn_name.clone(),
                        message: "Forbidden `assume(false)` detected: makes any assertion vacuously true.".into(),
                    });
                }
            }
        }

        if callee == "cover" || callee.ends_with("::cover") {
            self.cover_count += 1;
        }

        visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let mac = node
            .path
            .to_token_stream()
            .to_string()
            .replace(' ', "");

        if mac.ends_with("cover") {
            self.cover_count += 1;
        }

        if self.is_proof_harness
            && (mac == "todo" || mac == "unimplemented" || mac == "unreachable")
        {
            self.violations.push(GateViolation {
                rule_id: "KRN-003".into(),
                severity: Severity::Error,
                function: self.fn_name.clone(),
                message: format!(
                    "Forbidden `{mac}!()` inside proof harness: incomplete or dead proof branch."
                ),
            });
        }

        visit::visit_macro(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        if self.is_proof_harness && self.policy.forbid_unsafe_in_proofs {
            self.violations.push(GateViolation {
                rule_id: "KRN-006".into(),
                severity: Severity::Error,
                function: self.fn_name.clone(),
                message: "Unsafe block inside proof harness is forbidden by active policy.".into(),
            });
        }
        visit::visit_expr_unsafe(self, node);
    }
}

struct FileAuditor<'a> {
    policy: &'a GatePolicy,
    harnesses_checked: usize,
    violations: Vec<GateViolation>,
}

fn scan_verus_token_stream(
    tokens: proc_macro2::TokenStream,
    policy: &GatePolicy,
    violations: &mut Vec<GateViolation>,
    current_fn: &mut String,
) {
    let flat: Vec<proc_macro2::TokenTree> = tokens.into_iter().collect();
    let mut i = 0usize;
    while i < flat.len() {
        match &flat[i] {
            proc_macro2::TokenTree::Ident(id) => {
                let name = id.to_string();
                if name == "fn" {
                    if let Some(proc_macro2::TokenTree::Ident(next_id)) = flat.get(i + 1) {
                        *current_fn = next_id.to_string();
                    }
                } else if name == "admit" {
                    if matches!(flat.get(i + 1), Some(proc_macro2::TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Parenthesis)
                    {
                        violations.push(GateViolation {
                            rule_id: "KRN-101".into(),
                            severity: Severity::Error,
                            function: current_fn.clone(),
                            message: "Forbidden `admit()` inside `verus!` block: deductive proof bypass is strictly prohibited.".into(),
                        });
                    }
                } else if name == "assume" {
                    if matches!(flat.get(i + 1), Some(proc_macro2::TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Parenthesis)
                    {
                        violations.push(GateViolation {
                            rule_id: "KRN-102".into(),
                            severity: Severity::Error,
                            function: current_fn.clone(),
                            message: "Forbidden `assume(...)` inside `verus!` block: unproven assumption compromises soundness.".into(),
                        });
                    }
                } else if policy.forbid_external_body
                    && (name == "external_body" || name == "external" || name == "trusted")
                {
                    violations.push(GateViolation {
                        rule_id: "KRN-103".into(),
                        severity: Severity::Error,
                        function: current_fn.clone(),
                        message: format!(
                            "Forbidden Verus bypass attribute `{name}` inside `verus!` block."
                        ),
                    });
                }
            }
            proc_macro2::TokenTree::Group(g) => {
                scan_verus_token_stream(g.stream(), policy, violations, current_fn);
            }
            _ => {}
        }
        i += 1;
    }
}

impl<'ast, 'a> Visit<'ast> for FileAuditor<'a> {
    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        let mac_name = node
            .mac
            .path
            .to_token_stream()
            .to_string()
            .replace(' ', "");
        if mac_name == "verus" || mac_name.ends_with("::verus") {
            self.harnesses_checked += 1;
            let mut cur_fn = "<verus!>".to_string();
            scan_verus_token_stream(
                node.mac.tokens.clone(),
                self.policy,
                &mut self.violations,
                &mut cur_fn,
            );
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let fn_name = node.sig.ident.to_string();
        let is_proof = node.attrs.iter().any(attr_is_kani_proof);

        if self.policy.forbid_external_body && node.attrs.iter().any(attr_is_external_body) {
            self.violations.push(GateViolation {
                rule_id: "KRN-004".into(),
                severity: Severity::Error,
                function: fn_name.clone(),
                message: "Forbidden `#[verifier::external_body]` / `trusted` bypass attribute detected.".into(),
            });
        }

        if is_proof {
            self.harnesses_checked += 1;
        }

        let mut fn_auditor = FnAuditor {
            fn_name: fn_name.clone(),
            is_proof_harness: is_proof,
            policy: self.policy,
            assume_count: 0,
            cover_count: 0,
            violations: &mut self.violations,
        };
        fn_auditor.visit_block(&node.block);

        let assume_count = fn_auditor.assume_count;
        let cover_count = fn_auditor.cover_count;

        // Rule KRN-005: Any Kani proof harness using `kani::assume(...)` MUST contain
        // at least one `kani::cover!` reachability probe so contradictory assumptions cannot hide.
        if is_proof
            && self.policy.require_cover_with_assume
            && assume_count > 0
            && cover_count == 0
        {
            self.violations.push(GateViolation {
                rule_id: "KRN-005".into(),
                severity: Severity::Error,
                function: fn_name,
                message: format!(
                    "Harness has {assume_count} `assume(...)` call(s) but ZERO `kani::cover!` reachability probes. Add `kani::cover!(true)` after assumptions to prove non-vacuity."
                ),
            });
        }

        visit::visit_item_fn(self, node);
    }
}

/// Runs Kernalith's deterministic Zero-Cheat & Anti-Vacuous AST Gate on Rust source code.
pub fn audit_source(source: &str, policy: &GatePolicy) -> Result<GateReport> {
    let file: syn::File =
        crate::parse_rust_lenient(source, "Failed to parse Rust source for AST gate")?;

    let mut auditor = FileAuditor {
        policy,
        harnesses_checked: 0,
        violations: Vec::new(),
    };
    auditor.visit_file(&file);

    let has_errors = auditor
        .violations
        .iter()
        .any(|v| v.severity == Severity::Error);

    Ok(GateReport {
        passed: !has_errors,
        harnesses_checked: auditor.harnesses_checked,
        violations: auditor.violations,
    })
}

/// Ensures an AI proof candidate did NOT tamper with the signature of the original target function.
pub fn audit_spec_preservation(
    original_source: &str,
    candidate_source: &str,
    target_fn: &str,
) -> Result<Vec<GateViolation>> {
    let orig_file = crate::parse_rust_lenient(original_source, "Parse original source")?;
    let cand_file = crate::parse_rust_lenient(candidate_source, "Parse candidate source")?;

    let orig_sig = extract_fn_signature(&orig_file, target_fn);
    let cand_sig = extract_fn_signature(&cand_file, target_fn);

    let mut violations = Vec::new();
    match (orig_sig, cand_sig) {
        (Some(o), Some(c)) if o != c => {
            violations.push(GateViolation {
                rule_id: "KRN-007".into(),
                severity: Severity::Error,
                function: target_fn.to_string(),
                message: format!(
                    "Target function signature tampering detected!\n  Expected: {o}\n  Found:    {c}"
                ),
            });
        }
        (Some(_), None) => {
            violations.push(GateViolation {
                rule_id: "KRN-007".into(),
                severity: Severity::Error,
                function: target_fn.to_string(),
                message: "Target function was deleted or renamed in candidate source!".into(),
            });
        }
        _ => {}
    }

    Ok(violations)
}

/// Extracts normalized Verus function signatures + `requires`/`ensures` headers (up to `{`)
/// so an AI proof candidate cannot silently weaken, delete, or alter locked specifications.
pub fn audit_verus_spec_preservation(
    original_source: &str,
    candidate_source: &str,
) -> Result<Vec<GateViolation>> {
    let orig_headers = extract_verus_headers(original_source);
    let cand_norm = normalize_ws(candidate_source);

    let mut violations = Vec::new();
    for (fn_name, header) in orig_headers {
        let norm_header = normalize_ws(&header);
        if !cand_norm.contains(&norm_header) {
            violations.push(GateViolation {
                rule_id: "KRN-104".into(),
                severity: Severity::Error,
                function: fn_name,
                message: format!(
                    "Verus specification tampering detected! Original signature/requires/ensures must remain verbatim:\n  Expected: {norm_header}"
                ),
            });
        }
    }
    Ok(violations)
}

fn normalize_ws(s: &str) -> String {
    if let Ok(ts) = s.parse::<proc_macro2::TokenStream>() {
        ts.to_string().split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }
}

fn extract_verus_headers(source: &str) -> Vec<(String, String)> {
    // Line-oriented extraction of `fn <name> ... requires/ensures ... {` blocks inside verus!
    let mut results = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        let is_fn_start = (trimmed.contains("proof fn ")
            || trimmed.contains("exec fn ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn "))
            && !trimmed.contains("fn main");
        if is_fn_start {
            let fn_name = trimmed
                .split("fn ")
                .nth(1)
                .and_then(|rest| rest.split(|c: char| c == '(' || c == '<' || c.is_whitespace()).next())
                .unwrap_or("unknown")
                .to_string();

            let mut buf = String::new();
            let mut has_spec = false;
            let mut j = i;
            while j < lines.len() {
                let l = lines[j];
                // Strip single-line comments before checking for body `{`
                let code_part = l.split("//").next().unwrap_or("");
                if code_part.contains("requires") || code_part.contains("ensures") {
                    has_spec = true;
                }
                if let Some(brace_pos) = code_part.find('{') {
                    buf.push_str(&code_part[..brace_pos]);
                    buf.push(' ');
                    break;
                } else {
                    buf.push_str(code_part);
                    buf.push(' ');
                }
                j += 1;
            }
            if has_spec && !buf.trim().is_empty() {
                results.push((fn_name, buf.trim().to_string()));
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    results
}

fn extract_fn_signature(file: &syn::File, target_fn: &str) -> Option<String> {
    for item in &file.items {
        match item {
            syn::Item::Fn(f) if f.sig.ident == target_fn => {
                return Some(f.sig.to_token_stream().to_string());
            }
            syn::Item::Impl(imp) => {
                for m in &imp.items {
                    if let syn::ImplItem::Fn(mf) = m {
                        if mf.sig.ident == target_fn {
                            return Some(mf.sig.to_token_stream().to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_assume_false_and_missing_cover() {
        let bad = r#"
#[kani::proof]
fn sneaky_slop() {
    let x: u32 = kani::any();
    kani::assume(false);
    assert!(x == 999);
}

#[kani::proof]
fn unguarded_assume() {
    let x: u32 = kani::any();
    kani::assume(x > 10 && x < 5);
    assert!(x == 0);
}
"#;
        let report = audit_source(bad, &GatePolicy::default()).unwrap();
        assert!(!report.passed);
        assert!(report.violations.iter().any(|v| v.rule_id == "KRN-002"));
        assert!(report.violations.iter().any(|v| v.rule_id == "KRN-005"));
    }

    #[test]
    fn accepts_clean_harness_with_cover() {
        let good = r#"
#[kani::proof]
fn clean_proof() {
    let x: u32 = kani::any();
    kani::assume(x < 100);
    kani::cover!(x == 50);
    assert!(x + 1 <= 100);
}
"#;
        let report = audit_source(good, &GatePolicy::default()).unwrap();
        assert!(report.passed, "violations: {:?}", report.violations);
        assert_eq!(report.harnesses_checked, 1);
    }

    #[test]
    fn catches_verus_admit_and_external_body() {
        let bad_verus = r#"
verus! {
    #[verifier::external_body]
    pub fn cheat_fn(x: u32) -> (r: u32) ensures r == x + 1 {
        proof { admit(); }
        x
    }
}
"#;
        let report = audit_source(bad_verus, &GatePolicy::default()).unwrap();
        assert!(!report.passed);
        assert!(report.violations.iter().any(|v| v.rule_id == "KRN-101"));
        assert!(report.violations.iter().any(|v| v.rule_id == "KRN-103"));
    }

    #[test]
    fn catches_verus_spec_tampering() {
        let orig = r#"
verus! {
    proof fn div2(x: u64, y: int)
        requires y > 0,
        ensures x as int / (y * 2) == (x as int / y) / 2,
    {}
}
"#;
        let weakened = r#"
verus! {
    proof fn div2(x: u64, y: int)
        requires y > 0,
        ensures true,
    {}
}
"#;
        let viols = audit_verus_spec_preservation(orig, weakened).unwrap();
        assert!(viols.iter().any(|v| v.rule_id == "KRN-104"));
        let intact = audit_verus_spec_preservation(orig, orig).unwrap();
        assert!(intact.is_empty());
    }
}
