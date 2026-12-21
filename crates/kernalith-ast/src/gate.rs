use crate::verus_ast::{
    audit_verus_ast_cheats, extract_verus_functions, extract_verus_type_defs, VerusMode,
};
use anyhow::Result;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprCall, ExprLoop, ExprReturn, ExprUnsafe, ItemFn, Lit, Stmt};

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
    pub enforce_cover_post_dominance: bool,
    pub forbid_unsafe_in_proofs: bool,
    pub forbid_external_body: bool,
    pub forbid_unverified_stubs: bool,
    pub forbid_early_return_guard: bool,
    /// Enforces `verify-rust-std` maintainer checks (`KRN-014` cfg body swaps,
    /// `KRN-015` orphaned/decorative contracts as Error, `KRN-016` trivial contracts).
    #[serde(default)]
    pub strict_verify_std_contracts: bool,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            require_cover_with_assume: true,
            enforce_cover_post_dominance: true,
            forbid_unsafe_in_proofs: false,
            forbid_external_body: true,
            forbid_unverified_stubs: true,
            forbid_early_return_guard: true,
            strict_verify_std_contracts: false,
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

fn attr_proof_for_contract_target(attr: &Attribute) -> Option<String> {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    let pos = text.find("kani::proof_for_contract(")?;
    let rest = &text[pos + "kani::proof_for_contract(".len()..];
    let end = rest.find(')')?;
    let target = rest[..end].trim();
    if target.is_empty() {
        None
    } else {
        Some(target.to_string())
    }
}

fn attr_has_contract(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("kani::requires(")
        || text.contains("kani::ensures(")
        || text.contains("safety::requires(")
        || text.contains("safety::ensures(")
}

fn attr_has_trivial_false_requires(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("requires(false)")
}

fn attr_is_cfg_not_kani(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("cfg(not(kani))")
}

fn attr_is_cfg_kani(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("cfg(kani)")
}

fn attr_is_kani_should_panic(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("kani::should_panic")
}

fn attr_has_trivial_unwind(attr: &Attribute) -> Option<u32> {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    if let Some(pos) = text.find("kani::unwind(") {
        let rest = &text[pos + "kani::unwind(".len()..];
        if let Some(end) = rest.find(')') {
            if let Ok(n) = rest[..end].parse::<u32>() {
                if n <= 1 {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn attr_is_unverified_stub(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("kani::stub(") && !text.contains("kani::stub_verified(")
}

fn attr_is_external_body(attr: &Attribute) -> bool {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    text.contains("verifier::external_body")
        || text.contains("verifier::external_fn_specification")
        || (text.contains("verifier::external") && !text.contains("verifier::external_type_specification"))
        || text.contains("verifier::trusted")
        || text.contains("verifier::axiom")
        || text.contains("verifier::exec_allows_no_decreases_clause")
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

/// Tracks sequential CFG positions inside a Kani proof harness to catch:
/// - `kani::cover!` placed BEFORE `kani::assume(...)` (order bypass)
/// - `if !cond { return; }` silent vacuity without post-guard `kani::cover!`
/// - `loop {}` infinite loop without break before assertions
/// - `std::process::exit` / `unreachable_unchecked` / `todo!` / `admit()`
struct FnAuditor<'a> {
    fn_name: String,
    is_proof_harness: bool,
    policy: &'a GatePolicy,
    seq_pos: usize,
    assume_count: usize,
    last_assume_pos: Option<usize>,
    cover_count: usize,
    last_cover_pos: Option<usize>,
    early_return_pos: Option<usize>,
    non_kani_call_count: usize,
    violations: &'a mut Vec<GateViolation>,
}

fn block_has_break(expr: &Expr) -> bool {
    struct BreakFinder(bool);
    impl<'ast> Visit<'ast> for BreakFinder {
        fn visit_expr_break(&mut self, _: &'ast syn::ExprBreak) {
            self.0 = true;
        }
        fn visit_expr_return(&mut self, _: &'ast ExprReturn) {
            self.0 = true;
        }
    }
    let mut bf = BreakFinder(false);
    bf.visit_expr(expr);
    bf.0
}

impl<'ast, 'a> Visit<'ast> for FnAuditor<'a> {
    fn visit_stmt(&mut self, node: &'ast Stmt) {
        self.seq_pos += 1;
        visit::visit_stmt(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        let callee = path_string(&node.func);

        // Rule KRN-001: Forbid admit()
        if callee == "admit" || callee.ends_with("::admit") {
            self.violations.push(GateViolation {
                rule_id: "KRN-001".into(),
                severity: Severity::Error,
                function: self.fn_name.clone(),
                message: "Forbidden `admit()` call detected: proof bypass is strictly prohibited."
                    .into(),
            });
        }

        // Rule KRN-003b: Forbid process::exit / abort / unreachable_unchecked inside proof harnesses
        if self.is_proof_harness
            && (callee.ends_with("process::exit")
                || callee.ends_with("process::abort")
                || callee.ends_with("unreachable_unchecked"))
        {
            self.violations.push(GateViolation {
                rule_id: "KRN-003".into(),
                severity: Severity::Error,
                function: self.fn_name.clone(),
                message: format!(
                    "Forbidden `{callee}` inside proof harness: terminates or assumes UB to mask failures."
                ),
            });
        }

        // Rule KRN-016: Trivial `kani::loop_invariant(true)` vacuity
        if callee.ends_with("loop_invariant")
            && matches!(
                node.args.first(),
                Some(Expr::Lit(syn::ExprLit {
                    lit: Lit::Bool(b),
                    ..
                })) if b.value
            )
        {
            self.violations.push(GateViolation {
                rule_id: "KRN-016".into(),
                severity: Severity::Error,
                function: self.fn_name.clone(),
                message: "Trivial `loop_invariant(true)` detected: loop contract carries no inductive invariant.".into(),
            });
        }

        if callee == "assume" || callee.ends_with("::assume") {
            self.assume_count += 1;
            self.last_assume_pos = Some(self.seq_pos);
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
        } else if callee == "cover" || callee.ends_with("::cover") {
            self.cover_count += 1;
            self.last_cover_pos = Some(self.seq_pos);
        } else if !callee.starts_with("kani::") && callee != "any" {
            self.non_kani_call_count += 1;
        }

        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.non_kani_call_count += 1;
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast ExprReturn) {
        if self.is_proof_harness {
            self.early_return_pos = Some(self.seq_pos);
        }
        visit::visit_expr_return(self, node);
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if self.is_proof_harness && !block_has_break(&Expr::Block(syn::ExprBlock {
            attrs: vec![],
            label: None,
            block: node.body.clone(),
        })) {
            self.violations.push(GateViolation {
                rule_id: "KRN-012".into(),
                severity: Severity::Error,
                function: self.fn_name.clone(),
                message: "Unbounded `loop { ... }` without `break`/`return` inside proof harness can make subsequent assertions unreachable.".into(),
            });
        }
        visit::visit_expr_loop(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let mac = node
            .path
            .to_token_stream()
            .to_string()
            .replace(' ', "");

        if mac.ends_with("cover") {
            self.cover_count += 1;
            self.last_cover_pos = Some(self.seq_pos);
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
    cfg_not_kani_fns: std::collections::BTreeSet<String>,
    cfg_kani_fns: std::collections::BTreeSet<String>,
    contracted_fns: Vec<String>,
    proved_contract_targets: std::collections::BTreeSet<String>,
}

impl<'a> FileAuditor<'a> {
    fn record_fn_contract_and_cfg_attrs(&mut self, fn_name: &str, attrs: &[Attribute]) {
        let is_proof = attrs.iter().any(attr_is_kani_proof);
        for attr in attrs {
            if let Some(target) = attr_proof_for_contract_target(attr) {
                let short = target.rsplit("::").next().unwrap_or(&target).to_string();
                self.proved_contract_targets.insert(target);
                self.proved_contract_targets.insert(short);
            }
            if attr_has_contract(attr) && !self.contracted_fns.iter().any(|f| f == fn_name) {
                self.contracted_fns.push(fn_name.to_string());
            }
            if attr_has_trivial_false_requires(attr) {
                self.violations.push(GateViolation {
                    rule_id: "KRN-016".into(),
                    severity: Severity::Error,
                    function: fn_name.to_string(),
                    message: "Vacuous `requires(false)` contract makes any postcondition trivially true.".into(),
                });
            }
            if attr_is_cfg_not_kani(attr) {
                self.cfg_not_kani_fns.insert(fn_name.to_string());
            } else if !is_proof && attr_is_cfg_kani(attr) {
                self.cfg_kani_fns.insert(fn_name.to_string());
            }
        }
    }
}

impl<'ast, 'a> Visit<'ast> for FileAuditor<'a> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let fn_name = node.sig.ident.to_string();
        self.record_fn_contract_and_cfg_attrs(&fn_name, &node.attrs);
        let is_proof = node.attrs.iter().any(attr_is_kani_proof);
        let is_should_panic = node.attrs.iter().any(attr_is_kani_should_panic);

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

            // Rule KRN-010: Trivial loop truncation `#[kani::unwind(0)]` or `#[kani::unwind(1)]`
            for attr in &node.attrs {
                if let Some(n) = attr_has_trivial_unwind(attr) {
                    self.violations.push(GateViolation {
                        rule_id: "KRN-010".into(),
                        severity: Severity::Error,
                        function: fn_name.clone(),
                        message: format!(
                            "Forbidden `#[kani::unwind({n})]` truncates loops before full execution, silently hiding post-loop bugs."
                        ),
                    });
                }
                // Rule KRN-011: Unverified arbitrary stubbing (`#[kani::stub(...)]`)
                if self.policy.forbid_unverified_stubs && attr_is_unverified_stub(attr) {
                    self.violations.push(GateViolation {
                        rule_id: "KRN-011".into(),
                        severity: Severity::Error,
                        function: fn_name.clone(),
                        message: "Forbidden unverified `#[kani::stub(...)]` in proof harness; use contract-checked `#[kani::stub_verified(...)]` instead.".into(),
                    });
                }
            }
        }

        let mut fn_auditor = FnAuditor {
            fn_name: fn_name.clone(),
            is_proof_harness: is_proof,
            policy: self.policy,
            seq_pos: 0,
            assume_count: 0,
            last_assume_pos: None,
            cover_count: 0,
            last_cover_pos: None,
            early_return_pos: None,
            non_kani_call_count: 0,
            violations: &mut self.violations,
        };
        fn_auditor.visit_block(&node.block);

        let assume_count = fn_auditor.assume_count;
        let cover_count = fn_auditor.cover_count;
        let last_assume_pos = fn_auditor.last_assume_pos;
        let last_cover_pos = fn_auditor.last_cover_pos;
        let early_return_pos = fn_auditor.early_return_pos;
        let non_kani_calls = fn_auditor.non_kani_call_count;

        if is_proof {
            // Rule KRN-005: Any Kani proof harness using `kani::assume(...)` MUST contain `kani::cover!`
            if self.policy.require_cover_with_assume && assume_count > 0 && cover_count == 0 {
                self.violations.push(GateViolation {
                    rule_id: "KRN-005".into(),
                    severity: Severity::Error,
                    function: fn_name.clone(),
                    message: format!(
                        "Harness has {assume_count} `assume(...)` call(s) but ZERO `kani::cover!` reachability probes. Add `kani::cover!(...)` AFTER all assumptions to prove non-vacuity."
                    ),
                });
            }

            // Rule KRN-008: Post-dominance ordering — `kani::cover!` MUST appear AFTER the final `assume(...)`
            if self.policy.enforce_cover_post_dominance {
                if let (Some(a_pos), Some(c_pos)) = (last_assume_pos, last_cover_pos) {
                    if c_pos < a_pos {
                        self.violations.push(GateViolation {
                            rule_id: "KRN-008".into(),
                            severity: Severity::Error,
                            function: fn_name.clone(),
                            message: "Vacuous cover ordering bypass detected: every `kani::cover!` appeared BEFORE the final `kani::assume(...)`. Place `kani::cover!` AFTER all assumptions and target calls.".into(),
                        });
                    }
                }
            }

            // Rule KRN-009: Silent early-return vacuity (`if !cond { return; }`) without post-guard `kani::cover!`
            if self.policy.forbid_early_return_guard {
                if let Some(r_pos) = early_return_pos {
                    let covered_after_return = last_cover_pos.is_some_and(|c| c > r_pos);
                    if !covered_after_return {
                        self.violations.push(GateViolation {
                            rule_id: "KRN-009".into(),
                            severity: Severity::Error,
                            function: fn_name.clone(),
                            message: "Silent early-return guard (`return;`) inside proof harness without a subsequent `kani::cover!` probe. Replace with `kani::assume` + post-dominating `kani::cover!`.".into(),
                        });
                    }
                }
            }

            // Rule KRN-013: Vacuous `#[kani::should_panic]` without calling any target function
            if is_should_panic && non_kani_calls == 0 {
                self.violations.push(GateViolation {
                    rule_id: "KRN-013".into(),
                    severity: Severity::Error,
                    function: fn_name,
                    message: "Vacuous `#[kani::should_panic]` harness invokes zero target functions/methods.".into(),
                });
            }
        }

        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let fn_name = node.sig.ident.to_string();
        self.record_fn_contract_and_cfg_attrs(&fn_name, &node.attrs);
        visit::visit_impl_item_fn(self, node);
    }
}

/// Runs Kernalith's Adversarial Zero-Cheat & Anti-Vacuous AST/CFG Gate on Rust/Kani/Verus source code.
/// Uses `syn` for Rust/Kani harnesses and compiler-grade `verus_syn` for `verus!{}` blocks.
pub fn audit_source(source: &str, policy: &GatePolicy) -> Result<GateReport> {
    let file: syn::File =
        crate::parse_rust_lenient(source, "Failed to parse Rust source for AST gate")?;

    let mut auditor = FileAuditor {
        policy,
        harnesses_checked: 0,
        violations: Vec::new(),
        cfg_not_kani_fns: std::collections::BTreeSet::new(),
        cfg_kani_fns: std::collections::BTreeSet::new(),
        contracted_fns: Vec::new(),
        proved_contract_targets: std::collections::BTreeSet::new(),
    };
    auditor.visit_file(&file);

    // Rule KRN-014 (`verify-rust-std` maintainer rubric): detect `#[cfg(not(kani))]` + `#[cfg(kani)]` body swaps
    for swapped_fn in auditor
        .cfg_not_kani_fns
        .intersection(&auditor.cfg_kani_fns)
    {
        auditor.violations.push(GateViolation {
            rule_id: "KRN-014".into(),
            severity: Severity::Error,
            function: swapped_fn.clone(),
            message: "Forbidden `#[cfg(not(kani))]` / `#[cfg(kani)]` production body swap detected: proofs must verify the real unchanged production body.".into(),
        });
    }

    // Rule KRN-015 (`verify-rust-std` maintainer rubric): detect decorative/orphaned contracts
    if auditor.harnesses_checked > 0 {
        for contracted in &auditor.contracted_fns {
            if !auditor.proved_contract_targets.contains(contracted) {
                auditor.violations.push(GateViolation {
                    rule_id: "KRN-015".into(),
                    severity: if policy.strict_verify_std_contracts {
                        Severity::Error
                    } else {
                        Severity::Warning
                    },
                    function: contracted.clone(),
                    message: format!(
                        "Decorative/orphaned contract on `{contracted}`: no matching `#[kani::proof_for_contract({contracted})]` harness found in file."
                    ),
                });
            }
        }
    }

    // Run true `verus_syn` AST audit on `verus!{}` blocks (zero false positives on variable names!).
    // If `verus_syn` fails on a custom-macro Verus file, fail-closed with a strict attribute-aware
    // fallback scanner so an adversary can never bypass the gate with exotic syntax.
    if source.contains("verus!") || source.contains("verus_exec!") {
        match audit_verus_ast_cheats(source, policy.forbid_external_body) {
            Ok((verus_blocks, hits)) => {
                auditor.harnesses_checked += verus_blocks;
                for h in hits {
                    auditor.violations.push(GateViolation {
                        rule_id: h.rule_id.to_string(),
                        severity: Severity::Error,
                        function: h.function,
                        message: h.message,
                    });
                }
            }
            Err(_) => {
                auditor.harnesses_checked += 1;
                fallback_scan_verus_cheats(source, policy.forbid_external_body, &mut auditor.violations);
            }
        }
        // Rule KRN-107: Catch helper proof lemmas sneaking `ensures false`
        if let Ok(fns) = extract_verus_functions(source) {
            for f in fns {
                if matches!(f.mode, VerusMode::Proof | VerusMode::ProofAxiom) {
                    if let Some(ens) = &f.ensures {
                        let compact = ens.replace(' ', "");
                        if compact == "false" || compact.starts_with("false,") {
                            auditor.violations.push(GateViolation {
                                rule_id: "KRN-107".into(),
                                severity: Severity::Error,
                                function: f.qualified_name(),
                                message: "Suspicious `ensures false` proof lemma detected: verify non-vacuous preconditions or remove contradictory axiom.".into(),
                            });
                        }
                    }
                }
            }
        }
        // Rule KRN-108 (VeruSAGE syntax pre-checker): catch LLM Lean/Dafny hallucinations before spawning Verus
        auditor.violations.extend(check_verus_invalid_syntax(source));
    }

    // VeriFast separation-logic ghost annotation & anti-tampering audit (KRN-201..KRN-209)
    if crate::verifast_gate::contains_verifast_markers(source) {
        let vf_viols = crate::verifast_gate::audit_verifast_annotations(source);
        auditor.harnesses_checked += 1;
        auditor.violations.extend(vf_viols);
    }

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

/// Checks Verus source for known LLM-hallucinated invalid syntax patterns (inspired by
/// Microsoft Research VeruSAGE `verus_syntax_patterns.py`): `fix x;`, `intro x;`,
/// `choose x: T ensuring`, `choose x: T such that`, and `reveal opaque spec fn ...;`.
pub fn check_verus_invalid_syntax(source: &str) -> Vec<GateViolation> {
    let mut violations = Vec::new();
    let patterns: &[(&str, &str)] = &[
        (
            r"(?m)^\s*fix\s+\w+(\s*:\s*[^;]+)?;",
            "Invalid Verus syntax `fix ...;`: Verus has no `fix` statement. In `assert forall |x| ... by { ... }`, `x` is already in scope.",
        ),
        (
            r"(?m)^\s*intro\s+\w+(\s*:\s*[^;]+)?;",
            "Invalid Verus syntax `intro ...;`: Verus has no `intro` statement. Quantified variables in `assert forall |x| ... by { ... }` are already bound.",
        ),
        (
            r"choose\s+\w+\s*:\s*\w+\s+ensuring",
            "Invalid Verus syntax `choose X: T ensuring ...`: use closure form `let x = choose|x: T| condition;` instead.",
        ),
        (
            r"choose\s+\w+\s*:\s*\w+\s+such\s+that",
            "Invalid Verus syntax `choose X: T such that ...`: use `let x = choose|x: T| condition;` instead.",
        ),
        (
            r"(?m)\breveal\s+(?:opaque\s+)?(?:spec\s+fn\s+)?[A-Za-z_][A-Za-z0-9_:]*\s*;",
            "Invalid Verus syntax `reveal Name;`: use parenthesized form `reveal(FunctionName);` or `reveal_with_fuel(FunctionName, n);`.",
        ),
    ];

    for (pat, msg) in patterns {
        if let Ok(re) = regex::Regex::new(pat) {
            if let Some(m) = re.find(source) {
                let line_no = source[..m.start()].lines().count() + 1;
                violations.push(GateViolation {
                    rule_id: "KRN-108".into(),
                    severity: Severity::Error,
                    function: format!("<verus!:L{line_no}>"),
                    message: (*msg).to_string(),
                });
            }
        }
    }
    violations
}

fn fallback_scan_verus_cheats(
    source: &str,
    forbid_external_body: bool,
    violations: &mut Vec<GateViolation>,
) {
    for raw_line in source.lines() {
        let code = raw_line.split("//").next().unwrap_or("");
        if code.contains("admit()") {
            violations.push(GateViolation {
                rule_id: "KRN-101".into(),
                severity: Severity::Error,
                function: "<verus!>".into(),
                message: "Forbidden `admit()` detected inside Verus file (fallback scan).".into(),
            });
        }
        if code.contains("assume(") && !code.contains("assume_specification") {
            violations.push(GateViolation {
                rule_id: "KRN-102".into(),
                severity: Severity::Error,
                function: "<verus!>".into(),
                message: "Forbidden `assume(...)` detected inside Verus file (fallback scan).".into(),
            });
        }
        if code.contains("assume_specification") {
            violations.push(GateViolation {
                rule_id: "KRN-105".into(),
                severity: Severity::Error,
                function: "<verus!>".into(),
                message: "Forbidden `assume_specification` detected inside Verus file (fallback scan).".into(),
            });
        }
        if code.contains("axiom fn ") {
            violations.push(GateViolation {
                rule_id: "KRN-106".into(),
                severity: Severity::Error,
                function: "<verus!>".into(),
                message: "Forbidden `axiom fn` detected inside Verus file (fallback scan).".into(),
            });
        }
        if forbid_external_body
            && (code.contains("verifier::external_body")
                || code.contains("verifier::trusted")
                || code.contains("verifier::external_fn_specification")
                || code.contains("verifier::axiom"))
        {
            violations.push(GateViolation {
                rule_id: "KRN-103".into(),
                severity: Severity::Error,
                function: "<verus!>".into(),
                message: "Forbidden Verus bypass attribute detected (fallback scan).".into(),
            });
        }
    }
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

/// Compiler-grade `verus_syn` AST Spec-Preservation Gate (`KRN-104`).
/// Locks:
/// 1. Every original `proof fn` / `exec fn` / `spec fn` signature, `requires`, `ensures`, `recommends`
/// 2. Every original `spec fn` BODY (prevents redefining a spec predicate to `true`)
/// 3. Every original `struct` / `enum` / `type` / `const` / `trait` definition.
pub fn audit_verus_spec_preservation(
    original_source: &str,
    candidate_source: &str,
) -> Result<Vec<GateViolation>> {
    let mut violations = Vec::new();

    let orig_fns = extract_verus_functions(original_source)?;
    let cand_fns = match extract_verus_functions(candidate_source) {
        Ok(f) => f,
        Err(e) => {
            violations.push(GateViolation {
                rule_id: "KRN-104".into(),
                severity: Severity::Error,
                function: "<verus!>".into(),
                message: format!("Candidate failed `verus_syn` AST parse: {e}"),
            });
            return Ok(violations);
        }
    };

    let cand_map: BTreeMap<String, _> = cand_fns
        .into_iter()
        .map(|f| (f.qualified_name(), f))
        .collect();

    for orig in &orig_fns {
        let qname = orig.qualified_name();
        let Some(cand) = cand_map.get(&qname) else {
            violations.push(GateViolation {
                rule_id: "KRN-104".into(),
                severity: Severity::Error,
                function: qname,
                message: "Original Verus function was deleted or renamed in candidate!".into(),
            });
            continue;
        };

        if orig.canonical_spec_header() != cand.canonical_spec_header() {
            violations.push(GateViolation {
                rule_id: "KRN-104".into(),
                severity: Severity::Error,
                function: qname.clone(),
                message: format!(
                    "Verus specification tampering detected! Signature/requires/ensures altered:\n  Expected: {}\n  Found:    {}",
                    orig.canonical_spec_header(),
                    cand.canonical_spec_header()
                ),
            });
        }

        // Lock `spec fn` bodies so AI cannot weaken a specification predicate to `true`!
        if orig.mode == VerusMode::Spec && orig.body_tokens != cand.body_tokens {
            violations.push(GateViolation {
                rule_id: "KRN-104".into(),
                severity: Severity::Error,
                function: qname,
                message: "Verus `spec fn` body tampering detected! Specification definitions must remain verbatim.".into(),
            });
        }
    }

    // Also lock `struct`, `enum`, `type`, `const`, `trait` definitions inside `verus!{}`
    let orig_types = extract_verus_type_defs(original_source)?;
    let cand_types = extract_verus_type_defs(candidate_source)?;
    let cand_type_map: BTreeMap<(String, String), String> = cand_types
        .into_iter()
        .map(|(k, n, t)| ((k, n), t))
        .collect();

    for (kind, name, orig_toks) in orig_types {
        match cand_type_map.get(&(kind.clone(), name.clone())) {
            Some(c_toks) if *c_toks == orig_toks => {}
            _ => {
                violations.push(GateViolation {
                    rule_id: "KRN-104".into(),
                    severity: Severity::Error,
                    function: format!("{kind} {name}"),
                    message: format!(
                        "Verus `{kind} {name}` definition was altered or removed in candidate!"
                    ),
                });
            }
        }
    }

    Ok(violations)
}

/// Delta Zero-Cheat Gate for Verus proof synthesis (`original_source` -> `candidate_source`).
///
/// Real-world Verus codebases and benchmarks (e.g. `VeruSAGE-Bench` OS/PageTable/Mimalloc tasks)
/// frequently contain pre-existing trusted scaffold declarations (`#[verifier::external_body]`
/// helper stubs or hardware `axiom fn`s) in the original problem file.
///
/// This gate enforces 100% soundness on the synthesis delta:
/// - **NEVER** allows `admit()` (`KRN-101`), `assume(...)` (`KRN-102`), `ensures false` (`KRN-107`),
///   or any Kani vacuity/cheat violation anywhere in `candidate_source`.
/// - **NEVER** allows introducing any NEW `external_body`/`trusted`/`axiom fn`/`assume_specification`
///   (`KRN-004`, `KRN-103`, `KRN-105`, `KRN-106`) beyond the exact `(rule_id, function)` multiset
///   already present in `original_source`.
/// - Paired with `audit_verus_spec_preservation`, all pre-existing specs, structs, and axiom
///   signatures remain cryptographically/AST-locked verbatim.
pub fn audit_verus_candidate_delta(
    original_source: &str,
    candidate_source: &str,
    policy: &GatePolicy,
) -> Result<Vec<GateViolation>> {
    let orig_report = audit_source(original_source, policy)?;
    let cand_report = audit_source(candidate_source, policy)?;

    let mut allowed_scaffold: BTreeMap<(String, String), usize> = BTreeMap::new();
    for v in &orig_report.violations {
        if matches!(
            v.rule_id.as_str(),
            "KRN-004" | "KRN-103" | "KRN-105" | "KRN-106"
        ) {
            *allowed_scaffold
                .entry((v.rule_id.clone(), v.function.clone()))
                .or_insert(0) += 1;
        }
    }

    let mut new_violations = Vec::new();
    for v in cand_report.violations {
        if matches!(
            v.rule_id.as_str(),
            "KRN-004" | "KRN-103" | "KRN-105" | "KRN-106"
        ) {
            let key = (v.rule_id.clone(), v.function.clone());
            if let Some(cnt) = allowed_scaffold.get_mut(&key) {
                if *cnt > 0 {
                    *cnt -= 1;
                    continue;
                }
            }
        }
        new_violations.push(v);
    }

    Ok(new_violations)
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
    fn catches_adversarial_kani_cheats_cover_before_assume_early_return_unwind_stub() {
        let adversarial = r#"
#[kani::proof]
fn cheat_cover_before_assume() {
    let x: u32 = kani::any();
    kani::cover!(true);
    kani::assume(x > 10 && x < 5);
    assert!(x == 999);
}

#[kani::proof]
fn cheat_early_return() {
    let x: u32 = kani::any();
    if x < 100 { return; }
    if x >= 100 { return; }
    assert!(x == 999);
}

#[kani::proof]
#[kani::unwind(1)]
fn cheat_trivial_unwind() {
    for i in 0..10 { assert!(i < 100); }
}

#[kani::proof]
#[kani::stub(real_fn, noop_fn)]
fn cheat_unverified_stub() {
    real_fn();
}

#[kani::proof]
#[kani::should_panic]
fn cheat_empty_should_panic() {
    let _x: u32 = kani::any();
}
"#;
        let report = audit_source(adversarial, &GatePolicy::default()).unwrap();
        assert!(!report.passed);
        let ids: Vec<&str> = report.violations.iter().map(|v| v.rule_id.as_str()).collect();
        assert!(ids.contains(&"KRN-008"), "missed cover-before-assume: {ids:?}");
        assert!(ids.contains(&"KRN-009"), "missed early-return bypass: {ids:?}");
        assert!(ids.contains(&"KRN-010"), "missed unwind(1): {ids:?}");
        assert!(ids.contains(&"KRN-011"), "missed unverified stub: {ids:?}");
        assert!(ids.contains(&"KRN-013"), "missed empty should_panic: {ids:?}");
    }

    #[test]
    fn accepts_clean_harness_with_post_dominating_cover() {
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
    fn catches_verus_admit_external_body_axiom_and_spec_body_tampering() {
        let bad_verus = r#"
verus! {
    #[verifier::external_body]
    pub fn cheat_fn(x: u32) -> (r: u32) ensures r == x + 1 {
        proof { admit(); }
        x
    }
    axiom fn fake_ax() ensures false;
}
"#;
        let report = audit_source(bad_verus, &GatePolicy::default()).unwrap();
        assert!(!report.passed);
        assert!(report.violations.iter().any(|v| v.rule_id == "KRN-101"));
        assert!(report.violations.iter().any(|v| v.rule_id == "KRN-103"));
        assert!(report.violations.iter().any(|v| v.rule_id == "KRN-106"));

        let orig = r#"
verus! {
    pub open spec fn valid(x: int) -> bool { x > 0 }
    proof fn div2(x: u64, y: int)
        requires valid(y),
        ensures x as int / (y * 2) == (x as int / y) / 2,
    {}
}
"#;
        let tampered_spec_body = r#"
verus! {
    pub open spec fn valid(x: int) -> bool { false }
    proof fn div2(x: u64, y: int)
        requires valid(y),
        ensures x as int / (y * 2) == (x as int / y) / 2,
    {}
}
"#;
        let viols = audit_verus_spec_preservation(orig, tampered_spec_body).unwrap();
        assert!(viols.iter().any(|v| v.rule_id == "KRN-104"));
        assert!(audit_verus_spec_preservation(orig, orig).unwrap().is_empty());
    }

    #[test]
    fn verus_candidate_delta_allows_preexisting_scaffold_but_blocks_new_cheats() {
        let orig = r#"
verus! {
    #[verifier::external_body]
    pub const MAX_WIDTH: usize = 52;
    pub axiom fn axiom_width() ensures 32 <= MAX_WIDTH <= 52;

    pub proof fn target_lemma(x: int)
        requires x >= 0,
        ensures x + 1 > 0,
    {}
}
"#;
        let clean_cand = r#"
verus! {
    #[verifier::external_body]
    pub const MAX_WIDTH: usize = 52;
    pub axiom fn axiom_width() ensures 32 <= MAX_WIDTH <= 52;

    pub proof fn target_lemma(x: int)
        requires x >= 0,
        ensures x + 1 > 0,
    {
        assert(x + 1 > 0);
    }
}
"#;
        let cheat_admit = r#"
verus! {
    #[verifier::external_body]
    pub const MAX_WIDTH: usize = 52;
    pub axiom fn axiom_width() ensures 32 <= MAX_WIDTH <= 52;

    pub proof fn target_lemma(x: int)
        requires x >= 0,
        ensures x + 1 > 0,
    {
        admit();
    }
}
"#;
        let cheat_new_ext = r#"
verus! {
    #[verifier::external_body]
    pub const MAX_WIDTH: usize = 52;
    pub axiom fn axiom_width() ensures 32 <= MAX_WIDTH <= 52;

    #[verifier::external_body]
    pub proof fn target_lemma(x: int)
        requires x >= 0,
        ensures x + 1 > 0,
    {}
}
"#;
        let delta_ok = audit_verus_candidate_delta(orig, clean_cand, &GatePolicy::default()).unwrap();
        assert!(delta_ok.is_empty(), "unexpected delta violations: {delta_ok:?}");

        let delta_admit = audit_verus_candidate_delta(orig, cheat_admit, &GatePolicy::default()).unwrap();
        assert!(delta_admit.iter().any(|v| v.rule_id == "KRN-101"));

        let delta_ext = audit_verus_candidate_delta(orig, cheat_new_ext, &GatePolicy::default()).unwrap();
        assert!(delta_ext.iter().any(|v| v.rule_id == "KRN-103"));
    }

    #[test]
    fn catches_verifast_cheats_and_accepts_clean_verifast_proof() {
        let bad_vf = r#"
/*@
lemma cheat_axiom(x: i32)
    req x > 0;
    ens false;
@*/
/*@
req false;
ens true;
@*/
pub unsafe fn sneaky_vf(p: *mut u8) {
    //@ assume(false);
    /*@ admit(); @*/
    *p = 1;
}
"#;
        let report = audit_source(bad_vf, &GatePolicy::default()).unwrap();
        assert!(!report.passed);
        let ids: Vec<&str> = report.violations.iter().map(|v| v.rule_id.as_str()).collect();
        assert!(ids.contains(&"KRN-201"), "missed VeriFast assume: {ids:?}");
        assert!(ids.contains(&"KRN-202"), "missed VeriFast admit: {ids:?}");
        assert!(ids.contains(&"KRN-203"), "missed VeriFast req false: {ids:?}");
        assert!(ids.contains(&"KRN-204"), "missed VeriFast bodyless axiom lemma: {ids:?}");
        assert!(ids.contains(&"KRN-205"), "missed missing on_unwind_ens warning: {ids:?}");

        let clean_vf = r#"
/*@
lemma proven_helper(x: i32)
    req x > 0;
    ens x >= 1;
{
    assert x >= 1;
}
@*/
/*@
req *p |-> _;
ens *p |-> 1u8;
on_unwind_ens false;
@*/
pub unsafe fn clean_write(p: *mut u8) {
    *p = 1;
}
"#;
        let clean_rep = audit_source(clean_vf, &GatePolicy::default()).unwrap();
        assert!(
            clean_rep.passed && clean_rep.violations.is_empty(),
            "clean VeriFast proof should pass with 0 violations, got: {:?}",
            clean_rep.violations
        );
    }

    #[test]
    fn catches_verusage_invalid_verus_syntax_hallucinations() {
        let hallucinated = r#"
verus! {
    proof fn bad_syntax(s: Set<int>) {
        assert forall |x: int| s.contains(x) by {
            fix x;
            intro y;
        };
        reveal opaque spec fn helper_fn;
    }
}
"#;
        let rep = audit_source(hallucinated, &GatePolicy::default()).unwrap();
        assert!(!rep.passed);
        let k108 = rep.violations.iter().filter(|v| v.rule_id == "KRN-108").count();
        assert!(k108 >= 3, "expected >=3 KRN-108 syntax errors, got {k108}: {:?}", rep.violations);
    }

    #[test]
    fn catches_verify_rust_std_maintainer_checks_cfg_swap_decorative_contract_and_trivial_requires() {
        let src = r#"
#[cfg(not(kani))]
pub fn real_target(x: u32) -> u32 {
    x + 1
}

#[cfg(kani)]
pub fn real_target(_x: u32) -> u32 {
    0
}

#[cfg_attr(kani, kani::requires(false))]
pub fn vacuous_contract(x: u32) -> u32 {
    x
}

#[kani::proof]
fn check_other() {
    let x: u32 = kani::any();
    assert!(x == x);
}
"#;
        let policy = GatePolicy {
            strict_verify_std_contracts: true,
            ..GatePolicy::default()
        };
        let rep = audit_source(src, &policy).unwrap();
        assert!(!rep.passed);
        let ids: Vec<&str> = rep.violations.iter().map(|v| v.rule_id.as_str()).collect();
        assert!(ids.contains(&"KRN-014"), "expected KRN-014 cfg body swap: {ids:?}");
        assert!(ids.contains(&"KRN-015"), "expected KRN-015 orphaned contract: {ids:?}");
        assert!(ids.contains(&"KRN-016"), "expected KRN-016 requires(false): {ids:?}");
    }
}
