use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use syn::visit_mut::{self, VisitMut};
use syn::{BinOp, Expr, ImplItem, Item, UnOp};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mutant {
    pub id: usize,
    pub target_fn: String,
    pub category: String,
    pub description: String,
    pub mutated_source: String,
}

#[derive(Clone)]
struct MutationSite {
    index: usize,
    category: &'static str,
    description: String,
}

fn flip_binop(op: &BinOp) -> Option<(BinOp, &'static str, &'static str)> {
    match op {
        BinOp::Add(_) => Some((BinOp::Sub(Default::default()), "arithmetic", "arithmetic `+` -> `-`")),
        BinOp::Sub(_) => Some((BinOp::Add(Default::default()), "arithmetic", "arithmetic `-` -> `+`")),
        BinOp::Mul(_) => Some((BinOp::Add(Default::default()), "arithmetic", "arithmetic `*` -> `+`")),
        BinOp::Div(_) => Some((BinOp::Mul(Default::default()), "arithmetic", "arithmetic `/` -> `*`")),
        BinOp::Rem(_) => Some((BinOp::Div(Default::default()), "arithmetic", "modulo `%` -> `/`")),
        BinOp::Shl(_) => Some((BinOp::Shr(Default::default()), "bitwise", "shift `<<` -> `>>`")),
        BinOp::Shr(_) => Some((BinOp::Shl(Default::default()), "bitwise", "shift `>>` -> `<<`")),
        BinOp::BitAnd(_) => Some((BinOp::BitOr(Default::default()), "bitwise", "bitwise `&` -> `|`")),
        BinOp::BitOr(_) => Some((BinOp::BitAnd(Default::default()), "bitwise", "bitwise `|` -> `&`")),
        BinOp::BitXor(_) => Some((BinOp::BitAnd(Default::default()), "bitwise", "bitwise `^` -> `&`")),
        BinOp::Lt(_) => Some((BinOp::Le(Default::default()), "boundary", "boundary `<` -> `<=`")),
        BinOp::Le(_) => Some((BinOp::Lt(Default::default()), "boundary", "boundary `<=` -> `<`")),
        BinOp::Gt(_) => Some((BinOp::Ge(Default::default()), "boundary", "boundary `>` -> `>=`")),
        BinOp::Ge(_) => Some((BinOp::Gt(Default::default()), "boundary", "boundary `>=` -> `>`")),
        BinOp::Eq(_) => Some((BinOp::Ne(Default::default()), "comparison", "comparison `==` -> `!=`")),
        BinOp::Ne(_) => Some((BinOp::Eq(Default::default()), "comparison", "comparison `!=` -> `==`")),
        BinOp::And(_) => Some((BinOp::Or(Default::default()), "logic", "logic `&&` -> `||`")),
        BinOp::Or(_) => Some((BinOp::And(Default::default()), "logic", "logic `||` -> `&&`")),
        BinOp::AddAssign(_) => Some((BinOp::SubAssign(Default::default()), "arithmetic", "assign `+=` -> `-=`")),
        BinOp::SubAssign(_) => Some((BinOp::AddAssign(Default::default()), "arithmetic", "assign `-=` -> `+=`")),
        _ => None,
    }
}

fn describe_method_mutation(method: &str, arg_count: usize) -> Option<(&'static str, &'static str, &'static str)> {
    match (method, arg_count) {
        ("checked_add", 1) => Some(("overflow", "wrapping_add", "checked_add -> wrapping_add (silent overflow)")),
        ("checked_sub", 1) => Some(("overflow", "wrapping_sub", "checked_sub -> wrapping_sub (silent underflow)")),
        ("saturating_add", 1) => Some(("overflow", "wrapping_add", "saturating_add -> wrapping_add")),
        ("saturating_sub", 1) => Some(("overflow", "wrapping_sub", "saturating_sub -> wrapping_sub")),
        ("add", 1) => Some(("unsafe-ptr", "__offset_plus_one", "pointer/offset `.add(n)` -> `.add(n + 1)` (OOB)")),
        ("sub", 1) => Some(("unsafe-ptr", "__offset_plus_one", "pointer/offset `.sub(n)` -> `.sub(n + 1)` (OOB)")),
        _ => None,
    }
}

/// Unified visitor that guarantees IDENTICAL traversal order between site collection
/// and single-site mutation (eliminating any possible index desync on nested expressions).
struct UnifiedMutator {
    collect_only: bool,
    target_site: usize,
    counter: usize,
    applied: bool,
    sites: Vec<MutationSite>,
}

impl UnifiedMutator {
    fn collector() -> Self {
        Self {
            collect_only: true,
            target_site: usize::MAX,
            counter: 0,
            applied: false,
            sites: Vec::new(),
        }
    }

    fn applier(target_site: usize) -> Self {
        Self {
            collect_only: false,
            target_site,
            counter: 0,
            applied: false,
            sites: Vec::new(),
        }
    }

    fn record_or_match(&mut self, category: &'static str, desc: &str) -> bool {
        let idx = self.counter;
        self.counter += 1;
        if self.collect_only {
            self.sites.push(MutationSite {
                index: idx,
                category,
                description: desc.to_string(),
            });
            false
        } else if idx == self.target_site {
            self.applied = true;
            true
        } else {
            false
        }
    }
}

impl VisitMut for UnifiedMutator {
    fn visit_expr_mut(&mut self, node: &mut Expr) {
        if self.applied {
            return;
        }
        match node {
            Expr::Binary(b) => {
                if let Some((flipped, cat, desc)) = flip_binop(&b.op) {
                    if self.record_or_match(cat, desc) {
                        b.op = flipped;
                        return;
                    }
                }
            }
            Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
                if self.record_or_match("logic", "boolean negation `!x` -> `x`") {
                    *node = (*u.expr).clone();
                    return;
                }
            }
            Expr::MethodCall(mc) => {
                let mname = mc.method.to_string();
                if let Some((cat, replacement, desc)) =
                    describe_method_mutation(&mname, mc.args.len())
                {
                    if self.record_or_match(cat, desc) {
                        if replacement == "__offset_plus_one" {
                            if let Some(arg) = mc.args.first_mut() {
                                let orig = arg.clone();
                                *arg = syn::parse_quote!((#orig) + 1);
                            }
                        } else {
                            mc.method = syn::Ident::new(replacement, mc.method.span());
                        }
                        return;
                    }
                }
            }
            _ => {}
        }
        visit_mut::visit_expr_mut(self, node);
    }
}

fn normalize_nightly(source: &str) -> String {
    source
        .replace("const impl<", "impl<")
        .replace("const impl ", "impl ")
        .replace("const trait ", "trait ")
        .replace("[const] ", "")
        .replace("[const]", "")
        .replace("impl(self) ", "")
        .replace("impl(crate) ", "")
        .replace("impl(super) ", "")
}

fn parse_lenient(source: &str) -> Result<syn::File> {
    if !source.contains("[const]") {
        if let Ok(f) = syn::parse_file(source) {
            return Ok(f);
        }
    }
    let norm = normalize_nightly(source);
    syn::parse_file(&norm).context("Failed to parse Rust source for mutation")
}

fn visit_target_fn_mut<V: VisitMut>(file: &mut syn::File, target_fn: &str, visitor: &mut V) -> bool {
    for item in &mut file.items {
        match item {
            Item::Fn(f) if f.sig.ident == target_fn => {
                visitor.visit_block_mut(&mut f.block);
                return true;
            }
            Item::Impl(imp) => {
                for m in &mut imp.items {
                    if let ImplItem::Fn(mf) = m {
                        if mf.sig.ident == target_fn {
                            visitor.visit_block_mut(&mut mf.block);
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Generates deterministic AST mutants for `target_fn` covering arithmetic, bitwise,
/// boundary comparisons, boolean logic, checked-overflow downgrades, and unsafe raw-pointer
/// off-by-one offsets (Anti-Vacuous Mutation Gate).
pub fn generate_mutants(source: &str, target_fn: &str, max_mutants: usize) -> Result<Vec<Mutant>> {
    let mut probe_file: syn::File = parse_lenient(source)?;

    let mut collector = UnifiedMutator::collector();
    if !visit_target_fn_mut(&mut probe_file, target_fn, &mut collector) {
        bail!("Target function `{target_fn}` not found for mutation testing");
    }

    let mut mutants = Vec::new();
    for site in collector.sites.into_iter().take(max_mutants) {
        let mut cloned: syn::File = parse_lenient(source)?;
        let mut applier = UnifiedMutator::applier(site.index);
        visit_target_fn_mut(&mut cloned, target_fn, &mut applier);
        if applier.applied {
            mutants.push(Mutant {
                id: site.index + 1,
                target_fn: target_fn.to_string(),
                category: site.category.to_string(),
                description: site.description,
                mutated_source: prettyplease::unparse(&cloned),
            });
        }
    }

    Ok(mutants)
}

/// Generates anti-vacuous AST mutants inside a Verus `exec fn` body (`verus!{ ... }`)
/// without altering `requires` / `ensures` specifications, auditing whether Verus
/// postconditions genuinely detect buggy executable code.
pub fn generate_verus_exec_mutants(
    source: &str,
    target_fn: &str,
    max_mutants: usize,
) -> Result<Vec<Mutant>> {
    let needle = format!("fn {target_fn}");
    let Some(fn_pos) = source.find(&needle) else {
        bail!("Target Verus function `{target_fn}` not found");
    };
    let bytes = source.as_bytes();
    let mut i = fn_pos + needle.len();
    let mut p_depth = 0i32;
    let mut open_brace = None;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => p_depth += 1,
            b')' => p_depth = (p_depth - 1).max(0),
            b'{' if p_depth == 0 => {
                open_brace = Some(i);
                break;
            }
            _ => {}
        }
        i += 1;
    }
    let Some(ob) = open_brace else {
        bail!("Could not find body block for Verus function `{target_fn}`");
    };
    let mut depth = 0i32;
    let mut close_brace = None;
    for (j, &b) in bytes.iter().enumerate().skip(ob) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                close_brace = Some(j);
                break;
            }
        }
    }
    let Some(cb) = close_brace else {
        bail!("Unbalanced braces in Verus function `{target_fn}`");
    };

    let body = &source[ob + 1..cb];
    let ops: &[(&str, &str, &str, &str)] = &[
        (" + 1", " + 2", "arithmetic", "Verus exec `+ 1` -> `+ 2`"),
        (" - 1", " - 2", "arithmetic", "Verus exec `- 1` -> `- 2`"),
        (" < ", " <= ", "boundary", "Verus exec `<` -> `<=`"),
        (" > ", " >= ", "boundary", "Verus exec `>` -> `>=`"),
        (" <= ", " < ", "boundary", "Verus exec `<=` -> `<`"),
        (" >= ", " > ", "boundary", "Verus exec `>=` -> `>`"),
        (" == 0", " != 0", "comparison", "Verus exec `== 0` -> `!= 0`"),
        (" + ", " - ", "arithmetic", "Verus exec `+` -> `-`"),
    ];

    let mut mutants = Vec::new();
    let mut id = 1usize;
    for &(from, to, cat, desc) in ops {
        if mutants.len() >= max_mutants {
            break;
        }
        if let Some(pos) = body.find(from) {
            // Skip mutations inside `proof { ... }` blocks (we mutate executable logic!)
            let prefix_in_body = &body[..pos];
            if prefix_in_body.contains("proof {") && !prefix_in_body.contains('}') {
                continue;
            }
            let mut new_body = String::with_capacity(body.len() + 4);
            new_body.push_str(&body[..pos]);
            new_body.push_str(to);
            new_body.push_str(&body[pos + from.len()..]);

            let mut mutated = String::with_capacity(source.len() + 4);
            mutated.push_str(&source[..=ob]);
            mutated.push_str(&new_body);
            mutated.push_str(&source[cb..]);
            mutants.push(Mutant {
                id,
                target_fn: target_fn.to_string(),
                category: cat.to_string(),
                description: desc.to_string(),
                mutated_source: mutated,
            });
            id += 1;
        }
    }

    Ok(mutants)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_boundary_arithmetic_bitwise_and_unsafe_ptr_mutants() {
        let src = r#"
pub unsafe fn slice_ops(ptr: *const u8, a: u32, b: u32) -> Option<u32> {
    if !(a >= 100) && b < 100 {
        let _p = ptr.add(a as usize);
        let shifted = a >> 2;
        a.checked_add(b).map(|v| v ^ shifted)
    } else {
        None
    }
}
"#;
        let mutants = generate_mutants(src, "slice_ops", 20).unwrap();
        assert!(mutants.len() >= 6, "got {} mutants", mutants.len());
        assert!(mutants.iter().any(|m| m.category == "unsafe-ptr" && m.mutated_source.contains("+ 1")));
        assert!(mutants.iter().any(|m| m.category == "overflow" && m.mutated_source.contains("wrapping_add")));
        assert!(mutants.iter().any(|m| m.category == "bitwise" && m.mutated_source.contains("<<")));
        assert!(mutants.iter().any(|m| m.category == "boundary"));
    }

    #[test]
    fn generates_verus_exec_mutants_without_touching_specs() {
        let src = r#"
verus! {
    pub fn alloc(&mut self) -> (ok: bool)
        ensures ok ==> true,
    {
        if self.allocated < self.capacity {
            self.allocated = self.allocated + 1;
            true
        } else {
            false
        }
    }
}
"#;
        let mutants = generate_verus_exec_mutants(src, "alloc", 4).unwrap();
        assert!(!mutants.is_empty());
        assert!(mutants.iter().any(|m| m.mutated_source.contains("allocated + 2")));
        assert!(mutants.iter().all(|m| m.mutated_source.contains("ensures ok ==> true,")));
    }
}
