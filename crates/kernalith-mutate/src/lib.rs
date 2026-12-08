use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use syn::visit_mut::{self, VisitMut};
use syn::{BinOp, Expr, ExprBinary, ExprUnary, ImplItem, Item, UnOp};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mutant {
    pub id: usize,
    pub target_fn: String,
    pub description: String,
    pub mutated_source: String,
}

#[derive(Clone)]
struct MutationSite {
    index: usize,
    description: String,
}

fn flip_binop(op: &BinOp) -> Option<(BinOp, &'static str)> {
    match op {
        BinOp::Add(_) => Some((BinOp::Sub(Default::default()), "arithmetic `+` -> `-`")),
        BinOp::Sub(_) => Some((BinOp::Add(Default::default()), "arithmetic `-` -> `+`")),
        BinOp::Mul(_) => Some((BinOp::Add(Default::default()), "arithmetic `*` -> `+`")),
        BinOp::Rem(_) => Some((BinOp::Div(Default::default()), "modulo `%` -> `/`")),
        BinOp::Lt(_) => Some((BinOp::Le(Default::default()), "boundary `<` -> `<=`")),
        BinOp::Le(_) => Some((BinOp::Lt(Default::default()), "boundary `<=` -> `<`")),
        BinOp::Gt(_) => Some((BinOp::Ge(Default::default()), "boundary `>` -> `>=`")),
        BinOp::Ge(_) => Some((BinOp::Gt(Default::default()), "boundary `>=` -> `>`")),
        BinOp::Eq(_) => Some((BinOp::Ne(Default::default()), "comparison `==` -> `!=`")),
        BinOp::Ne(_) => Some((BinOp::Eq(Default::default()), "comparison `!=` -> `==`")),
        BinOp::And(_) => Some((BinOp::Or(Default::default()), "logic `&&` -> `||`")),
        BinOp::Or(_) => Some((BinOp::And(Default::default()), "logic `||` -> `&&`")),
        BinOp::AddAssign(_) => Some((BinOp::SubAssign(Default::default()), "assign `+=` -> `-=`")),
        BinOp::SubAssign(_) => Some((BinOp::AddAssign(Default::default()), "assign `-=` -> `+=`")),
        _ => None,
    }
}

struct SiteCollector {
    sites: Vec<MutationSite>,
    counter: usize,
}

impl VisitMut for SiteCollector {
    fn visit_expr_binary_mut(&mut self, node: &mut ExprBinary) {
        if let Some((_, desc)) = flip_binop(&node.op) {
            let idx = self.counter;
            self.counter += 1;
            self.sites.push(MutationSite {
                index: idx,
                description: desc.to_string(),
            });
        }
        visit_mut::visit_expr_binary_mut(self, node);
    }

    fn visit_expr_unary_mut(&mut self, node: &mut ExprUnary) {
        if matches!(node.op, UnOp::Not(_)) {
            let idx = self.counter;
            self.counter += 1;
            self.sites.push(MutationSite {
                index: idx,
                description: "boolean negation `!x` -> `x`".to_string(),
            });
        }
        visit_mut::visit_expr_unary_mut(self, node);
    }
}

struct SingleMutator {
    target_site: usize,
    counter: usize,
    applied: bool,
}

impl VisitMut for SingleMutator {
    fn visit_expr_mut(&mut self, node: &mut Expr) {
        if let Expr::Unary(u) = node {
            if matches!(u.op, UnOp::Not(_)) {
                let idx = self.counter;
                self.counter += 1;
                if idx == self.target_site {
                    *node = (*u.expr).clone();
                    self.applied = true;
                    return;
                }
            }
        }
        visit_mut::visit_expr_mut(self, node);
    }

    fn visit_expr_binary_mut(&mut self, node: &mut ExprBinary) {
        if let Some((flipped, _)) = flip_binop(&node.op) {
            let idx = self.counter;
            self.counter += 1;
            if idx == self.target_site {
                node.op = flipped;
                self.applied = true;
                return;
            }
        }
        visit_mut::visit_expr_binary_mut(self, node);
    }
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

/// Generates deterministic AST mutants for `target_fn` to verify whether a proof harness
/// genuinely detects injected semantic/boundary bugs (Anti-Vacuous Mutation Gate).
pub fn generate_mutants(source: &str, target_fn: &str, max_mutants: usize) -> Result<Vec<Mutant>> {
    let mut probe_file: syn::File =
        syn::parse_file(source).context("Failed to parse Rust source for mutation")?;

    let mut collector = SiteCollector {
        sites: Vec::new(),
        counter: 0,
    };
    if !visit_target_fn_mut(&mut probe_file, target_fn, &mut collector) {
        bail!("Target function `{target_fn}` not found for mutation testing");
    }

    let mut mutants = Vec::new();
    for site in collector.sites.into_iter().take(max_mutants) {
        let mut cloned: syn::File = syn::parse_file(source)?;
        let mut mutator = SingleMutator {
            target_site: site.index,
            counter: 0,
            applied: false,
        };
        visit_target_fn_mut(&mut cloned, target_fn, &mut mutator);
        if mutator.applied {
            mutants.push(Mutant {
                id: site.index + 1,
                target_fn: target_fn.to_string(),
                description: site.description,
                mutated_source: prettyplease::unparse(&cloned),
            });
        }
    }

    Ok(mutants)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_boundary_and_arithmetic_mutants() {
        let src = r#"
pub fn bounded_add(a: u32, b: u32) -> Option<u32> {
    if a < 100 && b < 100 {
        Some(a + b)
    } else {
        None
    }
}
"#;
        let mutants = generate_mutants(src, "bounded_add", 10).unwrap();
        assert!(mutants.len() >= 4);
        assert!(mutants.iter().any(|m| m.mutated_source.contains("a <= 100")));
        assert!(mutants.iter().any(|m| m.mutated_source.contains("a - b")));
    }
}
