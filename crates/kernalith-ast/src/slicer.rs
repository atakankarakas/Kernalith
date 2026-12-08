use anyhow::{bail, Result};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use syn::visit::{self, Visit};
use syn::{ExprCall, ExprMethodCall, ExprPath, ImplItem, Item, TypePath};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceReport {
    pub target_fn: String,
    pub included_symbols: Vec<String>,
    pub original_lines: usize,
    pub sliced_lines: usize,
    pub original_chars: usize,
    pub sliced_chars: usize,
    pub reduction_percent: f64,
    pub sliced_code: String,
}

#[derive(Default)]
struct RefCollector {
    idents: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for RefCollector {
    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        for seg in &node.path.segments {
            self.idents.insert(seg.ident.to_string());
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        for seg in &node.path.segments {
            self.idents.insert(seg.ident.to_string());
        }
        visit::visit_type_path(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        self.idents.insert(node.method.to_string());
        visit::visit_expr_method_call(self, node);
    }
}

struct IndexedItem {
    name: String,
    refs: BTreeSet<String>,
    rendered: String,
    order: usize,
    is_always_keep: bool,
}

fn collect_refs<T: ToTokens>(node: &T) -> BTreeSet<String> {
    let tokens = node.to_token_stream();
    let mut collector = RefCollector::default();
    if let Ok(item) = syn::parse2::<Item>(tokens.clone()) {
        collector.visit_item(&item);
        return collector.idents;
    }
    if let Ok(impl_item) = syn::parse2::<ImplItem>(tokens) {
        collector.visit_impl_item(&impl_item);
    }
    collector.idents
}

fn impl_self_type_name(item_impl: &syn::ItemImpl) -> String {
    if let syn::Type::Path(tp) = item_impl.self_ty.as_ref() {
        if let Some(seg) = tp.path.segments.last() {
            return seg.ident.to_string();
        }
    }
    item_impl.self_ty.to_token_stream().to_string()
}

/// Extracts the minimal transitive symbol slice required to verify `target_fn`
/// from a Rust source file. Handles free functions, structs/enums/consts/types,
/// and inherent/trait `impl` methods (keeping only required methods in large impl blocks).
pub fn slice_function(source: &str, target_fn: &str) -> Result<SliceReport> {
    let file: syn::File =
        crate::parse_rust_lenient(source, "Failed to parse Rust source with syn")?;

    let mut items_by_id: Vec<IndexedItem> = Vec::new();
    let mut name_to_ids: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut method_to_impl: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();

    // Also track impl blocks cleanly so we can slice individual methods inside an impl
    let mut impl_blocks: Vec<(usize, syn::ItemImpl)> = Vec::new();

    for (idx, item) in file.items.iter().enumerate() {
        match item {
            Item::Use(_) | Item::ExternCrate(_) | Item::Macro(_) => {
                let id = items_by_id.len();
                let rendered = render_single_item(item);
                items_by_id.push(IndexedItem {
                    name: format!("__preamble_{idx}"),
                    refs: BTreeSet::new(),
                    rendered,
                    order: idx,
                    is_always_keep: true,
                });
                let _ = id;
            }
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                let mut collector = RefCollector::default();
                collector.visit_item_fn(f);
                let id = items_by_id.len();
                items_by_id.push(IndexedItem {
                    name: name.clone(),
                    refs: collector.idents,
                    rendered: render_single_item(item),
                    order: idx,
                    is_always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Struct(s) => {
                let name = s.ident.to_string();
                let mut collector = RefCollector::default();
                collector.visit_item_struct(s);
                let id = items_by_id.len();
                items_by_id.push(IndexedItem {
                    name: name.clone(),
                    refs: collector.idents,
                    rendered: render_single_item(item),
                    order: idx,
                    is_always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Enum(e) => {
                let name = e.ident.to_string();
                let mut collector = RefCollector::default();
                collector.visit_item_enum(e);
                let id = items_by_id.len();
                items_by_id.push(IndexedItem {
                    name: name.clone(),
                    refs: collector.idents,
                    rendered: render_single_item(item),
                    order: idx,
                    is_always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Const(c) => {
                let name = c.ident.to_string();
                let mut collector = RefCollector::default();
                collector.visit_item_const(c);
                let id = items_by_id.len();
                items_by_id.push(IndexedItem {
                    name: name.clone(),
                    refs: collector.idents,
                    rendered: render_single_item(item),
                    order: idx,
                    is_always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Static(s) => {
                let name = s.ident.to_string();
                let mut collector = RefCollector::default();
                collector.visit_item_static(s);
                let id = items_by_id.len();
                items_by_id.push(IndexedItem {
                    name: name.clone(),
                    refs: collector.idents,
                    rendered: render_single_item(item),
                    order: idx,
                    is_always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Type(t) => {
                let name = t.ident.to_string();
                let mut collector = RefCollector::default();
                collector.visit_item_type(t);
                let id = items_by_id.len();
                items_by_id.push(IndexedItem {
                    name: name.clone(),
                    refs: collector.idents,
                    rendered: render_single_item(item),
                    order: idx,
                    is_always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Trait(tr) => {
                let name = tr.ident.to_string();
                let mut collector = RefCollector::default();
                collector.visit_item_trait(tr);
                let id = items_by_id.len();
                items_by_id.push(IndexedItem {
                    name: name.clone(),
                    refs: collector.idents,
                    rendered: render_single_item(item),
                    order: idx,
                    is_always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Impl(imp) => {
                let impl_idx = impl_blocks.len();
                let self_name = impl_self_type_name(imp);
                for (m_idx, impl_item) in imp.items.iter().enumerate() {
                    if let ImplItem::Fn(m) = impl_item {
                        let m_name = m.sig.ident.to_string();
                        method_to_impl
                            .entry(m_name.clone())
                            .or_default()
                            .push((impl_idx, m_idx));
                        method_to_impl
                            .entry(format!("{self_name}::{m_name}"))
                            .or_default()
                            .push((impl_idx, m_idx));
                    }
                }
                impl_blocks.push((idx, imp.clone()));
            }
            _ => {}
        }
    }

    // BFS over symbol references starting at `target_fn`
    let mut selected_items: BTreeSet<usize> = BTreeSet::new();
    let mut selected_impl_methods: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited_names: BTreeSet<String> = BTreeSet::new();

    let found_free = name_to_ids.contains_key(target_fn);
    let found_method = method_to_impl.contains_key(target_fn);
    if !found_free && !found_method {
        bail!(
            "Target function `{target_fn}` not found in Rust source (checked free functions and impl methods)"
        );
    }

    queue.push_back(target_fn.to_string());
    visited_names.insert(target_fn.to_string());

    while let Some(sym) = queue.pop_front() {
        if let Some(ids) = name_to_ids.get(&sym) {
            for &id in ids {
                if selected_items.insert(id) {
                    for r in &items_by_id[id].refs {
                        if visited_names.insert(r.clone()) {
                            queue.push_back(r.clone());
                        }
                    }
                }
            }
        }
        if let Some(pairs) = method_to_impl.get(&sym) {
            for &(impl_idx, m_idx) in pairs {
                let entry = selected_impl_methods.entry(impl_idx).or_default();
                if entry.insert(m_idx) {
                    let (_, imp) = &impl_blocks[impl_idx];
                    let self_ty = impl_self_type_name(imp);
                    if visited_names.insert(self_ty.clone()) {
                        queue.push_back(self_ty);
                    }
                    let method_refs = collect_refs(&imp.items[m_idx]);
                    for r in method_refs {
                        if visited_names.insert(r.clone()) {
                            queue.push_back(r);
                        }
                    }
                }
            }
        }
    }

    // Reassemble sliced file preserving original item order
    let mut ordered_blocks: Vec<(usize, String)> = Vec::new();
    let mut included_symbols: Vec<String> = Vec::new();

    for (id, item) in items_by_id.iter().enumerate() {
        if item.is_always_keep || selected_items.contains(&id) {
            if !item.is_always_keep {
                included_symbols.push(item.name.clone());
            }
            ordered_blocks.push((item.order, item.rendered.clone()));
        }
    }

    for (impl_idx, method_indices) in selected_impl_methods {
        let (orig_order, orig_impl) = &impl_blocks[impl_idx];
        let self_ty = impl_self_type_name(orig_impl);
        let mut sliced_impl = orig_impl.clone();
        sliced_impl.items = orig_impl
            .items
            .iter()
            .enumerate()
            .filter(|(i, item)| {
                if method_indices.contains(i) {
                    if let ImplItem::Fn(m) = item {
                        included_symbols.push(format!("{self_ty}::{}", m.sig.ident));
                    }
                    true
                } else {
                    matches!(item, ImplItem::Type(_) | ImplItem::Const(_))
                }
            })
            .map(|(_, item)| item.clone())
            .collect();

        ordered_blocks.push((*orig_order, render_single_item(&Item::Impl(sliced_impl))));
    }

    ordered_blocks.sort_by_key(|(order, _)| *order);
    included_symbols.sort();
    included_symbols.dedup();

    let sliced_code = ordered_blocks
        .into_iter()
        .map(|(_, code)| code)
        .collect::<Vec<_>>()
        .join("\n");

    let original_lines = source.lines().count();
    let sliced_lines = sliced_code.lines().count();
    let original_chars = source.len();
    let sliced_chars = sliced_code.len();
    let reduction_percent = if original_chars == 0 {
        0.0
    } else {
        ((original_chars.saturating_sub(sliced_chars)) as f64 / original_chars as f64) * 100.0
    };

    Ok(SliceReport {
        target_fn: target_fn.to_string(),
        included_symbols,
        original_lines,
        sliced_lines,
        original_chars,
        sliced_chars,
        reduction_percent,
        sliced_code,
    })
}

fn render_single_item(item: &Item) -> String {
    let synthetic = syn::File {
        shebang: None,
        attrs: Vec::new(),
        items: vec![item.clone()],
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prettyplease::unparse(&synthetic)
    }))
    .unwrap_or_else(|_| item.to_token_stream().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_only_required_symbols_and_methods() {
        let src = r#"
const CAP: usize = 8;
const UNUSED_CONST: usize = 999;

pub struct Buf {
    len: usize,
}

pub struct Unrelated {
    x: u64,
}

impl Buf {
    pub fn helper(&self) -> usize {
        CAP
    }

    pub fn target(&self) -> usize {
        self.helper() + self.len
    }

    pub fn dead_method(&self) -> usize {
        UNUSED_CONST
    }
}

pub fn noise_fn() -> u64 {
    42
}
"#;
        let report = slice_function(src, "target").expect("slice should succeed");
        assert!(report.sliced_code.contains("struct Buf"));
        assert!(report.sliced_code.contains("const CAP"));
        assert!(report.sliced_code.contains("fn helper"));
        assert!(report.sliced_code.contains("fn target"));
        assert!(!report.sliced_code.contains("struct Unrelated"));
        assert!(!report.sliced_code.contains("fn noise_fn"));
        assert!(!report.sliced_code.contains("fn dead_method"));
        assert!(report.reduction_percent > 20.0);
    }

    #[test]
    fn parses_nightly_core_stdlib_const_trait_syntax() {
        let src = r#"
pub impl(self) const trait ZeroablePrimitive: Sized + Copy {}
pub struct NonZero<T>(T);
const impl<T> PartialEq for NonZero<T> where T: ZeroablePrimitive + [const] PartialEq {
    fn eq(&self, other: &Self) -> bool { self.0 == other.0 }
}
impl<T: ZeroablePrimitive> NonZero<T> {
    pub const unsafe fn new_unchecked(n: T) -> Self { Self(n) }
}
"#;
        let report = slice_function(src, "new_unchecked").expect("nightly stdlib should slice");
        assert!(report.sliced_code.contains("new_unchecked"));
        assert!(report.sliced_code.contains("NonZero"));
    }
}
