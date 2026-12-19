use crate::slicer::SliceReport;
use anyhow::{bail, Context, Result};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use verus_syn::visit::{self, Visit};
use verus_syn::{
    Attribute, Expr, ExprCall, ExprMethodCall, ExprPath, FnMode, ImplItem, Item, Signature,
    TypePath, Visibility,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerusMode {
    Spec,
    Proof,
    ProofAxiom,
    Exec,
    Default,
}

impl From<&FnMode> for VerusMode {
    fn from(m: &FnMode) -> Self {
        match m {
            FnMode::Spec(_) | FnMode::SpecChecked(_) => VerusMode::Spec,
            FnMode::Proof(_) => VerusMode::Proof,
            FnMode::ProofAxiom(_) => VerusMode::ProofAxiom,
            FnMode::Exec(_) => VerusMode::Exec,
            FnMode::Default => VerusMode::Default,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerusFnItem {
    pub name: String,
    pub impl_type: Option<String>,
    pub mode: VerusMode,
    pub is_broadcast: bool,
    pub is_public: bool,
    pub signature: String,
    pub requires: Option<String>,
    pub ensures: Option<String>,
    pub recommends: Option<String>,
    pub decreases: Option<String>,
    pub attrs: Vec<String>,
    pub body_tokens: String,
}

impl VerusFnItem {
    pub fn qualified_name(&self) -> String {
        match &self.impl_type {
            Some(ty) => format!("{ty}::{}", self.name),
            None => self.name.clone(),
        }
    }

    /// Canonical spec fingerprint string covering signature + all specification clauses.
    pub fn canonical_spec_header(&self) -> String {
        let mut parts = vec![self.signature.clone()];
        if let Some(r) = &self.requires {
            parts.push(format!("requires {r}"));
        }
        if let Some(e) = &self.ensures {
            parts.push(format!("ensures {e}"));
        }
        if let Some(rec) = &self.recommends {
            parts.push(format!("recommends {rec}"));
        }
        parts.join(" ")
    }
}

/// Parses every `verus! { ... }` macro block in a Rust file using the real `verus_syn` parser.
pub fn parse_verus_blocks(source: &str) -> Result<Vec<verus_syn::File>> {
    let outer = verus_syn::parse_file(source).context("Failed to parse outer file with verus_syn")?;
    let mut blocks = Vec::new();
    collect_verus_blocks_from_items(&outer.items, &mut blocks)?;
    Ok(blocks)
}

fn collect_verus_blocks_from_items(items: &[Item], out: &mut Vec<verus_syn::File>) -> Result<()> {
    for item in items {
        match item {
            Item::Macro(m) => {
                let mac_path = m.mac.path.to_token_stream().to_string().replace(' ', "");
                if mac_path == "verus"
                    || mac_path.ends_with("::verus")
                    || mac_path == "verus_exec"
                    || mac_path.ends_with("::verus_exec")
                {
                    let inner: verus_syn::File = verus_syn::parse2(m.mac.tokens.clone())
                        .context("Failed to parse verus!{...} token stream with verus_syn")?;
                    out.push(inner);
                }
            }
            Item::Mod(md) => {
                if let Some((_, sub_items)) = &md.content {
                    collect_verus_blocks_from_items(sub_items, out)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn norm_tokens<T: ToTokens>(t: &T) -> String {
    t.to_token_stream()
        .to_string()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_pub_vis(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

fn fn_item_from_sig(
    sig: &Signature,
    vis: &Visibility,
    attrs: &[Attribute],
    body_tokens: String,
    impl_type: Option<String>,
) -> VerusFnItem {
    let mut sig_no_spec = sig.clone();
    sig_no_spec.erase_spec_fields();
    let requires = sig.spec.requires.as_ref().map(|r| norm_tokens(&r.exprs));
    let ensures = sig.spec.ensures.as_ref().map(|e| norm_tokens(&e.exprs));
    let recommends = sig.spec.recommends.as_ref().map(|r| norm_tokens(&r.exprs));
    let decreases = sig
        .spec
        .decreases
        .as_ref()
        .map(|d| norm_tokens(&d.decreases.exprs));
    VerusFnItem {
        name: sig.ident.to_string(),
        impl_type,
        mode: VerusMode::from(&sig.mode),
        is_broadcast: sig.broadcast.is_some(),
        is_public: is_pub_vis(vis),
        signature: norm_tokens(&sig_no_spec),
        requires,
        ensures,
        recommends,
        decreases,
        attrs: attrs.iter().map(norm_tokens).collect(),
        body_tokens,
    }
}

fn verus_impl_type_name(imp: &verus_syn::ItemImpl) -> String {
    if let verus_syn::Type::Path(tp) = imp.self_ty.as_ref() {
        if let Some(seg) = tp.path.segments.last() {
            return seg.ident.to_string();
        }
    }
    norm_tokens(&imp.self_ty)
}

/// Extracts all functions and impl methods inside `verus! { ... }` blocks via `verus_syn`.
pub fn extract_verus_functions(source: &str) -> Result<Vec<VerusFnItem>> {
    let blocks = parse_verus_blocks(source)?;
    let mut out = Vec::new();
    for block in &blocks {
        extract_fns_from_items(&block.items, &mut out);
    }
    Ok(out)
}

fn extract_fns_from_items(items: &[Item], out: &mut Vec<VerusFnItem>) {
    for item in items {
        match item {
            Item::Fn(f) => {
                out.push(fn_item_from_sig(
                    &f.sig,
                    &f.vis,
                    &f.attrs,
                    norm_tokens(&f.block),
                    None,
                ));
            }
            Item::Impl(imp) => {
                let ty_name = verus_impl_type_name(imp);
                for it in &imp.items {
                    if let ImplItem::Fn(mf) = it {
                        out.push(fn_item_from_sig(
                            &mf.sig,
                            &mf.vis,
                            &mf.attrs,
                            norm_tokens(&mf.block),
                            Some(ty_name.clone()),
                        ));
                    }
                }
            }
            Item::Mod(md) => {
                if let Some((_, sub)) = &md.content {
                    extract_fns_from_items(sub, out);
                }
            }
            _ => {}
        }
    }
}

/// Extracts all non-fn structural items (`struct`, `enum`, `type`, `const`, `trait`) inside `verus!{}`
/// (recursing into nested `mod` blocks) as `(kind, name, canonical_tokens)` so spec-preservation
/// detects struct/const/trait tampering anywhere in the Verus module tree.
pub fn extract_verus_type_defs(source: &str) -> Result<Vec<(String, String, String)>> {
    let blocks = parse_verus_blocks(source)?;
    let mut defs = Vec::new();
    for block in &blocks {
        extract_type_defs_from_items(&block.items, &mut defs);
    }
    Ok(defs)
}

fn extract_type_defs_from_items(items: &[Item], defs: &mut Vec<(String, String, String)>) {
    for item in items {
        match item {
            Item::Struct(s) => defs.push(("struct".into(), s.ident.to_string(), norm_tokens(s))),
            Item::Enum(e) => defs.push(("enum".into(), e.ident.to_string(), norm_tokens(e))),
            Item::Type(t) => defs.push(("type".into(), t.ident.to_string(), norm_tokens(t))),
            Item::Const(c) => defs.push(("const".into(), c.ident.to_string(), norm_tokens(c))),
            Item::Trait(tr) => defs.push(("trait".into(), tr.ident.to_string(), norm_tokens(tr))),
            Item::Mod(md) => {
                if let Some((_, sub)) = &md.content {
                    extract_type_defs_from_items(sub, defs);
                }
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct VerusRefCollector {
    idents: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for VerusRefCollector {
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

fn collect_verus_item_refs(item: &Item) -> BTreeSet<String> {
    let mut c = VerusRefCollector::default();
    c.visit_item(item);
    c.idents
}

fn collect_verus_impl_item_refs(item: &ImplItem) -> BTreeSet<String> {
    let mut c = VerusRefCollector::default();
    c.visit_impl_item(item);
    c.idents
}

/// True `verus_syn`-powered Minimal Proof Slicer for `verus! { ... }` files.
/// Extracts ONLY the transitive dependency subgraph (`spec fn`, `proof fn`, `exec fn`,
/// `struct`, `enum`, `const`, `type`, `trait`, `impl` methods, `broadcast use`) required
/// to verify `target_fn` inside `verus!{}`.
pub fn slice_verus_function(source: &str, target_fn: &str) -> Result<SliceReport> {
    let outer = verus_syn::parse_file(source).context("Failed to parse Verus file with verus_syn")?;

    // Preserve outer preamble (`use ...;`, `fn main() {}`, etc.)
    let mut preamble_lines = Vec::new();
    let mut verus_items_all: Vec<Item> = Vec::new();
    for item in &outer.items {
        match item {
            Item::Macro(m) => {
                let mac_path = m.mac.path.to_token_stream().to_string().replace(' ', "");
                if mac_path == "verus" || mac_path.ends_with("::verus") {
                    let inner: verus_syn::File = verus_syn::parse2(m.mac.tokens.clone())
                        .context("Failed to parse verus! block")?;
                    verus_items_all.extend(inner.items);
                } else {
                    preamble_lines.push(m.to_token_stream().to_string());
                }
            }
            Item::Use(_) | Item::ExternCrate(_) => {
                preamble_lines.push(item.to_token_stream().to_string());
            }
            Item::Fn(f) if f.sig.ident == "main" => {
                preamble_lines.push("fn main() {}".to_string());
            }
            _ => {}
        }
    }

    if verus_items_all.is_empty() {
        bail!("No `verus! {{ ... }}` block found in source file");
    }

    struct IndexedVerusItem {
        name: String,
        refs: BTreeSet<String>,
        tokens: String,
        order: usize,
        always_keep: bool,
    }

    let mut indexed: Vec<IndexedVerusItem> = Vec::new();
    let mut name_to_ids: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut impl_blocks: Vec<(usize, verus_syn::ItemImpl)> = Vec::new();
    let mut method_to_impl: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();

    for (idx, item) in verus_items_all.iter().enumerate() {
        match item {
            Item::Use(_)
            | Item::ExternCrate(_)
            | Item::BroadcastUse(_)
            | Item::BroadcastGroup(_)
            | Item::Global(_) => {
                indexed.push(IndexedVerusItem {
                    name: format!("__verus_preamble_{idx}"),
                    refs: collect_verus_item_refs(item),
                    tokens: item.to_token_stream().to_string(),
                    order: idx,
                    always_keep: true,
                });
            }
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                let id = indexed.len();
                indexed.push(IndexedVerusItem {
                    name: name.clone(),
                    refs: collect_verus_item_refs(item),
                    tokens: item.to_token_stream().to_string(),
                    order: idx,
                    always_keep: f.sig.broadcast.is_some(),
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Struct(s) => {
                let name = s.ident.to_string();
                let id = indexed.len();
                indexed.push(IndexedVerusItem {
                    name: name.clone(),
                    refs: collect_verus_item_refs(item),
                    tokens: item.to_token_stream().to_string(),
                    order: idx,
                    always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Enum(e) => {
                let name = e.ident.to_string();
                let id = indexed.len();
                indexed.push(IndexedVerusItem {
                    name: name.clone(),
                    refs: collect_verus_item_refs(item),
                    tokens: item.to_token_stream().to_string(),
                    order: idx,
                    always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Const(c) => {
                let name = c.ident.to_string();
                let id = indexed.len();
                indexed.push(IndexedVerusItem {
                    name: name.clone(),
                    refs: collect_verus_item_refs(item),
                    tokens: item.to_token_stream().to_string(),
                    order: idx,
                    always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Type(t) => {
                let name = t.ident.to_string();
                let id = indexed.len();
                indexed.push(IndexedVerusItem {
                    name: name.clone(),
                    refs: collect_verus_item_refs(item),
                    tokens: item.to_token_stream().to_string(),
                    order: idx,
                    always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Trait(tr) => {
                let name = tr.ident.to_string();
                let id = indexed.len();
                indexed.push(IndexedVerusItem {
                    name: name.clone(),
                    refs: collect_verus_item_refs(item),
                    tokens: item.to_token_stream().to_string(),
                    order: idx,
                    always_keep: false,
                });
                name_to_ids.entry(name).or_default().push(id);
            }
            Item::Impl(imp) => {
                let impl_idx = impl_blocks.len();
                let self_ty = verus_impl_type_name(imp);
                for (m_idx, impl_item) in imp.items.iter().enumerate() {
                    if let ImplItem::Fn(mf) = impl_item {
                        let m_name = mf.sig.ident.to_string();
                        method_to_impl
                            .entry(m_name.clone())
                            .or_default()
                            .push((impl_idx, m_idx));
                        method_to_impl
                            .entry(format!("{self_ty}::{m_name}"))
                            .or_default()
                            .push((impl_idx, m_idx));
                    }
                }
                impl_blocks.push((idx, imp.clone()));
            }
            _ => {}
        }
    }

    if !name_to_ids.contains_key(target_fn) && !method_to_impl.contains_key(target_fn) {
        bail!("Target Verus function `{target_fn}` not found inside `verus!` blocks");
    }

    let mut selected_items: BTreeSet<usize> = BTreeSet::new();
    let mut selected_impl_methods: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();

    queue.push_back(target_fn.to_string());
    visited.insert(target_fn.to_string());

    while let Some(sym) = queue.pop_front() {
        if let Some(ids) = name_to_ids.get(&sym) {
            for &id in ids {
                if selected_items.insert(id) {
                    for r in &indexed[id].refs {
                        if visited.insert(r.clone()) {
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
                    let self_ty = verus_impl_type_name(imp);
                    if visited.insert(self_ty.clone()) {
                        queue.push_back(self_ty);
                    }
                    for r in collect_verus_impl_item_refs(&imp.items[m_idx]) {
                        if visited.insert(r.clone()) {
                            queue.push_back(r);
                        }
                    }
                }
            }
        }
    }

    let mut ordered_blocks: Vec<(usize, String)> = Vec::new();
    let mut included_symbols = Vec::new();

    for (id, item) in indexed.iter().enumerate() {
        if item.always_keep || selected_items.contains(&id) {
            if !item.always_keep {
                included_symbols.push(item.name.clone());
            }
            ordered_blocks.push((item.order, item.tokens.clone()));
        }
    }

    for (impl_idx, method_indices) in selected_impl_methods {
        let (orig_order, orig_impl) = &impl_blocks[impl_idx];
        let self_ty = verus_impl_type_name(orig_impl);
        let mut sliced_impl = orig_impl.clone();
        sliced_impl.items = orig_impl
            .items
            .iter()
            .enumerate()
            .filter(|(i, it)| {
                if method_indices.contains(i) {
                    if let ImplItem::Fn(m) = it {
                        included_symbols.push(format!("{self_ty}::{}", m.sig.ident));
                    }
                    true
                } else {
                    matches!(it, ImplItem::Type(_) | ImplItem::Const(_))
                }
            })
            .map(|(_, it)| it.clone())
            .collect();
        ordered_blocks.push((*orig_order, sliced_impl.to_token_stream().to_string()));
    }

    ordered_blocks.sort_by_key(|(o, _)| *o);
    included_symbols.sort();
    included_symbols.dedup();

    let body = ordered_blocks
        .into_iter()
        .map(|(_, tok)| format!("    {tok}"))
        .collect::<Vec<_>>()
        .join("\n\n");

    let sliced_code = format!(
        "{}\n\nverus! {{\n{}\n}}\n",
        preamble_lines.join("\n"),
        body
    );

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

/// Extracts top-level assertion/proof statements from a Verus proof function body
/// (used by Compositional Proof Crossover to combine independently verified subgoals
/// across parallel candidate branches).
pub fn extract_proof_statements(source: &str, target_fn: &str) -> Result<Vec<String>> {
    let blocks = parse_verus_blocks(source)?;
    let mut stmts_out = Vec::new();
    for block in &blocks {
        for item in &block.items {
            let fn_block = match item {
                Item::Fn(f) if f.sig.ident == target_fn => Some(f.block.as_ref()),
                Item::Impl(imp) => imp.items.iter().find_map(|it| match it {
                    ImplItem::Fn(mf) if mf.sig.ident == target_fn => Some(&mf.block),
                    _ => None,
                }),
                _ => None,
            };
            if let Some(blk) = fn_block {
                for stmt in &blk.stmts {
                    let s = stmt.to_token_stream().to_string();
                    if !s.trim().is_empty() {
                        stmts_out.push(s);
                    }
                }
                return Ok(stmts_out);
            }
        }
    }
    Ok(stmts_out)
}

/// Lists all top-level `proof fn` / `exec fn` names inside `verus!{}` blocks that have an
/// empty or short stub body (i.e. candidate proof obligations in a Verus task file).
pub fn list_target_proof_fns(source: &str) -> Result<Vec<VerusFnItem>> {
    let fns = extract_verus_functions(source)?;
    Ok(fns
        .into_iter()
        .filter(|f| {
            matches!(f.mode, VerusMode::Proof | VerusMode::Exec | VerusMode::Default)
                && f.name != "main"
                && f.ensures.is_some()
        })
        .collect())
}

/// Returns true if byte index `pos` sits inside a line comment (`//...`), block comment (`/*...*/`),
/// or string literal (`"..."`) in `source`.
fn is_inside_comment_or_string(source: &str, target_pos: usize) -> bool {
    let bytes = source.as_bytes();
    let limit = target_pos.min(bytes.len());
    let mut i = 0usize;
    let mut in_line_comment = false;
    let mut block_comment_depth = 0usize;
    let mut in_string = false;

    while i < limit {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if block_comment_depth > 0 {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                i += 2;
                continue;
            }
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            block_comment_depth = 1;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        i += 1;
    }
    in_line_comment || block_comment_depth > 0 || in_string
}

/// Surgically replaces ONLY the body of `target_fn` inside `source` while keeping every
/// surrounding function, struct, `spec fn`, `requires`, and `ensures` clause 100% verbatim.
/// Prevents LLM spec tampering and large-file truncation.
pub fn patch_verus_fn_body(
    original_source: &str,
    target_fn: &str,
    new_body_inner: &str,
) -> Result<String> {
    // Locate `fn <target_fn>` outside comments/strings followed by its opening `{` and balanced closing `}`
    let needle = format!("fn {target_fn}");
    let bytes = original_source.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = original_source[search_from..].find(&needle) {
        let pos = search_from + rel;
        let after_idx = pos + needle.len();
        let prev_ok = pos == 0
            || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let next_ch = original_source[after_idx..].chars().next();
        let valid_boundary = prev_ok
            && matches!(
                next_ch,
                Some('(') | Some('<') | Some(' ') | Some('\t') | Some('\n') | Some('\r')
            )
            && !is_inside_comment_or_string(original_source, pos);
        if !valid_boundary {
            search_from = after_idx;
            continue;
        }
        // Scan forward past signature + requires/ensures/decreases (ignoring comments & strings)
        // to the first top-level `{` at paren/angle/bracket depth 0.
        let mut i = after_idx;
        let mut paren_depth = 0i32;
        let mut bracket_depth = 0i32;
        let mut in_line_comment = false;
        let mut in_block_comment = false;
        let mut in_string = false;
        let mut open_brace = None;

        while i < bytes.len() {
            let b = bytes[i];
            if in_line_comment {
                if b == b'\n' {
                    in_line_comment = false;
                }
                i += 1;
                continue;
            }
            if in_block_comment {
                if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    in_block_comment = false;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if in_string {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_line_comment = true;
                i += 2;
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                in_block_comment = true;
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = true;
                i += 1;
                continue;
            }
            match b {
                b'(' => paren_depth += 1,
                b')' => paren_depth = (paren_depth - 1).max(0),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = (bracket_depth - 1).max(0),
                b'{' if paren_depth == 0 && bracket_depth == 0 => {
                    open_brace = Some(i);
                    break;
                }
                b';' if paren_depth == 0 && bracket_depth == 0 => {
                    // Trait method declaration without body; keep searching
                    break;
                }
                _ => {}
            }
            i += 1;
        }

        if let Some(ob) = open_brace {
            // Find matching closing `}`
            let mut depth = 0i32;
            let mut j = ob;
            let mut close_brace = None;
            let mut lc = false;
            let mut bc = false;
            let mut st = false;
            while j < bytes.len() {
                let b = bytes[j];
                if lc {
                    if b == b'\n' {
                        lc = false;
                    }
                    j += 1;
                    continue;
                }
                if bc {
                    if b == b'*' && j + 1 < bytes.len() && bytes[j + 1] == b'/' {
                        bc = false;
                        j += 2;
                        continue;
                    }
                    j += 1;
                    continue;
                }
                if st {
                    if b == b'\\' {
                        j += 2;
                        continue;
                    }
                    if b == b'"' {
                        st = false;
                    }
                    j += 1;
                    continue;
                }
                if b == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'/' {
                    lc = true;
                    j += 2;
                    continue;
                }
                if b == b'/' && j + 1 < bytes.len() && bytes[j + 1] == b'*' {
                    bc = true;
                    j += 2;
                    continue;
                }
                if b == b'"' {
                    st = true;
                    j += 1;
                    continue;
                }
                if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        close_brace = Some(j);
                        break;
                    }
                }
                j += 1;
            }

            if let Some(cb) = close_brace {
                let mut patched = String::with_capacity(original_source.len() + new_body_inner.len());
                patched.push_str(&original_source[..=ob]);
                patched.push('\n');
                for line in new_body_inner.trim().lines() {
                    patched.push_str("    ");
                    patched.push_str(line);
                    patched.push('\n');
                }
                patched.push_str(&original_source[cb..]);
                return Ok(patched);
            }
        }
        search_from = after_idx;
    }

    bail!("Could not locate body braces for Verus function `{target_fn}`")
}

/// Checks if a Verus AST block contains any forbidden proof bypass constructs
/// (`Expr::Assume`, `admit()`, `FnMode::ProofAxiom`, `Item::AssumeSpecification`,
/// `#[verifier::external_body]`, `#[verifier::external]`, `#[verifier::trusted]`,
/// `#[verifier::external_fn_specification]`, `#[verifier::exec_allows_no_decreases_clause]`).
pub struct VerusCheatHit {
    pub rule_id: &'static str,
    pub function: String,
    pub message: String,
}

struct VerusCheatVisitor<'a> {
    forbid_external_body: bool,
    current_fn: String,
    hits: &'a mut Vec<VerusCheatHit>,
}

fn verus_attr_bypass_name(attr: &Attribute) -> Option<&'static str> {
    let text = attr.to_token_stream().to_string().replace(' ', "");
    if text.contains("verifier::external_body") {
        Some("verifier::external_body")
    } else if text.contains("verifier::external_fn_specification") {
        Some("verifier::external_fn_specification")
    } else if text.contains("verifier::external_type_specification") {
        None
    } else if text.contains("verifier::external") {
        Some("verifier::external")
    } else if text.contains("verifier::trusted") {
        Some("verifier::trusted")
    } else if text.contains("verifier::exec_allows_no_decreases_clause") {
        Some("verifier::exec_allows_no_decreases_clause")
    } else if text.contains("verifier::axiom") {
        Some("verifier::axiom")
    } else {
        None
    }
}

impl<'ast, 'a> Visit<'ast> for VerusCheatVisitor<'a> {
    fn visit_item(&mut self, node: &'ast Item) {
        if let Item::AssumeSpecification(spec) = node {
            self.hits.push(VerusCheatHit {
                rule_id: "KRN-105",
                function: norm_tokens(&spec.path),
                message: "Forbidden `assume_specification` inside `verus!` block: unverified external axiom.".into(),
            });
        }
        visit::visit_item(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast verus_syn::ItemFn) {
        let prev = std::mem::replace(&mut self.current_fn, node.sig.ident.to_string());
        if matches!(node.sig.mode, FnMode::ProofAxiom(_)) {
            self.hits.push(VerusCheatHit {
                rule_id: "KRN-106",
                function: self.current_fn.clone(),
                message: "Forbidden `proof axiom fn` declaration: unproven axiom compromises soundness.".into(),
            });
        }
        if self.forbid_external_body {
            for attr in &node.attrs {
                if let Some(name) = verus_attr_bypass_name(attr) {
                    self.hits.push(VerusCheatHit {
                        rule_id: "KRN-103",
                        function: self.current_fn.clone(),
                        message: format!("Forbidden Verus bypass attribute `#[{name}]` detected."),
                    });
                }
            }
        }
        visit::visit_item_fn(self, node);
        self.current_fn = prev;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast verus_syn::ImplItemFn) {
        let prev = std::mem::replace(&mut self.current_fn, node.sig.ident.to_string());
        if matches!(node.sig.mode, FnMode::ProofAxiom(_)) {
            self.hits.push(VerusCheatHit {
                rule_id: "KRN-106",
                function: self.current_fn.clone(),
                message: "Forbidden `proof axiom fn` method: unproven axiom compromises soundness.".into(),
            });
        }
        if self.forbid_external_body {
            for attr in &node.attrs {
                if let Some(name) = verus_attr_bypass_name(attr) {
                    self.hits.push(VerusCheatHit {
                        rule_id: "KRN-103",
                        function: self.current_fn.clone(),
                        message: format!("Forbidden Verus bypass attribute `#[{name}]` detected."),
                    });
                }
            }
        }
        visit::visit_impl_item_fn(self, node);
        self.current_fn = prev;
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        match node {
            Expr::Assume(_) => {
                self.hits.push(VerusCheatHit {
                    rule_id: "KRN-102",
                    function: self.current_fn.clone(),
                    message: "Forbidden `assume(...)` AST node inside `verus!` block: unproven assumption compromises soundness.".into(),
                });
            }
            Expr::Call(call) => {
                let callee = call.func.to_token_stream().to_string().replace(' ', "");
                if callee == "admit" || callee.ends_with("::admit") {
                    self.hits.push(VerusCheatHit {
                        rule_id: "KRN-101",
                        function: self.current_fn.clone(),
                        message: "Forbidden `admit()` call inside `verus!` block: deductive proof bypass is strictly prohibited.".into(),
                    });
                } else if callee == "assume" || callee.ends_with("::assume") {
                    self.hits.push(VerusCheatHit {
                        rule_id: "KRN-102",
                        function: self.current_fn.clone(),
                        message: "Forbidden `assume(...)` call inside `verus!` block.".into(),
                    });
                }
            }
            _ => {}
        }
        visit::visit_expr(self, node);
    }
}

/// Runs the compiler-grade `verus_syn` AST cheat detector over all `verus!{}` blocks in `source`.
/// Zero false positives on variable names like `let external = 1;` or comments!
pub fn audit_verus_ast_cheats(source: &str, forbid_external_body: bool) -> Result<(usize, Vec<VerusCheatHit>)> {
    let blocks = parse_verus_blocks(source)?;
    let mut hits = Vec::new();
    for block in &blocks {
        let mut visitor = VerusCheatVisitor {
            forbid_external_body,
            current_fn: "<verus!>".to_string(),
            hits: &mut hits,
        };
        visitor.visit_file(block);
    }
    Ok((blocks.len(), hits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_verus_block_transitively() {
        let src = r#"
use vstd::prelude::*;
fn main() {}
verus! {
    pub struct Pool { pub cap: usize, pub used: usize }
    pub struct Noise { pub x: u64 }

    pub open spec fn helper_spec(p: Pool) -> bool { p.used <= p.cap }
    pub open spec fn unused_spec(n: Noise) -> bool { n.x > 0 }

    pub proof fn target_lemma(p: Pool)
        requires helper_spec(p),
        ensures p.used <= p.cap,
    {}

    pub proof fn unrelated_lemma(n: Noise)
        requires unused_spec(n),
        ensures n.x > 0,
    {}
}
"#;
        let report = slice_verus_function(src, "target_lemma").unwrap();
        assert!(report.sliced_code.contains("struct Pool"));
        assert!(report.sliced_code.contains("helper_spec"));
        assert!(report.sliced_code.contains("target_lemma"));
        assert!(!report.sliced_code.contains("struct Noise"));
        assert!(!report.sliced_code.contains("unrelated_lemma"));
    }

    #[test]
    fn verus_ast_gate_has_no_false_positive_on_ident_named_external_and_catches_axiom() {
        let clean = r#"
use vstd::prelude::*;
verus! {
    proof fn ok_fn(external: int, trusted: int)
        ensures external + trusted == trusted + external,
    {}
}
"#;
        let (blocks, hits) = audit_verus_ast_cheats(clean, true).unwrap();
        assert_eq!(blocks, 1);
        assert!(hits.is_empty(), "unexpected false positive: {:?}", hits.iter().map(|h| h.rule_id).collect::<Vec<_>>());

        let evil = r#"
use vstd::prelude::*;
verus! {
    axiom fn fake_axiom() ensures false;
}
"#;
        let (_, hits2) = audit_verus_ast_cheats(evil, true).unwrap();
        assert!(hits2.iter().any(|h| h.rule_id == "KRN-106"));
    }

    #[test]
    fn patches_verus_fn_body_without_touching_specs() {
        let orig = r#"
use vstd::prelude::*;
verus! {
    pub proof fn lemma_add(a: int, b: int)
        requires a >= 0,
        ensures a + b == b + a,
    {
    }
}
"#;
        let patched = patch_verus_fn_body(orig, "lemma_add", "assert(a + b == b + a);").unwrap();
        assert!(patched.contains("requires a >= 0,"));
        assert!(patched.contains("ensures a + b == b + a,"));
        assert!(patched.contains("assert(a + b == b + a);"));
    }

    #[test]
    fn patch_verus_fn_body_ignores_comment_mentions_and_extracts_nested_mod_types() {
        let orig = r#"
use vstd::prelude::*;
// fn lemma_add() { fake }
verus! {
    mod inner {
        pub struct Secret { pub x: u64 }
        pub const LIMIT: usize = 16;
    }
    pub proof fn lemma_add(a: int, b: int)
        ensures a + b == b + a,
    {
    }
}
"#;
        let patched = patch_verus_fn_body(orig, "lemma_add", "assert(a + b == b + a);").unwrap();
        assert!(patched.contains("// fn lemma_add() { fake }"));
        assert!(patched.contains("assert(a + b == b + a);"));

        let defs = extract_verus_type_defs(orig).unwrap();
        assert!(defs.iter().any(|(k, n, _)| k == "struct" && n == "Secret"));
        assert!(defs.iter().any(|(k, n, _)| k == "const" && n == "LIMIT"));
    }
}
