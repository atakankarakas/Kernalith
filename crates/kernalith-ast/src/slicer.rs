use anyhow::{bail, Context, Result};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use syn::visit::{self, Visit};
use syn::{ExprCall, ExprMethodCall, ExprPath, ImplItem, Item, TypePath};
use walkdir::WalkDir;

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
/// from a Rust or Verus source file.
/// - Automatically delegates `verus! { ... }` files to `verus_ast::slice_verus_function`
///   powered by `verus_syn` (solving the 0% slicing limitation on Verus blocks).
/// - For standard Rust / nightly stdlib files, handles free functions, structs/enums/consts/types,
///   and individual methods inside large `impl` blocks.
pub fn slice_function(source: &str, target_fn: &str) -> Result<SliceReport> {
    if source.contains("verus!") {
        if let Ok(report) = crate::verus_ast::slice_verus_function(source, target_fn) {
            return Ok(report);
        }
    }

    let file: syn::File =
        crate::parse_rust_lenient(source, "Failed to parse Rust source with syn")?;

    let mut items_by_id: Vec<IndexedItem> = Vec::new();
    let mut name_to_ids: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut method_to_impl: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut impl_blocks: Vec<(usize, syn::ItemImpl)> = Vec::new();

    for (idx, item) in file.items.iter().enumerate() {
        match item {
            Item::Use(_) | Item::ExternCrate(_) | Item::Macro(_) => {
                let rendered = render_single_item(item);
                items_by_id.push(IndexedItem {
                    name: format!("__preamble_{idx}"),
                    refs: BTreeSet::new(),
                    rendered,
                    order: idx,
                    is_always_keep: true,
                });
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

    let mut selected_items: BTreeSet<usize> = BTreeSet::new();
    let mut selected_impl_methods: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited_names: BTreeSet<String> = BTreeSet::new();

    if !name_to_ids.contains_key(target_fn) && !method_to_impl.contains_key(target_fn) {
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

/// Multi-file Cargo crate/workspace Minimal Proof Slicer powered by `cargo_metadata` + `walkdir`.
/// Walks all `.rs` modules across the crate root, builds a cross-file transitive symbol graph,
/// and extracts ONLY the definitions referenced from `target_fn` across every module.
pub fn slice_workspace_function(manifest_path: &Path, target_fn: &str) -> Result<SliceReport> {
    let meta = cargo_metadata::MetadataCommand::new()
        .manifest_path(manifest_path)
        .no_deps()
        .exec()
        .with_context(|| format!("Failed to read cargo metadata for {}", manifest_path.display()))?;

    let mut rs_files = Vec::new();
    for pkg in &meta.packages {
        let pkg_dir = pkg.manifest_path.parent().map(|p| p.as_std_path()).unwrap_or(Path::new("."));
        let src_dir = pkg_dir.join("src");
        if src_dir.exists() {
            for entry in WalkDir::new(&src_dir).into_iter().filter_map(|e| e.ok()) {
                if entry.file_type().is_file()
                    && entry.path().extension().and_then(|s| s.to_str()) == Some("rs")
                {
                    rs_files.push(entry.path().to_path_buf());
                }
            }
        }
    }
    rs_files.sort();
    rs_files.dedup();

    if rs_files.is_empty() {
        bail!("No `.rs` files found in Cargo workspace {}", manifest_path.display());
    }

    struct CrossFileItem {
        file_label: String,
        name: String,
        refs: BTreeSet<String>,
        rendered: String,
    }

    let mut all_items: Vec<CrossFileItem> = Vec::new();
    let mut name_to_ids: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut total_lines = 0usize;
    let mut total_chars = 0usize;

    for path in &rs_files {
        let src = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        total_lines += src.lines().count();
        total_chars += src.len();

        let file_label = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.rs")
            .to_string();

        let Ok(parsed) = crate::parse_rust_lenient(&src, "parse workspace file") else {
            continue;
        };

        for item in &parsed.items {
            match item {
                Item::Fn(f) => {
                    let name = f.sig.ident.to_string();
                    let mut c = RefCollector::default();
                    c.visit_item_fn(f);
                    let id = all_items.len();
                    all_items.push(CrossFileItem {
                        file_label: file_label.clone(),
                        name: name.clone(),
                        refs: c.idents,
                        rendered: render_single_item(item),
                    });
                    name_to_ids.entry(name).or_default().push(id);
                }
                Item::Struct(s) => {
                    let name = s.ident.to_string();
                    let mut c = RefCollector::default();
                    c.visit_item_struct(s);
                    let id = all_items.len();
                    all_items.push(CrossFileItem {
                        file_label: file_label.clone(),
                        name: name.clone(),
                        refs: c.idents,
                        rendered: render_single_item(item),
                    });
                    name_to_ids.entry(name).or_default().push(id);
                }
                Item::Enum(e) => {
                    let name = e.ident.to_string();
                    let mut c = RefCollector::default();
                    c.visit_item_enum(e);
                    let id = all_items.len();
                    all_items.push(CrossFileItem {
                        file_label: file_label.clone(),
                        name: name.clone(),
                        refs: c.idents,
                        rendered: render_single_item(item),
                    });
                    name_to_ids.entry(name).or_default().push(id);
                }
                Item::Const(cn) => {
                    let name = cn.ident.to_string();
                    let mut c = RefCollector::default();
                    c.visit_item_const(cn);
                    let id = all_items.len();
                    all_items.push(CrossFileItem {
                        file_label: file_label.clone(),
                        name: name.clone(),
                        refs: c.idents,
                        rendered: render_single_item(item),
                    });
                    name_to_ids.entry(name).or_default().push(id);
                }
                Item::Type(t) => {
                    let name = t.ident.to_string();
                    let mut c = RefCollector::default();
                    c.visit_item_type(t);
                    let id = all_items.len();
                    all_items.push(CrossFileItem {
                        file_label: file_label.clone(),
                        name: name.clone(),
                        refs: c.idents,
                        rendered: render_single_item(item),
                    });
                    name_to_ids.entry(name).or_default().push(id);
                }
                Item::Impl(imp) => {
                    let self_ty = impl_self_type_name(imp);
                    for m in &imp.items {
                        if let ImplItem::Fn(mf) = m {
                            let m_name = mf.sig.ident.to_string();
                            let qual = format!("{self_ty}::{m_name}");
                            let mut refs = collect_refs(m);
                            refs.insert(self_ty.clone());
                            let mut single_impl = imp.clone();
                            single_impl.items = vec![m.clone()];
                            let id = all_items.len();
                            all_items.push(CrossFileItem {
                                file_label: file_label.clone(),
                                name: qual.clone(),
                                refs,
                                rendered: render_single_item(&Item::Impl(single_impl)),
                            });
                            name_to_ids.entry(m_name).or_default().push(id);
                            name_to_ids.entry(qual).or_default().push(id);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if !name_to_ids.contains_key(target_fn) {
        bail!(
            "Target function `{target_fn}` not found across {} file(s) in workspace",
            rs_files.len()
        );
    }

    // BFS across all files, skipping ultra-common method names to avoid cross-file explosion
    const NOISY_GENERIC_NAMES: &[&str] = &[
        "new", "default", "clone", "fmt", "eq", "cmp", "from", "into", "len", "is_empty",
        "as_ref", "as_mut", "deref", "drop", "push", "pop", "get", "set", "iter", "next",
    ];

    let mut selected: BTreeSet<usize> = BTreeSet::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    queue.push_back(target_fn.to_string());
    visited.insert(target_fn.to_string());

    while let Some(sym) = queue.pop_front() {
        let is_target = sym == target_fn;
        if !is_target && NOISY_GENERIC_NAMES.contains(&sym.as_str()) {
            continue;
        }
        if let Some(ids) = name_to_ids.get(&sym) {
            for &id in ids {
                if selected.insert(id) {
                    for r in &all_items[id].refs {
                        if visited.insert(r.clone()) {
                            queue.push_back(r.clone());
                        }
                    }
                }
            }
        }
    }

    let mut included_symbols = Vec::new();
    let mut blocks = Vec::new();
    for id in selected {
        let item = &all_items[id];
        included_symbols.push(format!("{}::{}", item.file_label, item.name));
        blocks.push(format!("// === [{}] ===\n{}", item.file_label, item.rendered));
    }

    let sliced_code = blocks.join("\n\n");
    let sliced_lines = sliced_code.lines().count();
    let sliced_chars = sliced_code.len();
    let reduction_percent = if total_chars == 0 {
        0.0
    } else {
        ((total_chars.saturating_sub(sliced_chars)) as f64 / total_chars as f64) * 100.0
    };

    Ok(SliceReport {
        target_fn: target_fn.to_string(),
        included_symbols,
        original_lines: total_lines,
        sliced_lines,
        original_chars: total_chars,
        sliced_chars,
        reduction_percent,
        sliced_code,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedSymbol {
    pub kind: String,
    pub name: String,
    pub signature: String,
    pub inbound_refs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedFile {
    pub path: String,
    pub pagerank: f64,
    pub lines: usize,
    pub symbols: Vec<RankedSymbol>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoMapReport {
    pub root: String,
    pub files_scanned: usize,
    pub total_symbols: usize,
    pub ranked_files: Vec<RankedFile>,
    pub map_text: String,
}

/// Builds an Aider-inspired PageRank architectural symbol map over all `.rs` files under `root_dir`.
/// Extracts struct/enum/trait/fn/method definitions and cross-file identifier references, weights
/// edges inversely by symbol fan-out, runs 20 iterations of deterministic PageRank (d = 0.85),
/// and produces a compact token-budgeted summary (`map_text`) for LLM context packing.
pub fn build_repo_map(
    root_dir: &Path,
    max_files: usize,
    max_chars: usize,
) -> Result<RepoMapReport> {
    let mut rs_files = Vec::new();
    for entry in WalkDir::new(root_dir)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                "target" | ".git" | "node_modules" | ".kernalith" | "dist" | "build"
            )
        })
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_file()
            && entry.path().extension().and_then(|s| s.to_str()) == Some("rs")
        {
            rs_files.push(entry.path().to_path_buf());
        }
    }
    rs_files.sort();
    if rs_files.is_empty() {
        bail!("No `.rs` files found under {}", root_dir.display());
    }

    struct FileInfo {
        rel_path: String,
        lines: usize,
        defs: Vec<(String, String, String)>, // (kind, name, signature)
        refs: BTreeSet<String>,
    }

    const COMMON_NOISE: &[&str] = &[
        "new", "default", "clone", "fmt", "eq", "cmp", "from", "into", "len", "is_empty", "iter",
        "next", "get", "set", "push", "pop", "ok", "err", "some", "none", "main", "tests", "test",
        "String", "Vec", "Option", "Result", "Box", "Path", "PathBuf", "Self", "usize", "u8",
        "u32", "u64", "i32", "i64", "bool", "str",
    ];

    let mut files_info: Vec<FileInfo> = Vec::new();
    let mut sym_to_def_files: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut sym_ref_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_symbols = 0usize;

    for path in &rs_files {
        let Ok(src) = fs::read_to_string(path) else {
            continue;
        };
        let rel_path = path
            .strip_prefix(root_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let lines = src.lines().count();
        let mut defs: Vec<(String, String, String)> = Vec::new();
        let mut refs: BTreeSet<String> = BTreeSet::new();

        if let Ok(parsed) = crate::parse_rust_lenient(&src, "parse file for repo map") {
            collect_repo_map_items(&parsed.items, &mut defs, &mut refs);
        }
        if src.contains("verus!") {
            if let Ok(vfns) = crate::verus_ast::extract_verus_functions(&src) {
                for vf in vfns {
                    defs.push(("verus_fn".into(), vf.name.clone(), compact_sig(&vf.signature)));
                }
            }
        }

        let file_idx = files_info.len();
        total_symbols += defs.len();
        for (_, name, _) in &defs {
            if name.len() >= 3 && !COMMON_NOISE.contains(&name.as_str()) {
                let entry = sym_to_def_files.entry(name.clone()).or_default();
                if !entry.contains(&file_idx) {
                    entry.push(file_idx);
                }
            }
        }
        for r in &refs {
            if r.len() >= 3 && !COMMON_NOISE.contains(&r.as_str()) {
                *sym_ref_counts.entry(r.clone()).or_insert(0) += 1;
            }
        }
        files_info.push(FileInfo {
            rel_path,
            lines,
            defs,
            refs,
        });
    }

    let n = files_info.len();
    if n == 0 {
        bail!("No readable `.rs` files under {}", root_dir.display());
    }

    // Build weighted directed edges: referencing file u -> defining file v
    let mut adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    for (u, info) in files_info.iter().enumerate() {
        let mut weights: BTreeMap<usize, f64> = BTreeMap::new();
        for sym in &info.refs {
            if let Some(def_files) = sym_to_def_files.get(sym) {
                let fanout = def_files.len() as f64;
                // Rare cross-file definitions carry stronger architectural centrality
                let w = 1.0 / fanout;
                for &v in def_files {
                    if v != u {
                        *weights.entry(v).or_insert(0.0) += w;
                    }
                }
            }
        }
        adj[u] = weights.into_iter().collect();
    }

    // Deterministic PageRank (damping = 0.85, 20 iterations)
    let damping = 0.85_f64;
    let mut rank = vec![1.0 / n as f64; n];
    for _ in 0..20 {
        let mut next = vec![(1.0 - damping) / n as f64; n];
        let mut dangling = 0.0_f64;
        for u in 0..n {
            let out_sum: f64 = adj[u].iter().map(|(_, w)| *w).sum();
            if out_sum <= 0.0 {
                dangling += rank[u];
            } else {
                for &(v, w) in &adj[u] {
                    next[v] += damping * rank[u] * (w / out_sum);
                }
            }
        }
        let share = damping * dangling / n as f64;
        for r in &mut next {
            *r += share;
        }
        rank = next;
    }

    let mut ranked_files: Vec<RankedFile> = files_info
        .into_iter()
        .enumerate()
        .map(|(idx, info)| {
            let mut syms: Vec<RankedSymbol> = info
                .defs
                .into_iter()
                .map(|(kind, name, signature)| {
                    let inbound_refs = *sym_ref_counts.get(&name).unwrap_or(&0);
                    RankedSymbol {
                        kind,
                        name,
                        signature,
                        inbound_refs,
                    }
                })
                .collect();
            syms.sort_by(|a, b| {
                b.inbound_refs
                    .cmp(&a.inbound_refs)
                    .then_with(|| a.name.cmp(&b.name))
            });
            syms.truncate(12);
            RankedFile {
                path: info.rel_path,
                pagerank: (rank[idx] * 10_000.0).round() / 10_000.0,
                lines: info.lines,
                symbols: syms,
            }
        })
        .collect();

    ranked_files.sort_by(|a, b| {
        b.pagerank
            .partial_cmp(&a.pagerank)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });

    let files_scanned = ranked_files.len();
    let keep = if max_files == 0 {
        ranked_files.len()
    } else {
        max_files.min(ranked_files.len())
    };
    ranked_files.truncate(keep);

    let budget = if max_chars == 0 { 16_000 } else { max_chars };
    let mut map_text = String::new();
    for rf in &ranked_files {
        let mut block = format!("{} (rank={:.4}, {}L):\n", rf.path, rf.pagerank, rf.lines);
        for s in &rf.symbols {
            block.push_str(&format!("  - [{}] {} (refs={})\n", s.kind, s.signature, s.inbound_refs));
        }
        if map_text.len() + block.len() > budget && !map_text.is_empty() {
            break;
        }
        map_text.push_str(&block);
    }

    Ok(RepoMapReport {
        root: root_dir.display().to_string(),
        files_scanned,
        total_symbols,
        ranked_files,
        map_text,
    })
}

fn is_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        let s = a.to_token_stream().to_string().replace(' ', "");
        s.contains("cfg(test)")
    })
}

fn collect_repo_map_items(
    items: &[Item],
    defs: &mut Vec<(String, String, String)>,
    refs: &mut BTreeSet<String>,
) {
    for item in items {
        match item {
            Item::Struct(s) => {
                let n = s.ident.to_string();
                let mut c = RefCollector::default();
                c.visit_item_struct(s);
                refs.extend(c.idents);
                defs.push(("struct".into(), n.clone(), format!("struct {n}")));
            }
            Item::Enum(e) => {
                let n = e.ident.to_string();
                let mut c = RefCollector::default();
                c.visit_item_enum(e);
                refs.extend(c.idents);
                defs.push(("enum".into(), n.clone(), format!("enum {n}")));
            }
            Item::Trait(tr) => {
                let n = tr.ident.to_string();
                let mut c = RefCollector::default();
                c.visit_item_trait(tr);
                refs.extend(c.idents);
                defs.push(("trait".into(), n.clone(), format!("trait {n}")));
            }
            Item::Fn(f) => {
                let n = f.sig.ident.to_string();
                let sig = f.sig.to_token_stream().to_string();
                let mut c = RefCollector::default();
                c.visit_item_fn(f);
                refs.extend(c.idents);
                defs.push(("fn".into(), n, compact_sig(&sig)));
            }
            Item::Impl(imp) => {
                let self_ty = impl_self_type_name(imp);
                for m in &imp.items {
                    if let ImplItem::Fn(mf) = m {
                        let m_name = mf.sig.ident.to_string();
                        let sig = mf.sig.to_token_stream().to_string();
                        refs.extend(collect_refs(m));
                        defs.push((
                            "method".into(),
                            m_name,
                            format!("{self_ty}::{}", compact_sig(&sig)),
                        ));
                    }
                }
            }
            Item::Type(t) => {
                let n = t.ident.to_string();
                defs.push(("type".into(), n.clone(), format!("type {n}")));
            }
            Item::Const(c_item) => {
                let n = c_item.ident.to_string();
                let mut c = RefCollector::default();
                c.visit_item_const(c_item);
                refs.extend(c.idents);
                defs.push(("const".into(), n.clone(), format!("const {n}")));
            }
            Item::Mod(md) if !is_cfg_test_attr(&md.attrs) => {
                if let Some((_, sub_items)) = &md.content {
                    collect_repo_map_items(sub_items, defs, refs);
                }
            }
            _ => {}
        }
    }
}

fn compact_sig(sig: &str) -> String {
    let single = sig.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() > 110 {
        let prefix: String = single.chars().take(107).collect();
        format!("{prefix}...")
    } else {
        single
    }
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

    #[test]
    fn builds_pagerank_repo_map_favoring_core_types() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("core_model.rs"),
            "pub struct CoreState { pub x: u64 }\npub fn validate_state(s: &CoreState) -> bool { s.x > 0 }\n",
        )
        .unwrap();
        fs::write(
            src.join("worker_a.rs"),
            "use crate::core_model::{CoreState, validate_state};\npub fn run_a(s: &CoreState) -> bool { validate_state(s) }\n",
        )
        .unwrap();
        fs::write(
            src.join("worker_b.rs"),
            "use crate::core_model::{CoreState, validate_state};\npub fn run_b(s: &CoreState) -> bool { validate_state(s) }\n",
        )
        .unwrap();
        fs::write(src.join("leaf.rs"), "pub fn unused_leaf() -> u32 { 7 }\n").unwrap();

        let map = build_repo_map(tmp.path(), 10, 4096).expect("repo map succeeds");
        assert_eq!(map.files_scanned, 4);
        assert_eq!(
            map.ranked_files[0].path, "src/core_model.rs",
            "most-referenced file should rank #1: {:?}",
            map.ranked_files
        );
        assert!(map.map_text.contains("struct CoreState"));
    }

    #[test]
    fn repo_map_indexes_inline_mods_and_handles_utf8_signatures() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("nested.rs"),
            r#"
pub mod engine {
    pub const MAX_SLOTS: usize = 64;
    pub struct InnerEngine { pub id: u64 }
}
#[cfg(test)]
mod tests {
    pub struct TestOnlyNoise { pub x: u8 }
}
"#,
        )
        .unwrap();

        let map = build_repo_map(tmp.path(), 10, 4096).expect("repo map succeeds");
        assert!(map.map_text.contains("struct InnerEngine"));
        assert!(map.map_text.contains("const MAX_SLOTS"));
        assert!(!map.map_text.contains("TestOnlyNoise"));

        let med_utf8 = format!("fn f_{}()", "ğ".repeat(80));
        assert_eq!(compact_sig(&med_utf8), med_utf8);
        let long_utf8 = format!("fn f_{}()", "ğ".repeat(120));
        let compacted = compact_sig(&long_utf8);
        assert!(compacted.ends_with("..."));
        assert_eq!(compacted.chars().count(), 110);
    }
}
