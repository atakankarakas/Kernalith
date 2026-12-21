use anyhow::{Context, Result};
use kernalith_ast::{extract_verus_functions, VerusMode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VstdLemma {
    pub module_path: String,
    pub name: String,
    pub impl_type: Option<String>,
    pub is_broadcast: bool,
    pub signature: String,
    pub requires: Option<String>,
    pub ensures: Option<String>,
}

impl VstdLemma {
    pub fn full_path(&self) -> String {
        match &self.impl_type {
            Some(ty) => format!("{}::{}::{}", self.module_path, ty, self.name),
            None => format!("{}::{}", self.module_path, self.name),
        }
    }

    pub fn prompt_snippet(&self) -> String {
        let bcast = if self.is_broadcast { "broadcast " } else { "" };
        let mut s = format!("// {bcast}lemma `{}`\n{}", self.full_path(), self.signature);
        if let Some(r) = &self.requires {
            s.push_str(&format!("\n    requires {r}"));
        }
        if let Some(e) = &self.ensures {
            s.push_str(&format!("\n    ensures {e}"));
        }
        s
    }

    fn indexable_text(&self) -> String {
        format!(
            "{} {} {} {} {} {}",
            self.module_path,
            self.impl_type.as_deref().unwrap_or(""),
            self.name,
            self.signature,
            self.requires.as_deref().unwrap_or(""),
            self.ensures.as_deref().unwrap_or("")
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VstdHit {
    pub score: f64,
    pub lemma: VstdLemma,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VstdIndex {
    pub lemmas: Vec<VstdLemma>,
    #[serde(skip)]
    doc_freq: HashMap<String, usize>,
    #[serde(skip)]
    doc_tokens: Vec<HashMap<String, usize>>,
    #[serde(skip)]
    avg_doc_len: f64,
}

impl VstdIndex {
    pub fn empty() -> Self {
        Self {
            lemmas: Vec::new(),
            doc_freq: HashMap::new(),
            doc_tokens: Vec::new(),
            avg_doc_len: 1.0,
        }
    }

    pub fn len(&self) -> usize {
        self.lemmas.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lemmas.is_empty()
    }

    /// Returns `(verus_vstd_count, verifast_rsspec_count)`.
    pub fn count_by_backend(&self) -> (usize, usize) {
        let verifast = self
            .lemmas
            .iter()
            .filter(|l| l.module_path.starts_with("verifast::"))
            .count();
        (self.lemmas.len().saturating_sub(verifast), verifast)
    }

    /// Walks official Verus `source/vstd` files, parses every `verus!{}` block via `verus_syn`,
    /// and indexes all `pub proof fn` / `pub broadcast proof fn` lemmas with BM25 statistics.
    pub fn build_from_dir(vstd_src_dir: &Path) -> Result<Self> {
        let mut lemmas = Vec::new();

        for entry in WalkDir::new(vstd_src_dir).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            let rel = match path.strip_prefix(vstd_src_dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            // Skip internal-only implementation files not meant for direct user imports
            let rel_str = rel.to_string_lossy();
            if rel_str.contains("internals")
                || rel_str == "build.rs"
                || rel_str == "vstd.rs"
                || rel_str.contains("state_machine_internal")
            {
                continue;
            }

            let module_path = derive_vstd_module_path(rel);
            let Ok(src) = fs::read_to_string(path) else {
                continue;
            };
            let Ok(fns) = extract_verus_functions(&src) else {
                continue;
            };

            for f in fns {
                if !f.is_public {
                    continue;
                }
                if f.mode != VerusMode::Proof {
                    continue;
                }
                if f.ensures.is_none() {
                    continue;
                }
                lemmas.push(VstdLemma {
                    module_path: module_path.clone(),
                    name: f.name,
                    impl_type: f.impl_type,
                    is_broadcast: f.is_broadcast,
                    signature: f.signature,
                    requires: f.requires,
                    ensures: f.ensures,
                });
            }
        }

        let mut idx = Self {
            lemmas,
            doc_freq: HashMap::new(),
            doc_tokens: Vec::new(),
            avg_doc_len: 1.0,
        };
        idx.rebuild_bm25();
        Ok(idx)
    }

    /// Parses VeriFast `.rsspec` separation-logic specification files (`lemma`, `pred`, `fix`)
    /// and merges them into the BM25 lemma index for unified multi-verifier search.
    pub fn add_verifast_rsspec_dir(&mut self, rsspec_dir: &Path) -> usize {
        let mut added = 0usize;
        for entry in WalkDir::new(rsspec_dir).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("rsspec") {
                continue;
            }
            let Ok(src) = fs::read_to_string(p) else {
                continue;
            };
            let rel = p
                .strip_prefix(rsspec_dir)
                .unwrap_or(p)
                .to_string_lossy()
                .replace(['/', '\\'], "::");
            let mod_path = format!("verifast::{}", rel.trim_end_matches(".rsspec"));
            let parsed = parse_verifast_rsspec(&src, &mod_path);
            added += parsed.len();
            self.lemmas.extend(parsed);
        }
        if added > 0 {
            self.rebuild_bm25();
        }
        added
    }

    pub fn save(&self, cache_path: &Path) -> Result<()> {
        if let Some(parent) = cache_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string(&self.lemmas)?;
        let tmp_path = cache_path.with_extension(format!("json.tmp.{}", std::process::id()));
        fs::write(&tmp_path, json)
            .with_context(|| format!("Write temp index {}", tmp_path.display()))?;
        fs::rename(&tmp_path, cache_path)
            .with_context(|| format!("Atomically persist {}", cache_path.display()))?;
        Ok(())
    }

    pub fn load(cache_path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(cache_path)?;
        let lemmas: Vec<VstdLemma> = serde_json::from_str(&raw)?;
        let mut idx = Self {
            lemmas,
            doc_freq: HashMap::new(),
            doc_tokens: Vec::new(),
            avg_doc_len: 1.0,
        };
        idx.rebuild_bm25();
        Ok(idx)
    }

    /// Loads cached `.kernalith/vstd_index.json` or auto-builds from `KERNALITH_VSTD_PATH` /
    /// `data/verus-vstd/source/vstd` AND merges bundled official VeriFast `.rsspec` prelude files
    /// from `KERNALITH_RSSPEC_PATH` / `data/verifast-rsspec`.
    pub fn load_or_build(project_root: &Path) -> Self {
        let cache_path = project_root.join(".kernalith").join("vstd_index.json");
        let rsspec_dir = [
            std::env::var("KERNALITH_RSSPEC_PATH").ok().map(PathBuf::from),
            Some(project_root.join("data/verifast-rsspec")),
            Some(PathBuf::from("data/verifast-rsspec")),
        ]
        .into_iter()
        .flatten()
        .find(|p| p.is_dir());

        if cache_path.exists() {
            if let Ok(mut idx) = Self::load(&cache_path) {
                if !idx.is_empty() {
                    let (_, vf_count) = idx.count_by_backend();
                    if vf_count == 0 {
                        if let Some(ref rd) = rsspec_dir {
                            if idx.add_verifast_rsspec_dir(rd) > 0 {
                                let _ = idx.save(&cache_path);
                            }
                        }
                    }
                    return idx;
                }
            }
        }
        let candidates = [
            std::env::var("KERNALITH_VSTD_PATH").ok().map(PathBuf::from),
            Some(project_root.join("data/verus-vstd/source/vstd")),
            Some(PathBuf::from("data/verus-vstd/source/vstd")),
        ];
        let mut idx = Self::empty();
        for cand in candidates.into_iter().flatten() {
            if cand.exists() {
                if let Ok(built) = Self::build_from_dir(&cand) {
                    if !built.is_empty() {
                        idx = built;
                        break;
                    }
                }
            }
        }
        if let Some(ref rd) = rsspec_dir {
            idx.add_verifast_rsspec_dir(rd);
        }
        if !idx.is_empty() {
            let _ = idx.save(&cache_path);
        }
        idx
    }

    fn rebuild_bm25(&mut self) {
        self.doc_freq.clear();
        self.doc_tokens.clear();
        let mut total_len = 0usize;

        for lemma in &self.lemmas {
            let toks = tokenize_for_bm25(&lemma.indexable_text());
            total_len += toks.values().sum::<usize>();
            for term in toks.keys() {
                *self.doc_freq.entry(term.clone()).or_insert(0) += 1;
            }
            self.doc_tokens.push(toks);
        }
        self.avg_doc_len = if self.lemmas.is_empty() {
            1.0
        } else {
            (total_len as f64 / self.lemmas.len() as f64).max(1.0)
        };
    }

    /// Retrieves top-k official `vstd` lemmas ranked by BM25 + structural Verus operator match.
    pub fn search(&self, query_code: &str, top_k: usize) -> Vec<VstdHit> {
        if self.lemmas.is_empty() || top_k == 0 {
            return Vec::new();
        }
        let q_terms: HashSet<String> = tokenize_for_bm25(query_code).into_keys().collect();
        if q_terms.is_empty() {
            return Vec::new();
        }

        let n = self.lemmas.len() as f64;
        let k1 = 1.5_f64;
        let b = 0.75_f64;

        let mut scored: Vec<(f64, usize)> = self
            .doc_tokens
            .iter()
            .enumerate()
            .filter_map(|(idx, tf_map)| {
                let dl = tf_map.values().sum::<usize>() as f64;
                let mut score = 0.0_f64;
                for qt in &q_terms {
                    if let Some(&tf) = tf_map.get(qt) {
                        let df = *self.doc_freq.get(qt).unwrap_or(&1) as f64;
                        let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.0);
                        let tf_f = tf as f64;
                        score += idf * (tf_f * (k1 + 1.0))
                            / (tf_f + k1 * (1.0 - b + b * (dl / self.avg_doc_len)));
                    }
                }
                if score > 0.5 {
                    // Slight preference for broadcast lemmas and concise core math/collection lemmas
                    if self.lemmas[idx].is_broadcast {
                        score *= 1.08;
                    }
                    Some((score, idx))
                } else {
                    None
                }
            })
            .collect();

        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        scored
            .into_iter()
            .take(top_k)
            .map(|(score, idx)| VstdHit {
                score,
                lemma: self.lemmas[idx].clone(),
            })
            .collect()
    }
}

fn derive_vstd_module_path(rel: &Path) -> String {
    let mut parts = vec!["vstd".to_string()];
    for comp in rel.components() {
        let s = comp.as_os_str().to_string_lossy();
        let trimmed = s.strip_suffix(".rs").unwrap_or(&s);
        if trimmed != "mod" && trimmed != "vstd" {
            parts.push(trimmed.to_string());
        }
    }
    parts.join("::")
}

fn tokenize_for_bm25(text: &str) -> HashMap<String, usize> {
    const STOP: &[&str] = &[
        "use", "pub", "fn", "let", "mut", "if", "else", "for", "in", "as", "by", "proof", "spec",
        "exec", "requires", "ensures", "recommends", "decreases", "assert", "verus", "vstd",
        "prelude", "main", "self", "true", "false", "bool", "open", "closed", "broadcast", "lemma",
    ];

    let mut counts: HashMap<String, usize> = HashMap::new();
    // Preserve high-signal symbolic operators as semantic tokens
    for (op, tok) in [
        (" / ", "op_div"),
        (" % ", "op_mod"),
        (" * ", "op_mul"),
        ("=~=", "op_ext_eq"),
        ("<==>", "op_iff"),
        ("==>", "op_implies"),
        ("<<", "op_shl"),
        (">>", "op_shr"),
    ] {
        if text.contains(op) {
            *counts.entry(tok.to_string()).or_insert(0) += 1;
        }
    }

    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let low = raw.to_lowercase();
        if low.len() < 2 || STOP.contains(&low.as_str()) {
            continue;
        }
        *counts.entry(low.clone()).or_insert(0) += 1;
        // Split snake_case sub-tokens too (`lemma_mod_multiples_basic` -> `mod`, `multiples`, `basic`)
        if low.contains('_') {
            for sub in low.split('_') {
                if sub.len() >= 2 && !STOP.contains(&sub) {
                    *counts.entry(sub.to_string()).or_insert(0) += 1;
                }
            }
        }
    }
    counts
}

fn strip_rsspec_line_prefix(raw: &str) -> &str {
    let s = raw.trim();
    let s = s.strip_prefix("/*@").unwrap_or(s).trim_start();
    let s = s.strip_prefix("//@").unwrap_or(s).trim_start();
    let s = s.strip_suffix("@*/").unwrap_or(s).trim_end();
    let s = s.strip_prefix("pub(crate) ").unwrap_or(s).trim_start();
    let s = s.strip_prefix("pub ").unwrap_or(s).trim_start();
    s.strip_prefix("unsafe ").unwrap_or(s).trim_start()
}

fn rsspec_decl_kind(line: &str) -> Option<(&'static str, bool)> {
    if line.starts_with("lem_auto ")
        || line.starts_with("lem_auto<")
        || line.starts_with("lem_auto(")
    {
        Some(("lem", true))
    } else if line.starts_with("lem ") || line.starts_with("lem<") {
        Some(("lem", false))
    } else if line.starts_with("lemma_auto ")
        || line.starts_with("lemma_auto<")
        || line.starts_with("lemma_auto(")
    {
        Some(("lemma", true))
    } else if line.starts_with("lemma ") || line.starts_with("lemma<") {
        Some(("lemma", false))
    } else if line.starts_with("pred_ctor ") {
        Some(("pred_ctor", false))
    } else if line.starts_with("pred ") || line.starts_with("pred<") {
        Some(("pred", false))
    } else if line.starts_with("fix ") {
        Some(("fix", false))
    } else {
        None
    }
}

/// Extracts the declaration identifier after `lem` / `lem_auto(trigger)` / `pred` / `pred_ctor` / `fix`.
fn extract_rsspec_decl_name(decl: &str) -> String {
    let rest = if let Some(after) = decl
        .strip_prefix("lem_auto")
        .or_else(|| decl.strip_prefix("lemma_auto"))
    {
        let after = after.trim_start();
        if after.starts_with('(') {
            // Skip balanced trigger expression `lem_auto(foo(x, y)) real_name(...)`
            let mut depth = 0i32;
            let mut end_idx = 0usize;
            for (idx, ch) in after.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = idx + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if end_idx > 0 {
                after[end_idx..].trim_start()
            } else {
                after
            }
        } else {
            after
        }
    } else {
        decl.split_once(char::is_whitespace)
            .map(|(_, r)| r.trim_start())
            .unwrap_or("")
    };
    rest.split(|c: char| !c.is_alphanumeric() && c != '_' && c != ':')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Extracts Rust VeriFast (`lem`, `lem_auto`, `pred`, `pred_ctor`, `fix`) and C/Java VeriFast
/// (`lemma`, `lemma_auto`) declarations and their `req` / `ens` clauses from `.rsspec` files.
pub fn parse_verifast_rsspec(source: &str, module_path: &str) -> Vec<VstdLemma> {
    let mut out = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let cleaned = strip_rsspec_line_prefix(lines[i]);
        let Some((kind, is_auto)) = rsspec_decl_kind(cleaned) else {
            i += 1;
            continue;
        };

        let mut decl = cleaned.to_string();
        let mut j = i + 1;
        while j < lines.len() && j < i + 16 {
            let next_raw = lines[j].trim();
            if next_raw.is_empty() || next_raw == "@*/" || next_raw == "{" {
                break;
            }
            let next_clean = strip_rsspec_line_prefix(next_raw);
            if next_clean.is_empty() || rsspec_decl_kind(next_clean).is_some() {
                break;
            }
            // In Rust VeriFast `.rsspec`, `lem foo(...);` ends line 1 with `;` and puts
            // `nonghost_callers_only` / `req ...;` / `ens ...;` on the following lines.
            let is_contract_continuation = next_clean.starts_with("req ")
                || next_clean.starts_with("ens ")
                || next_clean.starts_with("on_unwind_ens ")
                || next_clean == "nonghost_callers_only"
                || (!decl.contains(';') && !decl.contains('{'));
            if !is_contract_continuation {
                break;
            }
            decl.push(' ');
            decl.push_str(next_clean);
            j += 1;
            if next_raw.ends_with("@*/") || next_clean.contains('{') {
                break;
            }
        }

        let after_kw = extract_rsspec_decl_name(&decl);
        // Never index `lem assume(b: bool)` from prelude_core so BM25 never suggests cheats.
        if !after_kw.is_empty() && after_kw != "assume" {
            let req = decl.find("req ").map(|p| {
                let rest = &decl[p + 4..];
                rest.split(';').next().unwrap_or(rest).trim().to_string()
            });
            let ens = decl.find("ens ").map(|p| {
                let rest = &decl[p + 4..];
                rest.split(';').next().unwrap_or(rest).trim().to_string()
            });
            out.push(VstdLemma {
                module_path: module_path.to_string(),
                name: after_kw,
                impl_type: Some(format!("verifast_{kind}")),
                is_broadcast: is_auto,
                signature: decl.chars().take(180).collect(),
                requires: req,
                ensures: ens,
            });
        }
        i = j;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_indexes_verifast_rsspec_lemmas() {
        let rsspec = r#"
lemma_auto points_to_limits<T>(p: *T)
    req [?f]p |-> ?v;
    ens [f]p |-> v &*& p as usize + std::mem::size_of::<T>() <= usize::MAX;
pred slice_own<T>(p: *T, n: usize; vs: list<T>);

/*@
lem array_type_size_bound<T, const N: usize>();
    req true;
    ens N * std::mem::size_of::<T>() <= isize::MAX;
lem_auto ptr_limits<T>(p: *T);
    req true;
    ens p as usize <= usize::MAX;
@*/
"#;
        let parsed = parse_verifast_rsspec(rsspec, "verifast::std::ptr");
        assert_eq!(parsed.len(), 4, "parsed: {parsed:?}");
        assert!(parsed[0].is_broadcast);
        assert_eq!(parsed[0].name, "points_to_limits");
        assert_eq!(parsed[1].name, "slice_own");
        assert_eq!(parsed[2].name, "array_type_size_bound");
        assert!(!parsed[2].is_broadcast);
        assert_eq!(
            parsed[2].ensures.as_deref(),
            Some("N * std::mem::size_of::<T>() <= isize::MAX")
        );
        assert_eq!(parsed[3].name, "ptr_limits");
        assert!(parsed[3].is_broadcast);
    }

    #[test]
    fn indexes_and_retrieves_real_vstd_lemmas_if_present() {
        let vstd_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("data/verus-vstd/source/vstd");
        if !vstd_dir.exists() {
            return;
        }
        let idx = VstdIndex::build_from_dir(&vstd_dir).unwrap();
        assert!(
            idx.len() > 200,
            "expected hundreds of official vstd lemmas, got {}",
            idx.len()
        );
        let hits = idx.search(
            "proof fn test_div_mod(x: int, d: int) requires d > 0 ensures x == d * (x / d) + (x % d)",
            5,
        );
        assert!(!hits.is_empty(), "should retrieve arithmetic div_mod lemmas");
        assert!(
            hits.iter().any(|h| h.lemma.module_path.contains("div_mod")),
            "expected div_mod lemma in top-5: {:?}",
            hits.iter().map(|h| h.lemma.full_path()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn indexes_real_verifast_rsspec_prelude_with_triggers_and_excludes_assume() {
        let rsspec_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("data/verifast-rsspec");
        if !rsspec_dir.exists() {
            return;
        }
        let mut idx = VstdIndex::empty();
        let count = idx.add_verifast_rsspec_dir(&rsspec_dir);
        assert!(count >= 150, "expected >=150 VeriFast prelude items, got {count}");
        assert!(
            !idx.lemmas.iter().any(|l| l.name == "assume"),
            "prelude `assume` must never be suggested by BM25 index"
        );
        assert!(
            idx.lemmas
                .iter()
                .any(|l| l.name == "lifetime_inclusion_intersection" && l.is_broadcast),
            "lem_auto(trigger) declaration should be parsed with exact lemma name"
        );
        assert!(
            idx.lemmas
                .iter()
                .any(|l| l.name == "lifetime_token_trade" && l.ensures.is_some()),
            "nonghost_callers_only clause must not stop req/ens extraction"
        );
    }
}
