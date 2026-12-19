use crate::gate::{GateViolation, Severity};
use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

#[derive(Debug)]
struct GhostSpan {
    start_line: usize,
    end_byte: usize,
    body: String,
    is_block: bool,
}

struct VerifastRegexes {
    assume: Regex,
    admit: Regex,
    req_false: Regex,
    trusted_attr: Regex,
    trusted_ghost: Regex,
    bodyless_lemma: Regex,
    escape_hatches: Vec<(Regex, &'static str)>,
    path_attr: Regex,
    include_macro: Regex,
    type_pred_def: Regex,
    word_patterns: Vec<(&'static str, Regex)>,
}

fn vf_regexes() -> &'static VerifastRegexes {
    static RE: OnceLock<VerifastRegexes> = OnceLock::new();
    RE.get_or_init(|| VerifastRegexes {
        assume: Regex::new(r"\bassume\s*\(").expect("valid assume regex"),
        admit: Regex::new(r"\b(admit|lem_admit)\s*(\(|;)").expect("valid admit regex"),
        req_false: Regex::new(r"\breq\s+false\s*;").expect("valid req_false regex"),
        trusted_attr: Regex::new(r"#\s*\[\s*verifast\s*::\s*trusted\s*\]")
            .expect("valid trusted_attr regex"),
        trusted_ghost: Regex::new(r"\btrusted\b").expect("valid trusted_ghost regex"),
        // Matches both Rust VeriFast (`lem`, `lem_auto`) and C/Java VeriFast (`lemma`, `lemma_auto`)
        // declarations whose `ens ...;` is terminated by `;` without a `{ ... }` proof body.
        bodyless_lemma: Regex::new(
            r"(?s)\b(?:lem|lemma)(?:_auto)?\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*(?:req\b.*?)?\bens\b[^;{]*;\s*(?:$|\b(?:lem|lemma|pred|pred_ctor|fix|inductive|type_pred_def|type_proj_def)\b)",
        )
        .expect("valid bodyless_lemma regex"),
        escape_hatches: vec![
            (
                Regex::new(r"\bassume_correct\b").expect("valid assume_correct regex"),
                "assume_correct",
            ),
            (
                Regex::new(r"\b__VeriFast_wrapper\b").expect("valid wrapper regex"),
                "__VeriFast_wrapper",
            ),
            (
                Regex::new(r"\ballow_assume\b").expect("valid allow_assume regex"),
                "allow_assume",
            ),
            (
                Regex::new(r"\bignore_ref_creation\b").expect("valid ignore_ref regex"),
                "ignore_ref_creation",
            ),
            (
                Regex::new(r"\btrusted_safe_trait_contract\b")
                    .expect("valid trusted_safe_trait_contract regex"),
                "trusted_safe_trait_contract",
            ),
        ],
        path_attr: Regex::new(r"#\s*!?\s*\[\s*path\b").expect("valid path_attr regex"),
        include_macro: Regex::new(r"\binclude(?:_str|_bytes)?\s*!")
            .expect("valid include_macro regex"),
        type_pred_def: Regex::new(r"\b(type_pred_def|type_proj_def)\b")
            .expect("valid type_pred_def regex"),
        word_patterns: vec![
            ("lem", Regex::new(r"\blem\b").expect("valid lem regex")),
            (
                "lem_auto",
                Regex::new(r"\blem_auto\b").expect("valid lem_auto regex"),
            ),
            (
                "type_pred_def",
                Regex::new(r"\btype_pred_def\b").expect("valid type_pred_def word regex"),
            ),
            (
                "type_proj_def",
                Regex::new(r"\btype_proj_def\b").expect("valid type_proj_def word regex"),
            ),
            (
                "allow_dead_code",
                Regex::new(r"\ballow_dead_code\b").expect("valid allow_dead_code regex"),
            ),
            ("leak", Regex::new(r"\bleak\b").expect("valid leak regex")),
        ],
    })
}

/// Returns `true` if a source string contains VeriFast annotations or VeriFast-specific directives.
pub fn contains_verifast_markers(source: &str) -> bool {
    source.contains("//@")
        || source.contains("/*@")
        || source.contains("verifast::")
        || source.contains("assume_correct")
        || source.contains("__VeriFast_wrapper")
        || source.contains("type_pred_def")
        || source.contains("type_proj_def")
        || source.contains("trusted_safe_trait_contract")
}

fn line_number_at(source: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(source.len());
    source[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

fn extract_verifast_ghost_spans(source: &str) -> Vec<GhostSpan> {
    let mut spans = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        // Single-line VeriFast annotation: `//@ ...`
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"//@" {
            let start_line = line;
            let content_start = i + 3;
            let mut j = content_start;
            while j < bytes.len() && bytes[j] != b'\n' {
                j += 1;
            }
            spans.push(GhostSpan {
                start_line,
                end_byte: j,
                body: source[content_start..j].to_string(),
                is_block: false,
            });
            i = j;
            continue;
        }
        // Multi-line VeriFast annotation: `/*@ ... @*/`
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"/*@" {
            let start_line = line;
            let content_start = i + 3;
            let mut j = content_start;
            while j + 2 < bytes.len() {
                if bytes[j] == b'\n' {
                    line += 1;
                }
                if &bytes[j..j + 3] == b"@*/" {
                    break;
                }
                j += 1;
            }
            let end_content = j.min(bytes.len());
            let end_byte = (j + 3).min(bytes.len());
            spans.push(GhostSpan {
                start_line,
                end_byte,
                body: source[content_start..end_content].to_string(),
                is_block: true,
            });
            i = end_byte;
            continue;
        }
        i += 1;
    }
    spans
}

fn is_disallowed_control_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{000B}'
            | '\u{000C}'
            | '\u{0085}'
            | '\u{00A0}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Checks normal-form invariants on VeriFast `.rs` source text (`KRN-207`) so text-level
/// and AST-level checks cannot diverge from how VeriFast lexes the file:
/// - No `//@` trailing after executable code on the same line
/// - No comment delimiters (`/*`, `*/`, `//`) nested inside `/*@ ... @*/` or `//@` spans
/// - No bare `\r` or deceptive Unicode whitespace/bidi controls (plus optional strict space+LF mode)
fn audit_verifast_normal_form(
    source: &str,
    spans: &[GhostSpan],
    strict_whitespace: bool,
    violations: &mut Vec<GateViolation>,
) {
    // 1. Bare CR or deceptive whitespace/bidi characters
    let bytes = source.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\r' {
            let is_crlf = bytes.get(idx + 1) == Some(&b'\n');
            if !is_crlf || strict_whitespace {
                let line_no = line_number_at(source, idx);
                violations.push(GateViolation {
                    rule_id: "KRN-207".into(),
                    severity: Severity::Error,
                    function: format!("<verifast:L{line_no}>"),
                    message: if is_crlf {
                        "CRLF line ending rejected in strict VeriFast normal-form mode; use LF only."
                            .into()
                    } else {
                        "Bare carriage return (`\\r`) detected in VeriFast source; violates normal form."
                            .into()
                    },
                });
                break;
            }
        }
    }

    for (byte_idx, ch) in source.char_indices() {
        if is_disallowed_control_or_bidi(ch) || (strict_whitespace && ch == '\t') {
            let line_no = line_number_at(source, byte_idx);
            violations.push(GateViolation {
                rule_id: "KRN-207".into(),
                severity: Severity::Error,
                function: format!("<verifast:L{line_no}>"),
                message: format!(
                    "Non-standard whitespace or control character U+{:04X} detected in VeriFast source.",
                    ch as u32
                ),
            });
            break;
        }
    }

    // 2. Trailing `//@` after non-whitespace code on the same line
    for (idx, line) in source.lines().enumerate() {
        if let Some(pos) = line.find("//@") {
            let prefix = &line[..pos];
            // Ignore `//@` that sits inside a regular `//` comment (like `// ... //@ ...`)
            // unless it starts a ghost comment after code.
            let trimmed_prefix = prefix.trim();
            if !trimmed_prefix.is_empty() && !trimmed_prefix.starts_with("//") {
                violations.push(GateViolation {
                    rule_id: "KRN-207".into(),
                    severity: Severity::Error,
                    function: format!("<verifast:L{}>", idx + 1),
                    message: "Inline trailing `//@` after executable code violates VeriFast normal form; place `//@` on its own line or use `/*@ ... @*/`."
                        .into(),
                });
            }
        }
    }

    // 3. Nested block comment delimiters (`/*`, `*/`) or unbalanced `/*@` / `@*/`
    for span in spans {
        let has_nested = if span.is_block {
            span.body.contains("/*") || span.body.contains("*/")
        } else {
            span.body.contains("/*")
        };
        if has_nested {
            let kind = if span.is_block {
                "`/*@ ... @*/` ghost block"
            } else {
                "`//@` ghost line"
            };
            violations.push(GateViolation {
                rule_id: "KRN-207".into(),
                severity: Severity::Error,
                function: format!("<verifast:L{}>", span.start_line),
                message: format!(
                    "Nested block comment delimiter (`/*` or `*/`) inside {kind} can cause lexer/scanner divergence."
                ),
            });
        }
    }

    let open_blocks = source.matches("/*@").count();
    let close_blocks = source.matches("@*/").count();
    if open_blocks != close_blocks {
        violations.push(GateViolation {
            rule_id: "KRN-207".into(),
            severity: Severity::Error,
            function: "<verifast:file>".into(),
            message: format!(
                "Unbalanced VeriFast ghost block delimiters: {open_blocks} `/*@` vs {close_blocks} `@*/`."
            ),
        });
    }
}

/// Audits VeriFast for Rust separation-logic ghost annotations (`//@` and `/*@ ... @*/`)
/// for proof cheats, escape hatches, normal-form evasion, source inclusion, and unchecked
/// crate-local type predicate definitions (`KRN-201` through `KRN-209`).
pub fn audit_verifast_annotations(source: &str) -> Vec<GateViolation> {
    audit_verifast_annotations_with_opts(source, false)
}

pub fn audit_verifast_annotations_with_opts(
    source: &str,
    strict_whitespace: bool,
) -> Vec<GateViolation> {
    let re = vf_regexes();
    let mut violations = Vec::new();
    let spans = extract_verifast_ghost_spans(source);

    // KRN-206: Forbidden attributes & file-wide VeriFast escape hatches
    if let Some(m) = re.trusted_attr.find(source) {
        let line_no = line_number_at(source, m.start());
        violations.push(GateViolation {
            rule_id: "KRN-206".into(),
            severity: Severity::Error,
            function: format!("<verifast:L{line_no}>"),
            message: "Forbidden `#[verifast::trusted]` bypass attribute detected.".into(),
        });
    }

    for (pat, label) in &re.escape_hatches {
        if let Some(m) = pat.find(source) {
            let line_no = line_number_at(source, m.start());
            violations.push(GateViolation {
                rule_id: "KRN-206".into(),
                severity: Severity::Error,
                function: format!("<verifast:L{line_no}>"),
                message: format!(
                    "Forbidden VeriFast escape hatch `{label}` detected in verified source."
                ),
            });
        }
    }

    // KRN-207: Normal-form anti-evasion checks
    audit_verifast_normal_form(source, &spans, strict_whitespace, &mut violations);

    // KRN-208: Source-inclusion / path-injection evasion (`#[path]`, `include!*`)
    if let Some(m) = re.path_attr.find(source) {
        let line_no = line_number_at(source, m.start());
        violations.push(GateViolation {
            rule_id: "KRN-208".into(),
            severity: Severity::Error,
            function: format!("<verifast:L{line_no}>"),
            message: "Forbidden `#[path]` attribute inside VeriFast proof source can load unaudited files outside `verified/`."
                .into(),
        });
    }
    if let Some(m) = re.include_macro.find(source) {
        let line_no = line_number_at(source, m.start());
        violations.push(GateViolation {
            rule_id: "KRN-208".into(),
            severity: Severity::Error,
            function: format!("<verifast:L{line_no}>"),
            message: "Forbidden `include!` / `include_str!` / `include_bytes!` macro inside VeriFast proof source."
                .into(),
        });
    }

    // Ghost-span checks: KRN-201..KRN-206, KRN-209
    for span in &spans {
        let ctx_tag = format!("<verifast:L{}>", span.start_line);
        let tail = &source[span.end_byte..source.len().min(span.end_byte + 240)];
        let next_sig_line = tail
            .lines()
            .map(|l| l.trim())
            .find(|l| !l.is_empty() && !l.starts_with("//@") && !l.starts_with("#["))
            .unwrap_or("");

        if re.assume.is_match(&span.body) {
            violations.push(GateViolation {
                rule_id: "KRN-201".into(),
                severity: Severity::Error,
                function: ctx_tag.clone(),
                message: "Forbidden `assume(...)` inside VeriFast ghost annotation. Prove the fact or state it in `req`."
                    .into(),
            });
        }

        if re.admit.is_match(&span.body) {
            violations.push(GateViolation {
                rule_id: "KRN-202".into(),
                severity: Severity::Error,
                function: ctx_tag.clone(),
                message: "Forbidden `admit` inside VeriFast ghost annotation.".into(),
            });
        }

        if re.req_false.is_match(&span.body) && !next_sig_line.contains("-> !") {
            violations.push(GateViolation {
                rule_id: "KRN-203".into(),
                severity: Severity::Error,
                function: ctx_tag.clone(),
                message: "Vacuous VeriFast precondition `req false;` on non-diverging function."
                    .into(),
            });
        }

        for cap in re.bodyless_lemma.captures_iter(&span.body) {
            let lemma_name = cap.get(1).map(|m| m.as_str()).unwrap_or("unknown");
            violations.push(GateViolation {
                rule_id: "KRN-204".into(),
                severity: Severity::Error,
                function: lemma_name.to_string(),
                message: format!(
                    "Unproven bodyless VeriFast axiom lemma `{lemma_name}` detected. Provide a checked `{{ ... }}` proof body."
                ),
            });
        }

        if next_sig_line.contains("unsafe fn ")
            && span.body.contains("req ")
            && span.body.contains("ens ")
            && !span.body.contains("on_unwind_ens")
            && !span.body.contains("nonghost_callers_only")
        {
            violations.push(GateViolation {
                rule_id: "KRN-205".into(),
                severity: Severity::Warning,
                function: ctx_tag.clone(),
                message: "VeriFast contract on `unsafe fn` omits `on_unwind_ens` clause; verify unwind safety explicitly."
                    .into(),
            });
        }

        if re.trusted_ghost.is_match(&span.body)
            && !span.body.contains("untrusted")
            && span.body.trim().starts_with("trusted")
        {
            violations.push(GateViolation {
                rule_id: "KRN-206".into(),
                severity: Severity::Error,
                function: ctx_tag.clone(),
                message: "Forbidden `trusted` VeriFast ghost directive detected.".into(),
            });
        }

        if let Some(cap) = re.type_pred_def.captures(&span.body) {
            let kw = cap.get(1).map(|m| m.as_str()).unwrap_or("type_pred_def");
            violations.push(GateViolation {
                rule_id: "KRN-209".into(),
                severity: Severity::Error,
                function: ctx_tag,
                message: format!(
                    "Unchecked `{kw}` inside verified `.rs` file: VeriFast accepts crate-local `{kw}` without checking it against rustc."
                ),
            });
        }
    }

    violations
}

/// Optional cryptographic pin manifest for a VeriFast `verified/` proof directory.
/// Matches the fail-closed step-2c pinning pattern developed for `verify-rust-std` PRs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifastPinManifest {
    /// Expected SHA-256 hex digest for each trusted non-`.rs` file (relative path, e.g. `std_extra.rsspec`).
    #[serde(default)]
    pub pinned_file_sha256: BTreeMap<String, String>,
    /// Expected exact whole-text counts for tracked VeriFast keywords across `**/*.rs`.
    #[serde(default)]
    pub word_counts: BTreeMap<String, usize>,
    /// Expected SHA-256 hex digest of sorted trimmed lines containing each tracked keyword.
    #[serde(default)]
    pub line_sha256: BTreeMap<String, String>,
}

/// Deterministic integrity inventory emitted by `audit_verifast_dir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifastDirReport {
    pub passed: bool,
    pub directory: String,
    pub rs_files_audited: usize,
    pub trusted_file_sha256: BTreeMap<String, String>,
    pub word_counts: BTreeMap<String, usize>,
    pub line_sha256: BTreeMap<String, String>,
    pub violations: Vec<GateViolation>,
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn normalize_rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Audits an entire VeriFast `verified/` proof directory (`KRN-201`..`KRN-210`):
/// - Rejects symlinks, dotfiles, and unexpected file types (only `.rs` and `.rsspec` allowed)
/// - Runs `audit_verifast_annotations_with_opts(..., strict_whitespace = true)` on every `.rs` file
/// - Computes deterministic SHA-256 digests of `.rsspec` trusted files, whole-text keyword counts
///   (`lem`, `lem_auto`, `type_pred_def`, `type_proj_def`, `allow_dead_code`, `leak`), and
///   sorted-line SHA-256 hashes for tamper detection
/// - Verifies every entry in an optional `VerifastPinManifest` (fail-closed)
pub fn audit_verifast_dir(
    dir: &Path,
    pin_manifest: Option<&VerifastPinManifest>,
) -> Result<VerifastDirReport> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("Failed to stat VeriFast directory {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        anyhow::bail!(
            "VeriFast proof path `{}` must be a real directory (not a symlink or file).",
            dir.display()
        );
    }

    let re = vf_regexes();
    let mut violations = Vec::new();
    let mut rs_files = Vec::new();
    let mut trusted_file_sha256: BTreeMap<String, String> = BTreeMap::new();

    for entry_res in WalkDir::new(dir).follow_links(false).sort_by_file_name() {
        let entry = entry_res.with_context(|| format!("Walk error under {}", dir.display()))?;
        let path = entry.path();
        if path == dir {
            continue;
        }
        let rel = normalize_rel_path(dir, path);
        let file_name = entry.file_name().to_string_lossy();

        if entry.path_is_symlink() {
            violations.push(GateViolation {
                rule_id: "KRN-210".into(),
                severity: Severity::Error,
                function: rel,
                message: "Symbolic link detected inside VeriFast proof directory.".into(),
            });
            continue;
        }

        if file_name.starts_with('.') {
            violations.push(GateViolation {
                rule_id: "KRN-210".into(),
                severity: Severity::Error,
                function: rel,
                message:
                    "Hidden dot-file or dot-directory detected inside VeriFast proof directory."
                        .into(),
            });
            continue;
        }

        if entry.file_type().is_dir() {
            continue;
        }

        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "rs" => rs_files.push((rel, path.to_path_buf())),
            "rsspec" => {
                let bytes = fs::read(path)
                    .with_context(|| format!("Failed to read trusted spec {}", path.display()))?;
                trusted_file_sha256.insert(rel, sha256_bytes(&bytes));
            }
            _ => {
                violations.push(GateViolation {
                    rule_id: "KRN-210".into(),
                    severity: Severity::Error,
                    function: rel,
                    message:
                        "Unexpected non-`.rs` / non-`.rsspec` file inside VeriFast proof directory."
                            .into(),
                });
            }
        }
    }

    let mut word_counts: BTreeMap<String, usize> = re
        .word_patterns
        .iter()
        .map(|(k, _)| ((*k).to_string(), 0usize))
        .collect();
    let mut matched_lines: BTreeMap<String, Vec<String>> = re
        .word_patterns
        .iter()
        .map(|(k, _)| ((*k).to_string(), Vec::new()))
        .collect();

    for (rel, path) in &rs_files {
        let src = fs::read_to_string(path)
            .with_context(|| format!("Failed to read VeriFast source {}", path.display()))?;
        let mut file_viols = audit_verifast_annotations_with_opts(&src, true);
        // If the caller explicitly pins `type_pred_def` / `type_proj_def` by both count and
        // line-set SHA-256 in the manifest, KRN-210 enforces exact cryptographic lock on them.
        if let Some(manifest) = pin_manifest {
            let pins_pred = manifest
                .word_counts
                .get("type_pred_def")
                .copied()
                .unwrap_or(0)
                > 0
                && manifest.line_sha256.contains_key("type_pred_def");
            let pins_proj = manifest
                .word_counts
                .get("type_proj_def")
                .copied()
                .unwrap_or(0)
                > 0
                && manifest.line_sha256.contains_key("type_proj_def");
            file_viols.retain(|v| {
                if v.rule_id != "KRN-209" {
                    return true;
                }
                if v.message.contains("`type_pred_def`") && pins_pred {
                    return false;
                }
                if v.message.contains("`type_proj_def`") && pins_proj {
                    return false;
                }
                true
            });
        }
        for v in &mut file_viols {
            v.function = format!("{rel}:{}", v.function);
        }
        violations.extend(file_viols);

        for (word, pat) in &re.word_patterns {
            let count = pat.find_iter(&src).count();
            *word_counts.entry((*word).to_string()).or_insert(0) += count;
            let bucket = matched_lines.entry((*word).to_string()).or_default();
            for line in src.lines() {
                if pat.is_match(line) {
                    bucket.push(line.trim().to_string());
                }
            }
        }
    }

    let mut line_sha256 = BTreeMap::new();
    for (word, mut lines) in matched_lines {
        lines.sort();
        let joined = lines.join("\n");
        line_sha256.insert(word, sha256_bytes(joined.as_bytes()));
    }

    if let Some(manifest) = pin_manifest {
        for (rel, want_hash) in &manifest.pinned_file_sha256 {
            match trusted_file_sha256.get(rel) {
                Some(got) if got == want_hash => {}
                Some(got) => violations.push(GateViolation {
                    rule_id: "KRN-210".into(),
                    severity: Severity::Error,
                    function: rel.clone(),
                    message: format!(
                        "Pinned trusted file SHA-256 mismatch: expected {want_hash}, got {got}."
                    ),
                }),
                None => violations.push(GateViolation {
                    rule_id: "KRN-210".into(),
                    severity: Severity::Error,
                    function: rel.clone(),
                    message: "Pinned trusted file is missing from VeriFast proof directory.".into(),
                }),
            }
        }

        for (word, &want_count) in &manifest.word_counts {
            let got = word_counts.get(word).copied().unwrap_or(0);
            if got != want_count {
                violations.push(GateViolation {
                    rule_id: "KRN-210".into(),
                    severity: Severity::Error,
                    function: format!("word:{word}"),
                    message: format!(
                        "Pinned word count mismatch for `{word}`: expected {want_count}, got {got}."
                    ),
                });
            }
        }

        for (word, want_hash) in &manifest.line_sha256 {
            let got = line_sha256.get(word).map(|s| s.as_str()).unwrap_or("");
            if got != want_hash {
                violations.push(GateViolation {
                    rule_id: "KRN-210".into(),
                    severity: Severity::Error,
                    function: format!("lines:{word}"),
                    message: format!(
                        "Pinned line-set SHA-256 mismatch for `{word}`: expected {want_hash}, got {got}."
                    ),
                });
            }
        }
    }

    let has_errors = violations.iter().any(|v| v.severity == Severity::Error);
    Ok(VerifastDirReport {
        passed: !has_errors,
        directory: dir.display().to_string(),
        rs_files_audited: rs_files.len(),
        trusted_file_sha256,
        word_counts,
        line_sha256,
        violations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_rust_verifast_lem_bodyless_and_escape_hatches() {
        let evil = r#"
/*@
lem fake_rust_axiom(x: usize)
    req x > 0;
    ens x == 0;
@*/
/*@
type_pred_def <Foo>.own = fake_own;
@*/
#[path = "../outside.rs"]
mod outside;
const X: &str = include_str!("secret.txt");
pub fn bad() {
    let a = 1; //@ assert true;
    /*@ /* nested block comment inside ghost block */ @*/
    let _assume_correct = assume_correct();
}
"#;
        let viols = audit_verifast_annotations(evil);
        let rules: Vec<&str> = viols.iter().map(|v| v.rule_id.as_str()).collect();
        assert!(
            rules.contains(&"KRN-204"),
            "missed bodyless `lem`: {rules:?}"
        );
        assert!(
            rules.contains(&"KRN-206"),
            "missed `assume_correct`: {rules:?}"
        );
        assert!(
            rules.contains(&"KRN-207"),
            "missed normal-form evasion: {rules:?}"
        );
        assert!(
            rules.contains(&"KRN-208"),
            "missed #[path]/include_str!: {rules:?}"
        );
        assert!(
            rules.contains(&"KRN-209"),
            "missed type_pred_def: {rules:?}"
        );
    }

    #[test]
    fn accepts_valid_rust_verifast_lem_with_body_and_inline_block_ghost() {
        let clean = r#"
/*@
lem valid_lem(x: usize)
    req x > 0;
    ens x >= 1;
{
    assert x >= 1;
}
@*/
pub fn ok(x: usize) -> usize
/*@ req x > 0; @*/
/*@ ens result >= 1; @*/
{
    let y = x /*@ ; @*/;
    y
}
"#;
        let viols = audit_verifast_annotations_with_opts(clean, true);
        assert!(viols.is_empty(), "expected 0 violations, got: {viols:?}");
    }

    #[test]
    fn dir_audit_pins_rsspec_and_catches_tampering_and_dotfiles() {
        let tmp = tempfile::tempdir().unwrap();
        let vdir = tmp.path().join("verified");
        fs::create_dir_all(&vdir).unwrap();
        fs::write(
            vdir.join("std_extra.rsspec"),
            "/*@ lem trusted_spec(); req true; ens true; @*/\n",
        )
        .unwrap();
        fs::write(
            vdir.join("lib.rs"),
            "/*@\nlem helper()\n    req true;\n    ens true;\n{\n}\n@*/\npub fn f() {}\n",
        )
        .unwrap();

        let first = audit_verifast_dir(&vdir, None).unwrap();
        assert!(
            first.passed,
            "expected clean dir pass: {:?}",
            first.violations
        );
        assert_eq!(first.rs_files_audited, 1);
        assert_eq!(first.word_counts.get("lem"), Some(&1));
        assert!(first.trusted_file_sha256.contains_key("std_extra.rsspec"));

        let pin = VerifastPinManifest {
            pinned_file_sha256: first.trusted_file_sha256.clone(),
            word_counts: first.word_counts.clone(),
            line_sha256: first.line_sha256.clone(),
        };
        let verified = audit_verifast_dir(&vdir, Some(&pin)).unwrap();
        assert!(
            verified.passed,
            "matching pin must pass: {:?}",
            verified.violations
        );

        // Tamper with trusted spec + add hidden dotfile
        fs::write(
            vdir.join("std_extra.rsspec"),
            "/*@ lem trusted_spec(); req true; ens false; @*/\n",
        )
        .unwrap();
        fs::write(vdir.join(".sneaky.rs"), "pub fn hidden() {}\n").unwrap();

        let tampered = audit_verifast_dir(&vdir, Some(&pin)).unwrap();
        assert!(!tampered.passed);
        assert!(
            tampered
                .violations
                .iter()
                .any(|v| v.rule_id == "KRN-210" && v.function == "std_extra.rsspec"),
            "expected pinned SHA-256 mismatch: {:?}",
            tampered.violations
        );
        assert!(
            tampered
                .violations
                .iter()
                .any(|v| v.rule_id == "KRN-210" && v.function == ".sneaky.rs"),
            "expected dotfile rejection: {:?}",
            tampered.violations
        );
    }
}
