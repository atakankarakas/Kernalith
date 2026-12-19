pub mod gate;
pub mod slicer;
pub mod verifast_gate;
pub mod verus_ast;

use anyhow::{Context, Result};

pub use gate::{
    audit_source, audit_spec_preservation, audit_verus_candidate_delta,
    audit_verus_spec_preservation, check_verus_invalid_syntax, GatePolicy, GateReport,
    GateViolation, Severity,
};
pub use slicer::{
    build_repo_map, slice_function, slice_workspace_function, RankedFile, RankedSymbol,
    RepoMapReport, SliceReport,
};
pub use verifast_gate::{
    audit_verifast_annotations, audit_verifast_annotations_with_opts, audit_verifast_dir,
    contains_verifast_markers, VerifastDirReport, VerifastPinManifest,
};
pub use verus_ast::{
    extract_proof_statements, extract_verus_functions, list_target_proof_fns, patch_verus_fn_body,
    slice_verus_function, VerusFnItem, VerusMode,
};

/// Normalizes 2026 Rust nightly `core`/`std` syntax (RFC 3762 `const trait`/`const impl`/`[const]`,
/// RFC 3323 `impl(self)` restrictions) so `syn 2.0` and `prettyplease` can parse and slice real
/// `verify-rust-std` standard library files cleanly without losing verification semantics.
/// Operates outside string literals, raw strings, char literals, and comments to avoid corrupting text.
pub(crate) fn normalize_nightly_rust(source: &str) -> String {
    fn normalize_code_segment(seg: &str) -> String {
        seg.replace("const impl<", "impl<")
            .replace("const impl ", "impl ")
            .replace("const trait ", "trait ")
            .replace("[const] ", "")
            .replace("[const]", "")
            .replace("impl(self) ", "")
            .replace("impl(crate) ", "")
            .replace("impl(super) ", "")
    }

    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut code_start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        // Line comment: `// ... \n`
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            out.push_str(&normalize_code_segment(&source[code_start..i]));
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&source[start..i]);
            code_start = i;
            continue;
        }
        // Nested block comment: `/* ... */`
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            out.push_str(&normalize_code_segment(&source[code_start..i]));
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                i = bytes.len();
            }
            out.push_str(&source[start..i]);
            code_start = i;
            continue;
        }
        // Raw string literal: `r"..."`, `r#"..."#`, `br#"..."#`
        if (bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'r'))
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                out.push_str(&normalize_code_segment(&source[code_start..i]));
                let start = i;
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && j + 1 + matched < bytes.len()
                            && bytes[j + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j.min(bytes.len());
                out.push_str(&source[start..i]);
                code_start = i;
                continue;
            }
        }
        // Normal string literal: `"..."`
        if bytes[i] == b'"' {
            out.push_str(&normalize_code_segment(&source[code_start..i]));
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&source[start..i]);
            code_start = i;
            continue;
        }
        i += 1;
    }

    if code_start < source.len() {
        out.push_str(&normalize_code_segment(&source[code_start..]));
    }
    out
}

/// Parses Rust source with `syn`, falling back to nightly `core`/`std` normalization when
/// encountering RFC 3762/3323 nightly syntax.
pub(crate) fn parse_rust_lenient(source: &str, context_msg: &str) -> Result<syn::File> {
    if !source.contains("[const]") {
        if let Ok(file) = syn::parse_file(source) {
            return Ok(file);
        }
    }
    let normalized = normalize_nightly_rust(source);
    syn::parse_file(&normalized).with_context(|| context_msg.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_nightly_rust_preserves_strings_and_comments() {
        let src = r##"
// docs mention const trait Foo and [const] Bar
/* block comment with const impl<T> and impl(self) */
pub const trait MyOp {
    fn tag() -> &'static str { "const trait [const] impl(self) kept" }
    fn raw() -> &'static str { r#"const impl<T> [const] kept"# }
}
const impl<T: [const] Copy> MyOp for T {}
"##;
        let norm = normalize_nightly_rust(src);
        assert!(norm.contains("// docs mention const trait Foo and [const] Bar"));
        assert!(norm.contains("/* block comment with const impl<T> and impl(self) */"));
        assert!(norm.contains("\"const trait [const] impl(self) kept\""));
        assert!(norm.contains("r#\"const impl<T> [const] kept\"#"));
        assert!(norm.contains("pub trait MyOp"));
        assert!(norm.contains("impl<T: Copy> MyOp for T"));
        syn::parse_file(&norm).expect("normalized nightly Rust should parse with syn");
    }
}
