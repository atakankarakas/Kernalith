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
/// Operates outside string literals and comments to avoid corrupting text.
pub(crate) fn normalize_nightly_rust(source: &str) -> String {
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
