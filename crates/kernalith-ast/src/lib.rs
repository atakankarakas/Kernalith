pub mod gate;
pub mod slicer;

use anyhow::{Context, Result};

pub use gate::{
    audit_source, audit_spec_preservation, audit_verus_spec_preservation, GatePolicy, GateReport,
    GateViolation, Severity,
};
pub use slicer::{slice_function, SliceReport};

/// Normalizes 2026 Rust nightly `core`/`std` syntax (RFC 3762 `const trait`/`const impl`/`[const]`,
/// RFC 3323 `impl(self)` restrictions) so `syn 2.0` and `prettyplease` can parse and slice real
/// `verify-rust-std` standard library files cleanly without losing verification semantics.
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
