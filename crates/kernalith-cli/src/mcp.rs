use crate::cert::verify_certificate;
use anyhow::Result;
use kernalith_ast::{
    audit_source, audit_verifast_dir, build_repo_map, slice_function, GatePolicy,
    VerifastPinManifest,
};
use kernalith_mutate::generate_mutants;
use kernalith_search::{
    diagnose_esbmc_repair_hints, diagnose_flux_repair_hints, diagnose_kani_repair_hints,
    diagnose_kmir_repair_hints, diagnose_verifast_repair_hints, diagnose_verus_repair_hints,
    VstdIndex,
};
use kernalith_verifier::{
    probe_ecosystem, run_esbmc, run_flux, run_kani, run_kani_verify_std, run_kmir,
    run_refinement_checker, run_rust_security_audit, run_verifast, run_verus,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

/// Runs a zero-dependency JSON-RPC 2.0 Model Context Protocol (MCP) stdio server
/// exposing Kernalith V3.0's 14 tools to AI coding agents (Antigravity, Claude Code, Cursor, Codex):
/// AST slicing, Aider-style PageRank RepoMap, Kani/Verus/VeriFast Zero-Cheat Gate, Kani, Verus,
/// verify-rust-std, VeriFast, refinement-checker, Flux, vstd+rsspec Lemma Search, AutoVerus/VeruSAGE
/// repair advisor, AST Mutation testing, Rust Security Audit, and Ed25519 / in-toto DSSE verifier.
pub fn run_mcp_stdio_server() -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(stdout, "{err}")?;
                stdout.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

        if id.is_none() && method.starts_with("notifications/") {
            continue;
        }

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "kernalith-proof-gate",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or(json!({}));
                let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                let call_result = dispatch_tool(name, &args);
                match call_result {
                    Ok(payload) => json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                            }],
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": format!("Kernalith error: {e}")
                            }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }

    Ok(())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "kernalith_slice",
            "description": "Extract the Minimal Proof Slice (transitive AST dependency subgraph for Rust or Verus `verus!{}` blocks) to cut LLM context by up to 97%.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Absolute path to Rust/Verus source file" },
                    "target_fn": { "type": "string", "description": "Function or method name" }
                },
                "required": ["file", "target_fn"]
            }
        },
        {
            "name": "kernalith_repo_map",
            "description": "Build an Aider-inspired PageRank architectural symbol map of a Rust workspace/directory so agents locate high-centrality types, traits, and functions immediately.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dir": { "type": "string", "description": "Absolute path to Rust crate or workspace root" },
                    "max_files": { "type": "integer", "description": "Max top-ranked files to include (default 20)" },
                    "max_chars": { "type": "integer", "description": "Max characters for compact map text (default 12000)" }
                },
                "required": ["dir"]
            }
        },
        {
            "name": "kernalith_gate",
            "description": "Run Kernalith's Adversarial CFG + `verus_syn` + VeriFast Zero-Cheat Gate (KRN-001..013 Kani, KRN-101..108 Verus & VeruSAGE syntax, KRN-201..210 VeriFast anti-tampering & directory SHA-256 pinning).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Absolute path to Rust/Verus/VeriFast source file OR VeriFast `verified/` directory" },
                    "pin_manifest": { "type": "string", "description": "Optional JSON pin manifest path when auditing a VeriFast directory" }
                },
                "required": ["file"]
            }
        },
        {
            "name": "kernalith_verify_kani",
            "description": "Run AWS Kani CBMC formal verification on a Rust proof harness and return structured diagnostics + concrete playback counterexamples.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_path": { "type": "string", "description": "Absolute path to Cargo.toml" },
                    "harness": { "type": "string", "description": "Name of #[kani::proof] harness" }
                },
                "required": ["manifest_path", "harness"]
            }
        },
        {
            "name": "kernalith_verify_verus",
            "description": "Run Kernalith Zero-Cheat Gate + Verus deductive SMT verification (Z3 --output-json --profile) on a Verus Rust file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Absolute path to Verus .rs file" },
                    "rlimit": { "type": "integer", "description": "Optional Z3 rlimit (default 20)" }
                },
                "required": ["file"]
            }
        },
        {
            "name": "kernalith_verify_std",
            "description": "Run `kani verify-std` directly against a Rust standard library (`verify-rust-std/library`) harness with full contract & mem-predicate flags.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "std_library_path": { "type": "string", "description": "Absolute path to verify-rust-std/library directory" },
                    "harness": { "type": "string", "description": "Harness filter name" }
                },
                "required": ["std_library_path", "harness"]
            }
        },
        {
            "name": "kernalith_verify_verifast",
            "description": "Run VeriFast Zero-Cheat Gate (KRN-201..206) + hardened VeriFast for Rust separation-logic verification with structured repair hints.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Absolute path to VeriFast-annotated .rs file" },
                    "extra_args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional extra CLI args passed to verifast"
                    }
                },
                "required": ["file"]
            }
        },
        {
            "name": "kernalith_refinement_check",
            "description": "Run VeriFast MIR `refinement-checker` comparing original and verified Rust files to confirm executable semantics are preserved.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "original": { "type": "string", "description": "Absolute path to original .rs file" },
                    "verified": { "type": "string", "description": "Absolute path to verified .rs file" }
                },
                "required": ["original", "verified"]
            }
        },
        {
            "name": "kernalith_verify_flux",
            "description": "Run Flux refinement-type verification (`cargo flux`) on a Rust crate.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_path": { "type": "string", "description": "Absolute path to Cargo.toml" }
                },
                "required": ["manifest_path"]
            }
        },
        {
            "name": "kernalith_search_vstd",
            "description": "BM25 search over official Verus `vstd` lemmas and optional VeriFast `.rsspec` specs with exact import paths and requires/ensures.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Verus/VeriFast expression, spec snippet, or mathematical query" },
                    "top_k": { "type": "integer", "description": "Number of lemmas to return (default 5)" },
                    "rsspec_dir": { "type": "string", "description": "Optional directory containing VeriFast .rsspec files to merge into search" }
                },
                "required": ["query"]
            }
        },
        {
            "name": "kernalith_diagnose_repair",
            "description": "Translate raw Verus, VeriFast, Kani, ESBMC, KMIR, or Flux compiler/solver errors into surgical repair hints.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "backend": { "type": "string", "enum": ["verus", "verifast", "kani", "esbmc", "kmir", "flux"], "description": "Target verifier backend" },
                    "diagnostic": { "type": "string", "description": "Raw error output from the verifier" }
                },
                "required": ["backend", "diagnostic"]
            }
        },
        {
            "name": "kernalith_mutate",
            "description": "Generate deterministic AST mutants (arithmetic, bitwise, boundary, unsafe-ptr OOB, overflow) to audit proof non-vacuity.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Absolute path to Rust source file" },
                    "target_fn": { "type": "string", "description": "Function name to mutate" },
                    "max_mutants": { "type": "integer", "description": "Max mutants to generate (default 6)" }
                },
                "required": ["file", "target_fn"]
            }
        },
        {
            "name": "kernalith_security_audit",
            "description": "Run a Rust supply-chain & static analysis audit (strict clippy, cargo-audit, cargo-deny, cargo-semver-checks, unsafe inventory) with explicit unavailable reporting.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_path": { "type": "string", "description": "Absolute path to Cargo.toml" }
                },
                "required": ["manifest_path"]
            }
        },
        {
            "name": "kernalith_verify_cert",
            "description": "Cryptographically verify an Ed25519-signed Kernalith v2 Proof Certificate or standard in-toto v1 DSSE Envelope and optionally check live source SHA-256.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cert_path": { "type": "string", "description": "Absolute path to .cert.json or .intoto.jsonl" },
                    "source_file": { "type": "string", "description": "Optional path to source .rs file to verify hash binding" }
                },
                "required": ["cert_path"]
            }
        },
        {
            "name": "kernalith_verify_esbmc",
            "description": "Run ESBMC v8.8+ directly against a Kani-generated CBMC GOTO binary (matching verify-rust-std/scripts/run-esbmc.sh) with structured repair hints.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "binary": { "type": "string", "description": "Absolute path to CBMC GOTO .out binary" },
                    "function": { "type": "string", "description": "Function entrypoint symbol" }
                },
                "required": ["binary", "function"]
            }
        },
        {
            "name": "kernalith_verify_kmir",
            "description": "Run KMIR symbolic Rust MIR verification script (native or Docker runtimeverificationinc/kmir).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "script": { "type": "string", "description": "Absolute path to KMIR proof script" },
                    "negative": { "type": "boolean", "description": "Whether to run negative KMIR tests (--negative)" }
                },
                "required": ["script"]
            }
        },
        {
            "name": "kernalith_ecosystem",
            "description": "Query Kernalith's catalog of verified GitHub Rust formal verification repos (Kani, VeriFast, Verus, ESBMC, KMIR, Flux, RAPx, Creusot, Aeneas, Hax, etc.) and their local availability.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "category": { "type": "string", "description": "Optional category filter (verify-rust-std-ci, deductive-verifiers, mir-extractors, ub-and-static-analysis, proof-synthesis, testing-and-supply-chain)" }
                }
            }
        }
    ])
}

fn dispatch_tool(name: &str, args: &Value) -> Result<Value> {
    match name {
        "kernalith_slice" => {
            let file = args["file"].as_str().unwrap_or("");
            let target_fn = args["target_fn"].as_str().unwrap_or("");
            let src = fs::read_to_string(file)?;
            let report = slice_function(&src, target_fn)?;
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_repo_map" => {
            let dir = args["dir"].as_str().unwrap_or(".");
            let max_files = args["max_files"].as_u64().unwrap_or(20) as usize;
            let max_chars = args["max_chars"].as_u64().unwrap_or(12_000) as usize;
            let report = build_repo_map(Path::new(dir), max_files, max_chars)?;
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_gate" => {
            let file = args["file"].as_str().unwrap_or("");
            let path = Path::new(file);
            if path.is_dir() {
                let pin = match args["pin_manifest"].as_str() {
                    Some(p) if !p.is_empty() => {
                        let raw = fs::read_to_string(p)?;
                        Some(serde_json::from_str::<VerifastPinManifest>(&raw)?)
                    }
                    _ => None,
                };
                let report = audit_verifast_dir(path, pin.as_ref())?;
                Ok(serde_json::to_value(report)?)
            } else {
                let src = fs::read_to_string(path)?;
                let report = audit_source(&src, &GatePolicy::default())?;
                Ok(serde_json::to_value(report)?)
            }
        }
        "kernalith_verify_kani" => {
            let manifest = args["manifest_path"].as_str().unwrap_or("");
            let harness = args["harness"].as_str().unwrap_or("");
            let report = run_kani(Path::new(manifest), harness, &[])?;
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_verify_verus" => {
            let file = args["file"].as_str().unwrap_or("");
            let rlimit = args["rlimit"].as_u64().unwrap_or(20) as u32;
            let src = fs::read_to_string(file)?;
            let gate = audit_source(&src, &GatePolicy::default())?;
            if !gate.passed {
                return Ok(json!({
                    "verified": false,
                    "blocked_by_gate": true,
                    "gate_report": gate
                }));
            }
            let report = run_verus(Path::new(file), None, rlimit, None)?;
            let hints = diagnose_verus_repair_hints(&report.raw_summary);
            Ok(json!({
                "report": report,
                "repair_hints": hints
            }))
        }
        "kernalith_verify_std" => {
            let std_path = args["std_library_path"].as_str().unwrap_or("");
            let harness = args["harness"].as_str().unwrap_or("");
            let report = run_kani_verify_std(Path::new(std_path), harness, &[])?;
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_verify_verifast" => {
            let file = args["file"].as_str().unwrap_or("");
            let src = fs::read_to_string(file)?;
            let gate = audit_source(&src, &GatePolicy::default())?;
            if !gate.passed {
                return Ok(json!({
                    "verified": false,
                    "blocked_by_gate": true,
                    "gate_report": gate
                }));
            }
            let extra_owned: Vec<String> = args["extra_args"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let extra_refs: Vec<&str> = extra_owned.iter().map(|s| s.as_str()).collect();
            let report = run_verifast(Path::new(file), &extra_refs)?;
            let hints = diagnose_verifast_repair_hints(&report.raw_summary);
            Ok(json!({
                "report": report,
                "repair_hints": hints
            }))
        }
        "kernalith_refinement_check" => {
            let orig = args["original"].as_str().unwrap_or("");
            let ver = args["verified"].as_str().unwrap_or("");
            let report = run_refinement_checker(Path::new(orig), Path::new(ver), &[])?;
            let hints = diagnose_verifast_repair_hints(&report.raw_summary);
            Ok(json!({
                "report": report,
                "repair_hints": hints
            }))
        }
        "kernalith_verify_flux" => {
            let manifest = args["manifest_path"].as_str().unwrap_or("");
            let report = run_flux(Path::new(manifest), &[])?;
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_search_vstd" => {
            let query = args["query"].as_str().unwrap_or("");
            let top_k = args["top_k"].as_u64().unwrap_or(5) as usize;
            let root = std::env::current_dir()?;
            let mut index = VstdIndex::load_or_build(&root);
            if let Some(rsspec_dir) = args["rsspec_dir"].as_str() {
                index.add_verifast_rsspec_dir(Path::new(rsspec_dir));
            }
            let hits = index.search(query, top_k);
            Ok(json!({
                "indexed_lemmas": index.len(),
                "hits": hits
            }))
        }
        "kernalith_diagnose_repair" => {
            let backend = args["backend"].as_str().unwrap_or("verus");
            let diagnostic = args["diagnostic"].as_str().unwrap_or("");
            let hints = match backend {
                "verus" => diagnose_verus_repair_hints(diagnostic),
                "verifast" => diagnose_verifast_repair_hints(diagnostic),
                "kani" => diagnose_kani_repair_hints(diagnostic),
                "esbmc" => diagnose_esbmc_repair_hints(diagnostic),
                "kmir" => diagnose_kmir_repair_hints(diagnostic),
                "flux" => diagnose_flux_repair_hints(diagnostic),
                other => anyhow::bail!(
                    "Unsupported backend `{other}` (use verus, verifast, kani, esbmc, kmir, or flux)"
                ),
            };
            Ok(json!({
                "backend": backend,
                "hint_count": hints.len(),
                "hints": hints
            }))
        }
        "kernalith_mutate" => {
            let file = args["file"].as_str().unwrap_or("");
            let target_fn = args["target_fn"].as_str().unwrap_or("");
            let max_mutants = args["max_mutants"].as_u64().unwrap_or(6) as usize;
            let src = fs::read_to_string(file)?;
            let mutants = generate_mutants(&src, target_fn, max_mutants)?;
            Ok(serde_json::to_value(mutants)?)
        }
        "kernalith_security_audit" => {
            let manifest = args["manifest_path"].as_str().unwrap_or("");
            let report = run_rust_security_audit(Path::new(manifest))?;
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_verify_cert" => {
            let cert_path = args["cert_path"].as_str().unwrap_or("");
            let source_file = args["source_file"].as_str().map(Path::new);
            let report = verify_certificate(Path::new(cert_path), source_file, None)?;
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_verify_esbmc" => {
            let binary = args["binary"].as_str().unwrap_or("");
            let function = args["function"].as_str().unwrap_or("");
            let report = run_esbmc(Path::new(binary), function, &[])?;
            let hints = diagnose_esbmc_repair_hints(&report.raw_summary);
            Ok(json!({ "report": report, "repair_hints": hints }))
        }
        "kernalith_verify_kmir" => {
            let script = args["script"].as_str().unwrap_or("");
            let negative = args["negative"].as_bool().unwrap_or(false);
            let report = run_kmir(Path::new(script), negative, &[])?;
            let hints = diagnose_kmir_repair_hints(&report.raw_summary);
            Ok(json!({ "report": report, "repair_hints": hints }))
        }
        "kernalith_ecosystem" => {
            let category = args["category"].as_str();
            let items = probe_ecosystem(category);
            Ok(json!({
                "total": items.len(),
                "installed": items.iter().filter(|i| i.installed_locally).count(),
                "repositories": items,
            }))
        }
        _ => anyhow::bail!("Unknown MCP tool `{name}`"),
    }
}
