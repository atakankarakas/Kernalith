use crate::cert::verify_certificate;
use anyhow::Result;
use kernalith_ast::{audit_source, slice_function, GatePolicy};
use kernalith_mutate::generate_mutants;
use kernalith_search::VstdIndex;
use kernalith_verifier::{run_kani, run_kani_verify_std, run_verus};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

/// Runs a zero-dependency JSON-RPC 2.0 Model Context Protocol (MCP) stdio server
/// so AI coding agents (Claude Code, Cursor, Antigravity, Codex) can mathematically
/// verify their own Rust code with Kernalith V2.0's Adversarial Gate, Kani, Verus,
/// `verify-rust-std` runner, official `vstd` Lemma Search, Mutation Engine, and Ed25519 Certificates.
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
            "name": "kernalith_gate",
            "description": "Run Kernalith's Adversarial CFG + `verus_syn` Zero-Cheat Gate (blocks assume(false), cover-before-assume, early-return vacuity, unwind(1), unverified stubs, admit(), axiom fn, external_body).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Absolute path to Rust/Verus source file" }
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
            "name": "kernalith_search_vstd",
            "description": "BM25 search over official Verus `vstd` library lemmas (`pub proof fn` / `pub broadcast proof fn`) with exact import paths and requires/ensures.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Verus expression, spec snippet, or mathematical query" },
                    "top_k": { "type": "integer", "description": "Number of lemmas to return (default 5)" }
                },
                "required": ["query"]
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
            "name": "kernalith_verify_cert",
            "description": "Cryptographically verify an Ed25519-signed Kernalith v2 Proof-Carrying Certificate and optionally check the live source file SHA-256.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cert_path": { "type": "string", "description": "Absolute path to .cert.json" },
                    "source_file": { "type": "string", "description": "Optional path to source .rs file to verify hash binding" }
                },
                "required": ["cert_path"]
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
        "kernalith_gate" => {
            let file = args["file"].as_str().unwrap_or("");
            let src = fs::read_to_string(file)?;
            let report = audit_source(&src, &GatePolicy::default())?;
            Ok(serde_json::to_value(report)?)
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
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_verify_std" => {
            let std_path = args["std_library_path"].as_str().unwrap_or("");
            let harness = args["harness"].as_str().unwrap_or("");
            let report = run_kani_verify_std(Path::new(std_path), harness, &[])?;
            Ok(serde_json::to_value(report)?)
        }
        "kernalith_search_vstd" => {
            let query = args["query"].as_str().unwrap_or("");
            let top_k = args["top_k"].as_u64().unwrap_or(5) as usize;
            let root = std::env::current_dir()?;
            let index = VstdIndex::load_or_build(&root);
            let hits = index.search(query, top_k);
            Ok(json!({
                "indexed_lemmas": index.len(),
                "hits": hits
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
        "kernalith_verify_cert" => {
            let cert_path = args["cert_path"].as_str().unwrap_or("");
            let source_file = args["source_file"].as_str().map(Path::new);
            let report = verify_certificate(Path::new(cert_path), source_file, None)?;
            Ok(serde_json::to_value(report)?)
        }
        _ => anyhow::bail!("Unknown MCP tool `{name}`"),
    }
}
