use anyhow::Result;
use kernalith_ast::{audit_source, slice_function, GatePolicy};
use kernalith_mutate::generate_mutants;
use kernalith_verifier::{run_kani, run_verus};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

/// Runs a zero-dependency JSON-RPC 2.0 Model Context Protocol (MCP) stdio server
/// so AI coding agents (Claude Code, Cursor, Antigravity, Codex) can mathematically
/// verify their own Rust code with Kernalith's AST Gate, Kani, Verus, and Mutation Engine.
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

        // Notifications have no id and expect no response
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
            "description": "Extract the Minimal Proof Slice (transitive AST dependency subgraph) for a Rust function to cut LLM token usage by up to 85%.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Absolute path to Rust source file" },
                    "target_fn": { "type": "string", "description": "Function or method name" }
                },
                "required": ["file", "target_fn"]
            }
        },
        {
            "name": "kernalith_gate",
            "description": "Run Kernalith's Zero-Cheat & Anti-Vacuous AST Gate on a Rust/Kani/Verus file (blocks assume(false), admit(), external_body, missing kani::cover!).",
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
            "description": "Run Kernalith Zero-Cheat Gate + Verus deductive SMT verification (Z3) on a Verus Rust file.",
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
            "name": "kernalith_mutate",
            "description": "Generate deterministic AST mutants for a Rust function to audit whether a proof harness is genuinely non-vacuous.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Absolute path to Rust source file" },
                    "target_fn": { "type": "string", "description": "Function name to mutate" },
                    "max_mutants": { "type": "integer", "description": "Max mutants to generate (default 4)" }
                },
                "required": ["file", "target_fn"]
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
        "kernalith_mutate" => {
            let file = args["file"].as_str().unwrap_or("");
            let target_fn = args["target_fn"].as_str().unwrap_or("");
            let max_mutants = args["max_mutants"].as_u64().unwrap_or(4) as usize;
            let src = fs::read_to_string(file)?;
            let mutants = generate_mutants(&src, target_fn, max_mutants)?;
            Ok(serde_json::to_value(mutants)?)
        }
        _ => anyhow::bail!("Unknown MCP tool `{name}`"),
    }
}
