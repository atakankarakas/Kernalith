use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn kernalith_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kernalith")
}

#[test]
fn cli_slice_reduces_ring_buffer_context() {
    let file = workspace_root().join("examples/ring_buffer/src/lib.rs");
    let out = Command::new(kernalith_bin())
        .args(["--json", "slice", file.to_str().unwrap(), "--fn", "push"])
        .output()
        .expect("failed to execute kernalith slice");

    assert!(out.status.success(), "slice failed: {:?}", out);
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(parsed["target_fn"], "push");
    assert!(
        parsed["reduction_percent"].as_f64().unwrap_or(0.0) > 50.0,
        "expected >50% reduction"
    );
}

#[test]
fn cli_gate_catches_vacuous_slop_harness() {
    let file = workspace_root().join("examples/ring_buffer/src/lib.rs");
    let out = Command::new(kernalith_bin())
        .args(["--json", "gate", file.to_str().unwrap()])
        .output()
        .expect("failed to execute kernalith gate");

    assert!(
        !out.status.success(),
        "gate must exit non-zero on vacuous AI-slop harness"
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(parsed["passed"], false);
    let viols = parsed["violations"].as_array().expect("violations array");
    assert!(
        viols
            .iter()
            .any(|v| v["rule_id"] == "KRN-005" && v["function"] == "verify_vacuous_slop_example"),
        "expected KRN-005 violation on verify_vacuous_slop_example"
    );
}

#[test]
fn mcp_stdio_initialize_tools_list_and_gate_call() {
    let ring_file = workspace_root().join("examples/ring_buffer/src/lib.rs");
    let mut child = Command::new(kernalith_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn kernalith mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
        let call = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "kernalith_gate",
                "arguments": { "file": ring_file.to_str().unwrap() }
            }
        });
        writeln!(stdin, "{call}").unwrap();
    }

    let output = child.wait_with_output().expect("mcp wait_with_output");
    assert!(
        output.status.success(),
        "mcp server failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 3, "expected 3 JSON-RPC responses, got: {stdout}");

    let init: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "kernalith-proof-gate");

    let list: Value = serde_json::from_str(lines[1]).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5, "expected 5 MCP tools");

    let gate_resp: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(gate_resp["result"]["isError"], false);
    let gate_text = gate_resp["result"]["content"][0]["text"].as_str().unwrap();
    let gate_json: Value = serde_json::from_str(gate_text).unwrap();
    assert_eq!(gate_json["passed"], false);
}

#[test]
fn cli_certify_verus_emits_valid_sha256_certificate() {
    let verus_file = workspace_root().join("examples/verus_allocator/src/main.rs");
    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("verus_allocator.cert.json");

    let out = Command::new(kernalith_bin())
        .args([
            "--json",
            "certify",
            "--file",
            verus_file.to_str().unwrap(),
            "--out",
            cert_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute kernalith certify");

    assert!(
        out.status.success(),
        "certify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let cert_raw = std::fs::read_to_string(&cert_path).expect("cert file created");
    let cert: Value = serde_json::from_str(&cert_raw).expect("valid JSON certificate");
    assert_eq!(cert["schema"], "kernalith.proof-certificate.v1");
    assert_eq!(cert["backend"], "verus");
    assert_eq!(cert["certified"], true);
    assert_eq!(cert["ast_gate_passed"], true);
    assert_eq!(cert["verified_functions"], 5);
    assert_eq!(cert["source_sha256"].as_str().unwrap().len(), 64);
}
