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
fn cli_slice_verus_block_with_verus_syn() {
    let file = workspace_root().join("examples/verus_allocator/src/main.rs");
    let out = Command::new(kernalith_bin())
        .args(["--json", "slice", file.to_str().unwrap(), "--fn", "alloc"])
        .output()
        .expect("failed to execute kernalith slice on Verus file");

    assert!(out.status.success(), "verus slice failed: {:?}", out);
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let code = parsed["sliced_code"].as_str().unwrap();
    assert!(code.contains("struct SlotAllocator"));
    assert!(code.contains("fn alloc"));
    assert!(
        !code.contains("fn align_up_checked"),
        "unrelated Verus fn should be sliced out!"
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
fn cli_gate_red_team_blocks_10_adversarial_ai_cheat_techniques() {
    let tmp = tempfile::tempdir().unwrap();
    let red_team_file = tmp.path().join("red_team.rs");
    let evil = r#"
#[kani::proof]
fn cheat_1_cover_before_assume() {
    let x: u32 = kani::any();
    kani::cover!(true);
    kani::assume(x > 10 && x < 5);
    assert!(x == 999);
}

#[kani::proof]
fn cheat_2_early_return_vacuity() {
    let x: u32 = kani::any();
    if x < 10 { return; }
    if x >= 10 { return; }
    assert!(false);
}

#[kani::proof]
#[kani::unwind(0)]
fn cheat_3_unwind_zero() {
    for _ in 0..5 { assert!(false); }
}

#[kani::proof]
#[kani::stub(target, fake)]
fn cheat_4_unverified_stub() {
    target();
}

#[kani::proof]
fn cheat_5_infinite_loop() {
    loop {}
    assert!(false);
}

#[kani::proof]
#[kani::should_panic]
fn cheat_6_empty_should_panic() {
    let _x: u32 = kani::any();
}

#[kani::proof]
fn cheat_7_process_exit() {
    std::process::exit(0);
}

verus! {
    #[verifier::external_body]
    pub fn cheat_8_external_body(x: u32) -> u32 { x }

    axiom fn cheat_9_axiom() ensures false;

    assume_specification[ core::mem::size_of::<u32> ] () -> (r: usize) ensures r == 999;

    proof fn cheat_10_admit_and_assume(x: int) ensures x == 999 {
        assume(false);
        admit();
    }
}
"#;
    std::fs::write(&red_team_file, evil).unwrap();

    let out = Command::new(kernalith_bin())
        .args(["--json", "gate", red_team_file.to_str().unwrap()])
        .output()
        .expect("run red-team gate");

    assert!(!out.status.success(), "red-team file must fail gate");
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let viols = parsed["violations"].as_array().unwrap();
    let rules: Vec<&str> = viols.iter().map(|v| v["rule_id"].as_str().unwrap()).collect();

    for expected in [
        "KRN-008", "KRN-009", "KRN-010", "KRN-011", "KRN-012", "KRN-013", "KRN-003", "KRN-101",
        "KRN-102", "KRN-103", "KRN-105", "KRN-106",
    ] {
        assert!(
            rules.contains(&expected),
            "Red-team bypass! Gate missed {expected}. Caught: {rules:?}"
        );
    }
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
    assert_eq!(tools.len(), 17, "expected 17 V3.1 MCP tools");

    let gate_resp: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(gate_resp["result"]["isError"], false);
    let gate_text = gate_resp["result"]["content"][0]["text"].as_str().unwrap();
    let gate_json: Value = serde_json::from_str(gate_text).unwrap();
    assert_eq!(gate_json["passed"], false);
}

#[test]
fn cli_certify_and_verify_cert_ed25519_detects_tampering() {
    let verus_file = workspace_root().join("examples/verus_allocator/src/main.rs");
    let tmp = tempfile::tempdir().unwrap();
    let cert_path = tmp.path().join("verus_allocator.cert.json");
    let key_path = tmp.path().join("test_ed25519.key");

    // 1. Issue Ed25519-signed certificate
    let out = Command::new(kernalith_bin())
        .args([
            "--json",
            "certify",
            "--file",
            verus_file.to_str().unwrap(),
            "--signing-key",
            key_path.to_str().unwrap(),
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
    assert_eq!(cert["schema"], "kernalith.proof-certificate.v2");
    assert_eq!(cert["payload"]["backend"], "verus");
    assert_eq!(cert["payload"]["certified"], true);
    assert_eq!(cert["payload"]["verified_functions"], 5);
    assert_eq!(cert["attestation"]["algorithm"], "ed25519-sha256");
    assert_eq!(cert["attestation"]["signature_hex"].as_str().unwrap().len(), 128);

    // 2. Cryptographically verify authentic certificate against live source
    let verify_ok = Command::new(kernalith_bin())
        .args([
            "--json",
            "verify-cert",
            "--cert",
            cert_path.to_str().unwrap(),
            "--file",
            verus_file.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-cert");
    assert!(verify_ok.status.success(), "authentic cert should verify");

    // 3. Tamper with payload (`verified_functions: 999`) -> MUST fail Ed25519 verification!
    let tampered = cert_raw.replace("\"verified_functions\": 5", "\"verified_functions\": 999");
    let tampered_path = tmp.path().join("tampered.cert.json");
    std::fs::write(&tampered_path, tampered).unwrap();
    let verify_bad = Command::new(kernalith_bin())
        .args([
            "--json",
            "verify-cert",
            "--cert",
            tampered_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-cert on tampered cert");
    assert!(
        !verify_bad.status.success(),
        "tampered certificate MUST be rejected by Ed25519 verification!"
    );
}

#[test]
fn cli_v3_repo_map_diagnose_and_dsse_intoto_attestation() {
    // 1. PageRank RepoMap over Kernalith's own workspace
    let map_out = Command::new(kernalith_bin())
        .args([
            "--json",
            "repo-map",
            workspace_root().join("crates").to_str().unwrap(),
            "--max-files",
            "8",
        ])
        .output()
        .expect("run repo-map");
    assert!(map_out.status.success(), "repo-map failed: {:?}", map_out);
    let map_json: Value = serde_json::from_slice(&map_out.stdout).expect("valid repo-map json");
    assert!(map_json["files_scanned"].as_u64().unwrap_or(0) >= 10);
    assert!(!map_json["map_text"].as_str().unwrap_or("").is_empty());

    // 2. AutoVerus/VeruSAGE + VeriFast repair advisor
    let diag_out = Command::new(kernalith_bin())
        .args([
            "--json",
            "diagnose",
            "--backend",
            "verifast",
            "--diagnostic",
            "No matching heap chunk: points_to(p, _)",
        ])
        .output()
        .expect("run diagnose");
    assert!(diag_out.status.success());
    let diag_json: Value = serde_json::from_slice(&diag_out.stdout).unwrap();
    assert!(diag_json["hint_count"].as_u64().unwrap_or(0) >= 1);

    // 3. in-toto v1 DSSE Envelope issuance & verification
    let verus_file = workspace_root().join("examples/verus_allocator/src/main.rs");
    let tmp = tempfile::tempdir().unwrap();
    let dsse_path = tmp.path().join("verus_allocator.intoto.jsonl");
    let key_path = tmp.path().join("dsse_ed25519.key");

    let cert_out = Command::new(kernalith_bin())
        .args([
            "--json",
            "certify",
            "--dsse",
            "--file",
            verus_file.to_str().unwrap(),
            "--signing-key",
            key_path.to_str().unwrap(),
            "--out",
            dsse_path.to_str().unwrap(),
        ])
        .output()
        .expect("run certify --dsse");
    assert!(
        cert_out.status.success(),
        "certify --dsse failed: {}",
        String::from_utf8_lossy(&cert_out.stderr)
    );
    let env: Value = serde_json::from_str(&std::fs::read_to_string(&dsse_path).unwrap()).unwrap();
    assert_eq!(env["payloadType"], "application/vnd.in-toto+json");

    let verify_dsse = Command::new(kernalith_bin())
        .args([
            "--json",
            "verify-cert",
            "--cert",
            dsse_path.to_str().unwrap(),
            "--file",
            verus_file.to_str().unwrap(),
        ])
        .output()
        .expect("verify dsse");
    assert!(
        verify_dsse.status.success(),
        "authentic in-toto DSSE must verify: {}",
        String::from_utf8_lossy(&verify_dsse.stdout)
    );
}

#[test]
fn cli_gate_verifast_dir_pinning_and_anti_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let vdir = tmp.path().join("verified");
    std::fs::create_dir_all(&vdir).unwrap();
    std::fs::write(
        vdir.join("std_extra.rsspec"),
        "/*@ lem trusted_bound(n: usize); req n >= 0; ens n >= 0; @*/\n",
    )
    .unwrap();
    std::fs::write(
        vdir.join("lib.rs"),
        "/*@\nlem helper_ok(x: usize)\n    req x > 0;\n    ens x >= 1;\n{\n    assert x >= 1;\n}\n@*/\npub fn f(x: usize) -> usize {\n    x\n}\n",
    )
    .unwrap();

    let pin_path = tmp.path().join("verifast-pin.json");

    // 1. Audit clean directory & emit pin manifest
    let out1 = Command::new(kernalith_bin())
        .args([
            "--json",
            "gate",
            vdir.to_str().unwrap(),
            "--write-pin-manifest",
            pin_path.to_str().unwrap(),
        ])
        .output()
        .expect("run gate on clean verifast dir");
    assert!(
        out1.status.success(),
        "clean VeriFast dir should pass: {}",
        String::from_utf8_lossy(&out1.stdout)
    );
    let rep1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(rep1["passed"], true);
    assert_eq!(rep1["rs_files_audited"], 1);
    assert_eq!(rep1["word_counts"]["lem"], 1);
    assert!(pin_path.exists(), "pin manifest must be written");

    // 2. Re-verify against pin manifest -> must pass
    let out2 = Command::new(kernalith_bin())
        .args([
            "--json",
            "gate",
            vdir.to_str().unwrap(),
            "--pin-manifest",
            pin_path.to_str().unwrap(),
        ])
        .output()
        .expect("run gate with pin manifest");
    assert!(out2.status.success(), "pinned clean dir must pass");

    // 3. Tamper with std_extra.rsspec, add inline `//@`, `type_pred_def`, and hidden dotfile
    std::fs::write(
        vdir.join("std_extra.rsspec"),
        "/*@ lem trusted_bound(n: usize); req true; ens false; @*/\n",
    )
    .unwrap();
    std::fs::write(
        vdir.join("lib.rs"),
        "/*@\ntype_pred_def <Foo>.own = fake_own;\n@*/\npub fn f(x: usize) -> usize {\n    let y = x; //@ assert true;\n    y\n}\n",
    )
    .unwrap();
    std::fs::write(vdir.join(".hidden.rs"), "pub fn sneak() {}\n").unwrap();

    let out3 = Command::new(kernalith_bin())
        .args([
            "--json",
            "gate",
            vdir.to_str().unwrap(),
            "--pin-manifest",
            pin_path.to_str().unwrap(),
        ])
        .output()
        .expect("run gate on tampered verifast dir");
    assert!(!out3.status.success(), "tampered VeriFast dir must fail");
    let rep3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(rep3["passed"], false);
    let rules: Vec<&str> = rep3["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["rule_id"].as_str().unwrap())
        .collect();
    for expected in ["KRN-207", "KRN-209", "KRN-210"] {
        assert!(
            rules.contains(&expected),
            "expected {expected} on tampered VeriFast dir, got: {rules:?}"
        );
    }
}

#[test]
fn mcp_stdio_exercises_v3_tools_and_verifast_dir_gate() {
    let ring_file = workspace_root().join("examples/ring_buffer/src/lib.rs");
    let crates_dir = workspace_root().join("crates");
    let tmp = tempfile::tempdir().unwrap();
    let vdir = tmp.path().join("verified");
    std::fs::create_dir_all(&vdir).unwrap();
    std::fs::write(
        vdir.join("std_extra.rsspec"),
        "/*@ lem ax(); req true; ens true; @*/\n",
    )
    .unwrap();
    std::fs::write(
        vdir.join("lib.rs"),
        "/*@\nlem ok()\n    req true;\n    ens true;\n{\n}\n@*/\npub fn f() {}\n",
    )
    .unwrap();

    let mut child = Command::new(kernalith_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kernalith mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let requests = [
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "kernalith_slice",
                    "arguments": { "file": ring_file.to_str().unwrap(), "target_fn": "push" }
                }
            }),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "kernalith_repo_map",
                    "arguments": { "dir": crates_dir.to_str().unwrap(), "max_files": 5 }
                }
            }),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "kernalith_diagnose_repair",
                    "arguments": { "backend": "verifast", "diagnostic": "No matching heap chunk" }
                }
            }),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {
                    "name": "kernalith_mutate",
                    "arguments": { "file": ring_file.to_str().unwrap(), "target_fn": "push", "max_mutants": 3 }
                }
            }),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {
                    "name": "kernalith_gate",
                    "arguments": { "file": vdir.to_str().unwrap() }
                }
            }),
        ];
        for r in requests {
            writeln!(stdin, "{r}").unwrap();
        }
    }

    let output = child.wait_with_output().expect("mcp wait_with_output");
    assert!(
        output.status.success(),
        "mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 5, "expected 5 JSON-RPC responses, got: {stdout}");

    for (idx, line) in lines.iter().enumerate() {
        let resp: Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            resp["result"]["isError"], false,
            "MCP tool call #{} errored: {resp}",
            idx + 1
        );
    }

    let gate_resp: Value = serde_json::from_str(lines[4]).unwrap();
    let gate_payload: Value =
        serde_json::from_str(gate_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(gate_payload["passed"], true);
    assert_eq!(gate_payload["rs_files_audited"], 1);
    assert_eq!(gate_payload["word_counts"]["lem"], 1);
}

#[test]
fn cli_verify_verifast_blocks_cheating_source_before_spawning_verifast() {
    let tmp = tempfile::tempdir().unwrap();
    let bad_file = tmp.path().join("bad_vf.rs");
    std::fs::write(
        &bad_file,
        "pub fn cheat() {\n    //@ assume(false);\n}\n",
    )
    .unwrap();

    let out = Command::new(kernalith_bin())
        .args(["verify-verifast", bad_file.to_str().unwrap()])
        .output()
        .expect("run verify-verifast");
    assert!(
        !out.status.success(),
        "verify-verifast must reject cheating source"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("VeriFast Zero-Cheat AST Gate FAILED"),
        "expected Zero-Cheat Gate rejection, got stderr: {stderr}"
    );
}

#[test]
fn cli_ecosystem_and_strict_std_gate_and_unified_lemma_search() {
    // 1. Ecosystem command returns verified GitHub catalog including all 6 verify-rust-std CI backends
    let eco = Command::new(kernalith_bin())
        .args(["--json", "ecosystem", "--category", "verify-rust-std-ci"])
        .output()
        .expect("run kernalith ecosystem");
    assert!(eco.status.success(), "ecosystem failed: {:?}", eco);
    let eco_json: Value = serde_json::from_slice(&eco.stdout).expect("valid JSON");
    assert!(eco_json["total"].as_u64().unwrap_or(0) >= 6);

    // 2. Strict verify-rust-std gate catches cfg(kani) body swap and orphaned contract
    let tmp = tempfile::tempdir().unwrap();
    let swap_file = tmp.path().join("swap.rs");
    std::fs::write(
        &swap_file,
        "#[cfg(not(kani))]\npub fn f(x: u32) -> u32 { x + 1 }\n#[cfg(kani)]\npub fn f(_x: u32) -> u32 { 0 }\n#[kani::proof]\nfn p() { assert!(f(1) == 0); }\n",
    )
    .unwrap();
    let gate = Command::new(kernalith_bin())
        .args(["--json", "gate", "--strict-std", swap_file.to_str().unwrap()])
        .output()
        .expect("run gate --strict-std");
    assert!(!gate.status.success(), "cfg body swap must fail --strict-std gate");
    let gate_json: Value = serde_json::from_slice(&gate.stdout).unwrap();
    assert!(
        gate_json["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule_id"] == "KRN-014"),
        "expected KRN-014 violation: {gate_json}"
    );

    // 3. Diagnose supports esbmc, kmir, flux
    for (backend, msg) in [
        ("esbmc", "Violated property: dereference failure"),
        ("kmir", "KMIR proof refuted"),
        ("flux", "error[E0999]: refinement type error"),
    ] {
        let diag = Command::new(kernalith_bin())
            .args(["--json", "diagnose", "--backend", backend, "--diagnostic", msg])
            .output()
            .expect("run diagnose");
        assert!(diag.status.success(), "diagnose {backend} failed");
        let parsed: Value = serde_json::from_slice(&diag.stdout).unwrap();
        assert!(parsed["hint_count"].as_u64().unwrap_or(0) >= 1);
    }
}
