mod mcp;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use kernalith_ast::{
    audit_source, audit_spec_preservation, audit_verus_spec_preservation, slice_function,
    GatePolicy,
};
use kernalith_mutate::generate_mutants;
use kernalith_search::{
    build_cegis_prompt, build_verus_cegis_prompt, LlmClient, LlmConfig, ProofMemory,
    ProofSearchTree, SearchConfig, VerifiedTrajectory,
};
use kernalith_verifier::{
    cache::CachedOutcome, run_kani, run_miri_prefilter, run_verus, KaniStatus, ProofCache,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "kernalith",
    version,
    about = "Kernalith — Autonomous Formal Verification Engine & Proof Gate for Critical Rust Systems"
)]
struct Cli {
    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check local verification toolchain (rustc, cargo, kani, verus, z3, miri, local LLM)
    Doctor,

    /// Extract the Minimal Proof Slice (transitive AST dependency subgraph) for a target function
    Slice {
        /// Path to the Rust source file
        file: PathBuf,
        /// Target function or method name (e.g. `push` or `RingBuffer::push`)
        #[arg(long = "fn")]
        target_fn: String,
    },

    /// Run Kernalith's Zero-Cheat & Anti-Vacuous AST Gate on a Rust file
    Gate {
        /// Path to the Rust source file
        file: PathBuf,
        /// Forbid `unsafe` blocks inside proof harnesses
        #[arg(long)]
        forbid_unsafe_in_proofs: bool,
    },

    /// Run AST mutation generation and (optionally) the live Anti-Vacuous Mutation Kill Test with Kani
    Mutate {
        /// Path to the Rust source file containing the target function
        file: PathBuf,
        /// Target function name to mutate
        #[arg(long = "fn")]
        target_fn: String,
        /// Maximum number of AST mutants to generate/test
        #[arg(long, default_value_t = 4)]
        max_mutants: usize,
        /// Path to Cargo.toml to execute live Kani mutation kill testing
        #[arg(long)]
        manifest_path: Option<PathBuf>,
        /// Kani proof harness name to test against the injected bugs
        #[arg(long)]
        harness: Option<String>,
    },

    /// Run 0-token pre-filter + cached Kani formal verification with structured diagnostics
    Verify {
        /// Path to target crate's Cargo.toml
        #[arg(long)]
        manifest_path: PathBuf,
        /// Kani proof harness name
        #[arg(long)]
        harness: String,
        /// Skip the content-addressed cache and force a fresh Kani run
        #[arg(long)]
        no_cache: bool,
        /// Skip the 0-token Miri/cargo test pre-filter
        #[arg(long)]
        skip_prefilter: bool,
    },

    /// Run Zero-Cheat AST Gate + Verus deductive SMT verification (Z3) with tiered rlimit
    VerifyVerus {
        /// Path to the Verus Rust source file
        file: PathBuf,
        /// Optional specific function name to verify
        #[arg(long = "fn")]
        target_fn: Option<String>,
        /// Z3 resource limit (default 20)
        #[arg(long, default_value_t = 20)]
        rlimit: u32,
        /// Skip AST Gate (not recommended)
        #[arg(long)]
        skip_gate: bool,
    },

    /// Run the closed-loop Best-First CEGIS Proof Search (Slice -> LLM -> Gate -> Kani -> Mutation)
    Prove {
        /// Path to the Rust source file containing the target function
        #[arg(long)]
        file: PathBuf,
        /// Target function name to verify
        #[arg(long = "fn")]
        target_fn: String,
        /// Path to target crate's Cargo.toml
        #[arg(long)]
        manifest_path: PathBuf,
        /// Name of the harness to synthesize
        #[arg(long)]
        harness: String,
        /// Max proof-search iterations
        #[arg(long, default_value_t = 6)]
        max_iters: usize,
    },

    /// Run a multi-function autonomous benchmark scoreboard (Slice -> Prove -> Gate -> Kani -> Mutate)
    Bench {
        /// Path to the Rust source file containing target functions
        #[arg(long)]
        file: PathBuf,
        /// Path to target crate's Cargo.toml
        #[arg(long)]
        manifest_path: PathBuf,
        /// Comma-separated list of target function names
        #[arg(long, value_delimiter = ',')]
        fns: Vec<String>,
        /// Max iterations per function
        #[arg(long, default_value_t = 5)]
        max_iters: usize,
    },

    /// Run closed-loop autonomous Verus + Z3 CEGIS proof synthesis with Spec-Preservation Gate
    ProveVerus {
        /// Path to the unverified Verus `.rs` task file
        file: PathBuf,
        /// Max CEGIS synthesis iterations
        #[arg(long, default_value_t = 5)]
        max_iters: usize,
        /// Z3 resource limit
        #[arg(long, default_value_t = 20)]
        rlimit: u32,
        /// Optional output path to write the verified Verus `.rs` file
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Run a multi-task VeruSAGE-Bench autonomous Verus benchmark scoreboard
    BenchVerus {
        /// Comma-separated list of Verus `.rs` task files to solve
        #[arg(long, value_delimiter = ',')]
        files: Vec<PathBuf>,
        /// Max CEGIS iterations per task
        #[arg(long, default_value_t = 4)]
        max_iters: usize,
        /// Z3 resource limit
        #[arg(long, default_value_t = 20)]
        rlimit: u32,
        /// Optional directory to save verified `.rs` proof files
        #[arg(long)]
        save_dir: Option<PathBuf>,
        /// Optional path to write the Markdown benchmark report
        #[arg(long)]
        report_out: Option<PathBuf>,
    },

    /// Emit a tamper-evident SHA-256 Proof-Carrying Build Certificate (Kani+Mutation or Verus)
    Certify {
        /// Path to the verified Rust/Verus source file
        #[arg(long)]
        file: PathBuf,
        /// Path to Cargo.toml (required for Kani certification; omit for Verus certification)
        #[arg(long)]
        manifest_path: Option<PathBuf>,
        /// Kani proof harness name (for Kani certification)
        #[arg(long)]
        harness: Option<String>,
        /// Target function name for Anti-Vacuous Mutation Kill audit (optional for Kani)
        #[arg(long = "fn")]
        target_fn: Option<String>,
        /// Output JSON certificate path
        #[arg(long, default_value = ".kernalith/certificate.json")]
        out: PathBuf,
    },

    /// Start Kernalith's JSON-RPC 2.0 MCP Proof Gate stdio server for AI coding agents
    Mcp,
}

fn path_with_cargo() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let cargo_bin = format!("{home}/.cargo/bin");
    let current = std::env::var("PATH").unwrap_or_default();
    if current.split(':').any(|p| p == cargo_bin) {
        current
    } else {
        format!("{cargo_bin}:{current}")
    }
}

fn check_tool(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd)
        .env("PATH", path_with_cargo())
        .args(args)
        .output()
    {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("ok")
                .trim()
                .to_string();
            (true, line)
        }
        _ => (false, "not installed".to_string()),
    }
}

fn cmd_doctor(json_out: bool) -> Result<()> {
    let checks = vec![
        ("rustc", check_tool("rustc", &["--version"])),
        ("cargo", check_tool("cargo", &["--version"])),
        ("kani", check_tool("cargo", &["kani", "--version"])),
        ("verus", check_tool("verus", &["--version"])),
        ("z3", check_tool("z3", &["--version"])),
        ("miri", check_tool("cargo", &["+nightly", "miri", "--version"])),
        ("ollama", check_tool("ollama", &["--version"])),
    ];

    if json_out {
        let map: serde_json::Map<String, serde_json::Value> = checks
            .into_iter()
            .map(|(k, (ok, info))| {
                (
                    k.to_string(),
                    serde_json::json!({ "available": ok, "version": info }),
                )
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&map)?);
        return Ok(());
    }

    println!("Kernalith Environment Doctor (Apple Silicon / Local-First)\n");
    for (name, (ok, info)) in checks {
        let icon = if ok { "[OK]  " } else { "[MISS]" };
        println!("  {icon} {name:<8} -> {info}");
    }
    Ok(())
}

fn cmd_slice(file: &Path, target_fn: &str, json_out: bool) -> Result<()> {
    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let report = slice_function(&src, target_fn)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Minimal Proof Slice for `{}` ({} -> {} lines | {:.1}% char reduction)",
            report.target_fn, report.original_lines, report.sliced_lines, report.reduction_percent
        );
        println!("Included symbols: {}", report.included_symbols.join(", "));
        println!("------------------------------------------------------------");
        println!("{}", report.sliced_code);
    }
    Ok(())
}

fn cmd_gate(file: &Path, forbid_unsafe: bool, json_out: bool) -> Result<()> {
    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let policy = GatePolicy {
        forbid_unsafe_in_proofs: forbid_unsafe,
        ..GatePolicy::default()
    };
    let report = audit_source(&src, &policy)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let badge = if report.passed { "PASS" } else { "FAIL" };
        println!(
            "Kernalith AST Gate: [{badge}] ({} Kani proof harness(es) audited)",
            report.harnesses_checked
        );
        for v in &report.violations {
            println!("  [{}] fn `{}` -> {}", v.rule_id, v.function, v.message);
        }
    }

    if !report.passed {
        std::process::exit(2);
    }
    Ok(())
}

fn copy_crate_dir(src_dir: &Path, dst_dir: &Path) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "target" || name == ".git" || name == ".kernalith" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        if src_path.is_dir() {
            copy_crate_dir(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn cmd_mutate(
    file: &Path,
    target_fn: &str,
    max_mutants: usize,
    manifest_path: Option<&Path>,
    harness: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let mutants = generate_mutants(&src, target_fn, max_mutants)?;

    if manifest_path.is_none() || harness.is_none() {
        if json_out {
            println!("{}", serde_json::to_string_pretty(&mutants)?);
        } else {
            println!(
                "Generated {} AST mutant(s) for `{}`:",
                mutants.len(),
                target_fn
            );
            for m in &mutants {
                println!("  [Mutant #{}] {}", m.id, m.description);
            }
            println!("\nPass `--manifest-path` and `--harness` to execute the live Kani Anti-Vacuous Mutation Kill Test.");
        }
        return Ok(());
    }

    let manifest = manifest_path.unwrap();
    let harness_name = harness.unwrap();
    let crate_root = manifest
        .parent()
        .context("Invalid manifest path")?
        .canonicalize()?;
    let rel_file = file
        .canonicalize()?
        .strip_prefix(&crate_root)
        .context("Source file must live inside the crate root of --manifest-path")?
        .to_path_buf();

    let tmp = tempfile::tempdir()?;
    copy_crate_dir(&crate_root, tmp.path())?;
    let tmp_manifest = tmp.path().join("Cargo.toml");
    let tmp_source = tmp.path().join(&rel_file);

    let mut killed = 0usize;
    let mut survived = 0usize;
    let mut results = Vec::new();

    for m in &mutants {
        fs::write(&tmp_source, &m.mutated_source)?;
        let report = run_kani(&tmp_manifest, harness_name, &[])?;
        let is_killed = report.status != KaniStatus::Verified;
        if is_killed {
            killed += 1;
        } else {
            survived += 1;
        }
        results.push(serde_json::json!({
            "mutant_id": m.id,
            "mutation": m.description,
            "killed": is_killed,
            "kani_status": report.status,
            "duration_ms": report.duration_ms,
        }));
    }

    let kill_rate = if mutants.is_empty() {
        0.0
    } else {
        (killed as f64 / mutants.len() as f64) * 100.0
    };
    let gate_passed = killed > 0 && survived == 0;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "harness": harness_name,
                "target_fn": target_fn,
                "mutants_tested": mutants.len(),
                "killed": killed,
                "survived": survived,
                "kill_rate_percent": kill_rate,
                "anti_vacuous_passed": gate_passed,
                "results": results,
            }))?
        );
    } else {
        println!(
            "Kernalith Anti-Vacuous Mutation Kill Test | harness `{harness_name}` -> fn `{target_fn}`"
        );
        for r in &results {
            let tag = if r["killed"].as_bool().unwrap_or(false) {
                "KILLED  "
            } else {
                "SURVIVED"
            };
            println!(
                "  [{tag}] Mutant #{}: {} ({}ms)",
                r["mutant_id"],
                r["mutation"].as_str().unwrap_or(""),
                r["duration_ms"]
            );
        }
        println!(
            "\nMutation Kill Score: {killed}/{} ({kill_rate:.1}%) -> {}",
            mutants.len(),
            if gate_passed {
                "GENUINE NON-VACUOUS PROOF"
            } else if killed == 0 {
                "VACUOUS AI-SLOP DETECTED (0 MUTANTS KILLED!)"
            } else {
                "WEAK PROOF (SOME MUTANTS SURVIVED)"
            }
        );
    }

    if killed == 0 {
        std::process::exit(3);
    }
    Ok(())
}

fn cmd_verify(
    manifest_path: &Path,
    harness: &str,
    no_cache: bool,
    skip_prefilter: bool,
    json_out: bool,
) -> Result<()> {
    let crate_root = manifest_path
        .parent()
        .context("Invalid manifest path")?
        .canonicalize()?;

    if !skip_prefilter {
        let miri = run_miri_prefilter(manifest_path)?;
        if !miri.passed {
            bail!(
                "0-token pre-filter ({}) FAILED in {}ms:\n{}",
                if miri.used_miri { "Miri" } else { "cargo test" },
                miri.duration_ms,
                miri.summary
            );
        }
    }

    // Hash all .rs files under src/ for content-addressed caching
    let mut corpus = String::new();
    let src_dir = crate_root.join("src");
    if src_dir.exists() {
        for entry in fs::read_dir(&src_dir)? {
            let p = entry?.path();
            if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                corpus.push_str(&fs::read_to_string(&p)?);
            }
        }
    }

    let mut cache = ProofCache::open(&crate_root)?;
    let hash = ProofCache::compute_hash("kani", harness, &corpus, &["--concrete-playback=print"]);

    if !no_cache {
        if let Some(hit) = cache.get(&hash) {
            if json_out {
                println!("{}", hit.payload_json);
            } else {
                println!(
                    "[CACHE HIT {}] Kani `{harness}` -> {}",
                    &hash[..10],
                    if hit.success { "VERIFIED" } else { "FAILED" }
                );
                println!("{}", hit.summary);
            }
            if !hit.success {
                std::process::exit(1);
            }
            return Ok(());
        }
    }

    let report = run_kani(manifest_path, harness, &[])?;
    let payload_json = serde_json::to_string_pretty(&report)?;
    cache.put(CachedOutcome {
        hash: hash.clone(),
        tool: "kani".to_string(),
        target: harness.to_string(),
        success: report.status == KaniStatus::Verified,
        summary: report.raw_summary.clone(),
        payload_json: payload_json.clone(),
    })?;

    if json_out {
        println!("{payload_json}");
    } else {
        println!(
            "Kani Verification `{}` -> {:?} ({}ms | {} checks, {} failed, {} covers satisfied, {} unreachable)",
            report.harness,
            report.status,
            report.duration_ms,
            report.total_checks,
            report.failed_checks,
            report.satisfied_covers,
            report.unreachable_covers
        );
        for f in &report.failures {
            println!(
                "  [{}] {} — {} ({})",
                f.status,
                f.check_name,
                f.description,
                f.location.as_deref().unwrap_or("unknown")
            );
        }
        if let Some(pb) = &report.concrete_playback {
            println!("\nConcrete Counterexample:\n{pb}");
        }
    }

    if report.status != KaniStatus::Verified {
        std::process::exit(1);
    }
    Ok(())
}

fn extract_rust_code_block(text: &str) -> String {
    if let Some(start) = text.find("```rust") {
        let rest = &text[start + 7..];
        if let Some(end) = rest.find("```") {
            return rest[..end].trim().to_string();
        }
    }
    if let Some(start) = text.find("```") {
        let rest = &text[start + 3..];
        if let Some(end) = rest.find("```") {
            return rest[..end].trim().to_string();
        }
    }
    text.trim().to_string()
}

struct ProveOutcome {
    target_fn: String,
    slice_reduction_pct: f64,
    iterations_used: usize,
    verified: bool,
    mutants_killed: usize,
    mutants_total: usize,
    cost_usd: f64,
    duration_ms: u128,
    harness_code: Option<String>,
}

fn run_prove_task(
    file: &Path,
    target_fn: &str,
    manifest_path: &Path,
    harness: &str,
    max_iters: usize,
) -> Result<ProveOutcome> {
    let started = std::time::Instant::now();
    let orig_src = fs::read_to_string(file)?;
    let slice = slice_function(&orig_src, target_fn)?;
    println!(
        "Kernalith CEGIS Proof Search | fn `{target_fn}` | slice reduced context by {:.1}%",
        slice.reduction_percent
    );

    let crate_root = manifest_path
        .parent()
        .context("Invalid manifest path")?
        .canonicalize()?;
    let rel_file = file
        .canonicalize()?
        .strip_prefix(&crate_root)?
        .to_path_buf();

    let mut llm = LlmClient::new(LlmConfig::default());
    let mut tree = ProofSearchTree::new(SearchConfig {
        max_iterations: max_iters,
        ..SearchConfig::default()
    });

    let mut prior_harness: Option<String> = None;
    let mut last_diag: Option<String> = None;

    for iter in 1..=max_iters {
        let tier = tree.recommended_tier();
        let (sys, usr) = build_cegis_prompt(
            &slice,
            harness,
            prior_harness.as_deref(),
            last_diag.as_deref(),
        );
        println!(
            "[Iter {iter}/{max_iters}] Querying {:?} model (spent ${:.4})...",
            tier,
            llm.spent_usd()
        );

        let resp = llm.complete(tier, &sys, &usr)?;
        let candidate_harness = extract_rust_code_block(&resp.content);

        // Append candidate harness into an isolated temporary copy of the crate
        let combined_src = format!(
            "{orig_src}\n\n#[cfg(kani)]\nmod kernalith_generated {{\n    use super::*;\n{candidate_harness}\n}}\n"
        );

        // 1. AST Zero-Cheat Gate + Spec Preservation check
        let gate = match audit_source(&combined_src, &GatePolicy::default()) {
            Ok(g) => g,
            Err(e) => {
                let msg = format!("Rust syntax parse error in generated harness: {e}");
                println!("  -> {msg}");
                tree.push(None, iter, -500, candidate_harness.clone(), msg.clone());
                prior_harness = Some(candidate_harness);
                last_diag = Some(msg);
                continue;
            }
        };
        let spec_viols = audit_spec_preservation(&orig_src, &combined_src, target_fn)?;
        if !gate.passed || !spec_viols.is_empty() {
            let mut msg = String::new();
            for v in gate.violations.into_iter().chain(spec_viols) {
                msg.push_str(&format!("[{}] {}\n", v.rule_id, v.message));
            }
            println!("  -> Rejected by AST Zero-Cheat Gate:\n{msg}");
            tree.push(None, iter, -500, candidate_harness.clone(), msg.clone());
            prior_harness = Some(candidate_harness);
            last_diag = Some(msg);
            continue;
        }

        // 2. Run Kani in temp workspace
        let tmp = tempfile::tempdir()?;
        copy_crate_dir(&crate_root, tmp.path())?;
        fs::write(tmp.path().join(&rel_file), &combined_src)?;
        let report = run_kani(&tmp.path().join("Cargo.toml"), harness, &[])?;
        let score = ProofSearchTree::score_kani_report(&report, true);
        println!(
            "  -> Kani {:?} | score={score} | {} checks, {} failed, {} covers satisfied",
            report.status, report.total_checks, report.failed_checks, report.satisfied_covers
        );

        if report.status == KaniStatus::Verified {
            println!("  -> Kani VERIFIED! Running live Anti-Vacuous Mutation Kill Gate...");
            let mutants = generate_mutants(&combined_src, target_fn, 3).unwrap_or_default();
            if mutants.is_empty() {
                println!("  -> No mutable sites in `{target_fn}`; proof accepted.");
                return Ok(ProveOutcome {
                    target_fn: target_fn.to_string(),
                    slice_reduction_pct: slice.reduction_percent,
                    iterations_used: iter,
                    verified: true,
                    mutants_killed: 0,
                    mutants_total: 0,
                    cost_usd: llm.spent_usd(),
                    duration_ms: started.elapsed().as_millis(),
                    harness_code: Some(candidate_harness),
                });
            }

            let mut killed = 0usize;
            let mut surviving_desc = Vec::new();
            for m in &mutants {
                fs::write(tmp.path().join(&rel_file), &m.mutated_source)?;
                let m_rep = run_kani(&tmp.path().join("Cargo.toml"), harness, &[])?;
                if m_rep.status != KaniStatus::Verified {
                    killed += 1;
                    println!("     [KILLED  ] Mutant #{}: {}", m.id, m.description);
                } else {
                    println!("     [SURVIVED] Mutant #{}: {}", m.id, m.description);
                    surviving_desc.push(m.description.clone());
                }
            }

            if killed > 0 {
                println!(
                    "  -> ACCEPTED! Mutation Kill Score: {killed}/{} ({:.1}%)",
                    mutants.len(),
                    (killed as f64 / mutants.len() as f64) * 100.0
                );
                return Ok(ProveOutcome {
                    target_fn: target_fn.to_string(),
                    slice_reduction_pct: slice.reduction_percent,
                    iterations_used: iter,
                    verified: true,
                    mutants_killed: killed,
                    mutants_total: mutants.len(),
                    cost_usd: llm.spent_usd(),
                    duration_ms: started.elapsed().as_millis(),
                    harness_code: Some(candidate_harness),
                });
            } else {
                let mut_diag = format!(
                    "ANTI-VACUOUS MUTATION GATE REJECTED YOUR PROOF! Kani passed, but 0/{} mutants were killed. Surviving mutations: {}. Your assertions or assumptions are too weak/vacuous — strengthen postcondition assertions so injected bugs FAIL verification!",
                    mutants.len(),
                    surviving_desc.join(", ")
                );
                println!("  -> {mut_diag}");
                tree.push(None, iter, -250, candidate_harness.clone(), mut_diag.clone());
                prior_harness = Some(candidate_harness);
                last_diag = Some(mut_diag);
                continue;
            }
        }

        let diag = format!(
            "{}\n{}",
            report.raw_summary,
            report.concrete_playback.unwrap_or_default()
        );
        if !report.raw_summary.is_empty() {
            println!("     diag: {}", report.raw_summary.lines().next().unwrap_or(""));
        }
        tree.push(None, iter, score, candidate_harness.clone(), diag.clone());
        if let Some(best) = tree.pop_best() {
            prior_harness = Some(best.harness_code);
            last_diag = Some(best.last_diagnostic);
        }
    }

    Ok(ProveOutcome {
        target_fn: target_fn.to_string(),
        slice_reduction_pct: slice.reduction_percent,
        iterations_used: max_iters,
        verified: false,
        mutants_killed: 0,
        mutants_total: 0,
        cost_usd: llm.spent_usd(),
        duration_ms: started.elapsed().as_millis(),
        harness_code: None,
    })
}

fn cmd_prove(
    file: &Path,
    target_fn: &str,
    manifest_path: &Path,
    harness: &str,
    max_iters: usize,
) -> Result<()> {
    let outcome = run_prove_task(file, target_fn, manifest_path, harness, max_iters)?;
    if let Some(code) = outcome.harness_code {
        println!("\nSynthesized & Verified Harness:\n```rust\n{code}\n```");
        Ok(())
    } else {
        bail!("Proof search exhausted {max_iters} iterations without full verification.")
    }
}

fn cmd_bench(
    file: &Path,
    manifest_path: &Path,
    fns: &[String],
    max_iters: usize,
) -> Result<()> {
    let mut outcomes = Vec::new();
    for f in fns {
        println!("\n============================================================");
        let harness = format!("verify_{f}");
        match run_prove_task(file, f, manifest_path, &harness, max_iters) {
            Ok(out) => outcomes.push(out),
            Err(e) => {
                println!("  [ERROR] `{f}`: {e}");
                outcomes.push(ProveOutcome {
                    target_fn: f.clone(),
                    slice_reduction_pct: 0.0,
                    iterations_used: max_iters,
                    verified: false,
                    mutants_killed: 0,
                    mutants_total: 0,
                    cost_usd: 0.0,
                    duration_ms: 0,
                    harness_code: None,
                });
            }
        }
    }

    let passed = outcomes.iter().filter(|o| o.verified).count();
    let total_cost: f64 = outcomes.iter().map(|o| o.cost_usd).sum();
    let total_ms: u128 = outcomes.iter().map(|o| o.duration_ms).sum();

    println!("\n================ KERNALITH BENCHMARK SCOREBOARD ================");
    println!("| Function | Slice Reduction | Iters | Status | Mutants Killed | Cost ($) | Time |");
    println!("|---|---:|---:|---|---:|---:|---:|");
    for o in &outcomes {
        println!(
            "| `{}` | {:.1}% | {} | {} | {}/{} | ${:.4} | {:.1}s |",
            o.target_fn,
            o.slice_reduction_pct,
            o.iterations_used,
            if o.verified { "VERIFIED" } else { "FAILED" },
            o.mutants_killed,
            o.mutants_total,
            o.cost_usd,
            o.duration_ms as f64 / 1000.0
        );
    }
    println!(
        "\nSUMMARY: {passed}/{} verified ({:.1}%) | Total Cost: ${:.4} | Total Time: {:.1}s",
        outcomes.len(),
        if outcomes.is_empty() {
            0.0
        } else {
            (passed as f64 / outcomes.len() as f64) * 100.0
        },
        total_cost,
        total_ms as f64 / 1000.0
    );
    Ok(())
}

fn cmd_verify_verus(
    file: &Path,
    target_fn: Option<&str>,
    rlimit: u32,
    skip_gate: bool,
    json_out: bool,
) -> Result<()> {
    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;

    if !skip_gate {
        let gate = audit_source(&src, &GatePolicy::default())?;
        if !gate.passed {
            for v in &gate.violations {
                eprintln!("[{}] fn `{}` -> {}", v.rule_id, v.function, v.message);
            }
            bail!("Verus Zero-Cheat AST Gate FAILED (blocked admit/assume/external_body).");
        }
    }

    let report = run_verus(file, target_fn, rlimit, None)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Verus Verification `{}` -> {} ({}ms | {} verified, {} errors, rlimit={})",
            report.file,
            if report.verified { "VERIFIED" } else { "FAILED" },
            report.duration_ms,
            report.verified_count,
            report.errors_count,
            report.rlimit
        );
        for d in &report.diagnostics {
            println!("  [{:?}] {}", d.class, d.message);
        }
        if !report.verified && report.diagnostics.is_empty() && !report.raw_summary.is_empty() {
            println!("{}", report.raw_summary);
        }
        if !report.z3_hotspots.is_empty() {
            println!("  Top Z3 Quantifier Hotspots:");
            for h in &report.z3_hotspots {
                println!("    - {} ({} instantiations)", h.quantifier, h.instantiations);
            }
        }
    }

    if !report.verified {
        std::process::exit(1);
    }
    Ok(())
}

struct VerusProveOutcome {
    task_name: String,
    iterations_used: usize,
    verified: bool,
    verified_fns: usize,
    cost_usd: f64,
    duration_ms: u128,
    verified_code: Option<String>,
}

fn run_prove_verus_task(
    file: &Path,
    max_iters: usize,
    rlimit: u32,
) -> Result<VerusProveOutcome> {
    let started = std::time::Instant::now();
    let orig_src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let task_name = file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("task.rs")
        .to_string();

    println!("Kernalith Verus CEGIS | task `{task_name}` (rlimit={rlimit})");

    // Baseline Verus check first so Iter 1 sees the exact failing proof obligation
    let baseline = run_verus(file, None, rlimit, None)?;
    if baseline.verified {
        println!(
            "  -> Already VERIFIED at baseline ({} verified, 0 errors)",
            baseline.verified_count
        );
        return Ok(VerusProveOutcome {
            task_name,
            iterations_used: 0,
            verified: true,
            verified_fns: baseline.verified_count,
            cost_usd: 0.0,
            duration_ms: started.elapsed().as_millis(),
            verified_code: Some(orig_src),
        });
    }

    let mut memory = ProofMemory::open(&std::env::current_dir()?)?;
    let mut llm = LlmClient::new(LlmConfig::default());
    let mut tree = ProofSearchTree::new(SearchConfig {
        max_iterations: max_iters,
        ..SearchConfig::default()
    });

    let mut prior_code: Option<String> = None;
    let mut last_diag: Option<String> = if baseline.raw_summary.is_empty() {
        None
    } else {
        Some(baseline.raw_summary.clone())
    };

    let tmp = tempfile::tempdir()?;
    let tmp_file = tmp.path().join(&task_name);

    for iter in 1..=max_iters {
        let tier = tree.recommended_tier();
        let mem_hits = memory.retrieve("verus", &orig_src, &task_name, 2);
        let (sys, usr) = build_verus_cegis_prompt(
            &orig_src,
            prior_code.as_deref(),
            last_diag.as_deref(),
            &mem_hits,
        );
        // Temperature annealing: deterministic on Iter 1, progressively exploratory on stalls
        let temp = match iter {
            1 => 0.15,
            2 => 0.35,
            3 => 0.55,
            _ => 0.70,
        };
        println!(
            "[Iter {iter}/{max_iters}] Querying {:?} model (temp={temp:.2}, mem_hits={}, spent ${:.4})...",
            tier,
            mem_hits.len(),
            llm.spent_usd()
        );

        let resp = llm.complete_with_temp(tier, &sys, &usr, temp)?;
        let candidate = extract_rust_code_block(&resp.content);

        // 1. Verus Zero-Cheat AST Gate (blocks admit/assume/external_body) + Spec Preservation Gate
        let gate = match audit_source(&candidate, &GatePolicy::default()) {
            Ok(g) => g,
            Err(e) => {
                let msg = format!("Rust/Verus syntax parse error: {e}");
                println!("  -> {msg}");
                tree.push(None, iter, -500, candidate.clone(), msg.clone());
                prior_code = Some(candidate);
                last_diag = Some(msg);
                continue;
            }
        };
        let spec_viols = audit_verus_spec_preservation(&orig_src, &candidate)?;
        if !gate.passed || !spec_viols.is_empty() {
            let mut msg = String::new();
            for v in gate.violations.into_iter().chain(spec_viols) {
                msg.push_str(&format!("[{}] {}\n", v.rule_id, v.message));
            }
            println!("  -> Rejected by Verus Zero-Cheat / Spec-Preservation Gate:\n{msg}");
            tree.push(None, iter, -500, candidate.clone(), msg.clone());
            prior_code = Some(candidate);
            last_diag = Some(msg);
            continue;
        }

        // 2. Live Verus + Z3 verification
        fs::write(&tmp_file, &candidate)?;
        let report = run_verus(&tmp_file, None, rlimit, None)?;
        let score = ProofSearchTree::score_verus_report(&report, true);
        println!(
            "  -> Verus {} | score={score} | {} verified, {} errors ({}ms)",
            if report.verified { "VERIFIED" } else { "FAILED" },
            report.verified_count,
            report.errors_count,
            report.duration_ms
        );

        if report.verified {
            println!("  -> ACCEPTED! 100% Machine-Checked by Verus + Z3 (Zero Cheats, Specs Intact).");
            let _ = memory.record(VerifiedTrajectory {
                backend: "verus".to_string(),
                task_name: task_name.clone(),
                spec_summary: orig_src.clone(),
                verified_code: candidate.clone(),
                iterations_used: iter,
                cost_usd: llm.spent_usd(),
            });
            return Ok(VerusProveOutcome {
                task_name,
                iterations_used: iter,
                verified: true,
                verified_fns: report.verified_count,
                cost_usd: llm.spent_usd(),
                duration_ms: started.elapsed().as_millis(),
                verified_code: Some(candidate),
            });
        }

        if !report.raw_summary.is_empty() {
            println!(
                "     diag: {}",
                report.raw_summary.lines().next().unwrap_or("")
            );
        }
        tree.push(None, iter, score, candidate.clone(), report.raw_summary.clone());
        if let Some(best) = tree.pop_best() {
            prior_code = Some(best.harness_code);
            last_diag = Some(best.last_diagnostic);
        }
    }

    Ok(VerusProveOutcome {
        task_name,
        iterations_used: max_iters,
        verified: false,
        verified_fns: 0,
        cost_usd: llm.spent_usd(),
        duration_ms: started.elapsed().as_millis(),
        verified_code: None,
    })
}

fn cmd_prove_verus(
    file: &Path,
    max_iters: usize,
    rlimit: u32,
    out: Option<&Path>,
) -> Result<()> {
    let outcome = run_prove_verus_task(file, max_iters, rlimit)?;
    if let Some(code) = outcome.verified_code {
        if let Some(out_path) = out {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(out_path, &code)?;
            println!("Wrote verified Verus proof to {}", out_path.display());
        }
        println!("\nVerified Verus Proof:\n```rust\n{code}\n```");
        Ok(())
    } else {
        bail!("Verus CEGIS exhausted {max_iters} iterations without verification.")
    }
}

fn cmd_bench_verus(
    files: &[PathBuf],
    max_iters: usize,
    rlimit: u32,
    save_dir: Option<&Path>,
    report_out: Option<&Path>,
) -> Result<()> {
    if let Some(dir) = save_dir {
        fs::create_dir_all(dir)?;
    }

    let mut outcomes = Vec::new();
    for f in files {
        println!("\n============================================================");
        match run_prove_verus_task(f, max_iters, rlimit) {
            Ok(out) => {
                if let (Some(dir), Some(code)) = (save_dir, &out.verified_code) {
                    let _ = fs::write(dir.join(&out.task_name), code);
                }
                outcomes.push(out);
            }
            Err(e) => {
                println!("  [ERROR] {}: {e}", f.display());
                outcomes.push(VerusProveOutcome {
                    task_name: f.display().to_string(),
                    iterations_used: max_iters,
                    verified: false,
                    verified_fns: 0,
                    cost_usd: 0.0,
                    duration_ms: 0,
                    verified_code: None,
                });
            }
        }
    }

    let passed = outcomes.iter().filter(|o| o.verified).count();
    let total_cost: f64 = outcomes.iter().map(|o| o.cost_usd).sum();
    let total_ms: u128 = outcomes.iter().map(|o| o.duration_ms).sum();
    let pct = if outcomes.is_empty() {
        0.0
    } else {
        (passed as f64 / outcomes.len() as f64) * 100.0
    };

    let mut md = String::new();
    md.push_str("# Kernalith VeruSAGE-Bench Reproducible Scoreboard\n\n");
    md.push_str("| VeruSAGE-Bench Task | Iters | Status | Verified Fns | Cost ($) | Time |\n");
    md.push_str("|---|---:|---|---:|---:|---:|\n");
    for o in &outcomes {
        md.push_str(&format!(
            "| `{}` | {} | {} | {} | ${:.4} | {:.1}s |\n",
            o.task_name,
            o.iterations_used,
            if o.verified { "VERIFIED" } else { "FAILED" },
            o.verified_fns,
            o.cost_usd,
            o.duration_ms as f64 / 1000.0
        ));
    }
    md.push_str(&format!(
        "\n**SUMMARY:** {passed}/{} verified ({pct:.1}%) | **Total Cost:** ${total_cost:.4} | **Total Time:** {:.1}s\n",
        outcomes.len(),
        total_ms as f64 / 1000.0
    ));

    println!("\n{md}");
    if let Some(rp) = report_out {
        if let Some(parent) = rp.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(rp, &md)?;
        println!("Saved benchmark report to {}", rp.display());
    }
    Ok(())
}

fn sha256_hex(data: &str) -> String {
    let mut h = Sha256::new();
    h.update(data.as_bytes());
    format!("{:x}", h.finalize())
}

fn cmd_certify(
    file: &Path,
    manifest_path: Option<&Path>,
    harness: Option<&str>,
    target_fn: Option<&str>,
    out_path: &Path,
    json_out: bool,
) -> Result<()> {
    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let source_sha256 = sha256_hex(&src);

    let gate = audit_source(&src, &GatePolicy::default())?;
    let is_kani = manifest_path.is_some() && harness.is_some();

    let cert = if is_kani {
        let manifest = manifest_path.unwrap();
        let harness_name = harness.unwrap();
        let kani = run_kani(manifest, harness_name, &[])?;
        let mut killed = 0usize;
        let mut total_muts = 0usize;

        if kani.status == KaniStatus::Verified {
            if let Some(tfn) = target_fn {
                let mutants = generate_mutants(&src, tfn, 4)?;
                total_muts = mutants.len();
                let crate_root = manifest.parent().unwrap().canonicalize()?;
                let rel_file = file.canonicalize()?.strip_prefix(&crate_root)?.to_path_buf();
                let tmp = tempfile::tempdir()?;
                copy_crate_dir(&crate_root, tmp.path())?;
                for m in &mutants {
                    fs::write(tmp.path().join(&rel_file), &m.mutated_source)?;
                    let mr = run_kani(&tmp.path().join("Cargo.toml"), harness_name, &[])?;
                    if mr.status != KaniStatus::Verified {
                        killed += 1;
                    }
                }
            }
        }

        let harness_gate_passed = !gate.violations.iter().any(|v| {
            v.severity == kernalith_ast::Severity::Error
                && (v.function == harness_name || v.function == target_fn.unwrap_or(""))
        });
        let certified = harness_gate_passed
            && kani.status == KaniStatus::Verified
            && (total_muts == 0 || killed > 0);
        serde_json::json!({
            "schema": "kernalith.proof-certificate.v1",
            "kernalith_version": env!("CARGO_PKG_VERSION"),
            "backend": "kani",
            "file": file.display().to_string(),
            "source_sha256": source_sha256,
            "harness": harness_name,
            "target_fn": target_fn,
            "ast_gate_passed": harness_gate_passed,
            "file_ast_gate_passed": gate.passed,
            "ast_gate_violations": gate.violations.len(),
            "kani_status": kani.status,
            "checks_total": kani.total_checks,
            "checks_failed": kani.failed_checks,
            "covers_satisfied": kani.satisfied_covers,
            "mutants_killed": killed,
            "mutants_total": total_muts,
            "certified": certified,
        })
    } else {
        if !gate.passed {
            bail!("Cannot certify Verus file: Zero-Cheat AST Gate FAILED.");
        }
        let verus = run_verus(file, target_fn, 20, None)?;
        serde_json::json!({
            "schema": "kernalith.proof-certificate.v1",
            "kernalith_version": env!("CARGO_PKG_VERSION"),
            "backend": "verus",
            "file": file.display().to_string(),
            "source_sha256": source_sha256,
            "ast_gate_passed": gate.passed,
            "verus_verified": verus.verified,
            "verified_functions": verus.verified_count,
            "errors": verus.errors_count,
            "rlimit": verus.rlimit,
            "duration_ms": verus.duration_ms,
            "certified": verus.verified && gate.passed,
        })
    };

    let cert_str = serde_json::to_string_pretty(&cert)?;
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, &cert_str)?;

    if json_out {
        println!("{cert_str}");
    } else {
        let ok = cert["certified"].as_bool().unwrap_or(false);
        println!(
            "Kernalith Proof-Carrying Certificate -> {} ({})",
            if ok { "CERTIFIED" } else { "REJECTED" },
            out_path.display()
        );
        println!("  source_sha256: {}", source_sha256);
    }

    if !cert["certified"].as_bool().unwrap_or(false) {
        std::process::exit(1);
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor => cmd_doctor(cli.json),
        Commands::Slice { file, target_fn } => cmd_slice(&file, &target_fn, cli.json),
        Commands::Gate {
            file,
            forbid_unsafe_in_proofs,
        } => cmd_gate(&file, forbid_unsafe_in_proofs, cli.json),
        Commands::Mutate {
            file,
            target_fn,
            max_mutants,
            manifest_path,
            harness,
        } => cmd_mutate(
            &file,
            &target_fn,
            max_mutants,
            manifest_path.as_deref(),
            harness.as_deref(),
            cli.json,
        ),
        Commands::Verify {
            manifest_path,
            harness,
            no_cache,
            skip_prefilter,
        } => cmd_verify(&manifest_path, &harness, no_cache, skip_prefilter, cli.json),
        Commands::VerifyVerus {
            file,
            target_fn,
            rlimit,
            skip_gate,
        } => cmd_verify_verus(&file, target_fn.as_deref(), rlimit, skip_gate, cli.json),
        Commands::Prove {
            file,
            target_fn,
            manifest_path,
            harness,
            max_iters,
        } => cmd_prove(&file, &target_fn, &manifest_path, &harness, max_iters),
        Commands::Bench {
            file,
            manifest_path,
            fns,
            max_iters,
        } => cmd_bench(&file, &manifest_path, &fns, max_iters),
        Commands::ProveVerus {
            file,
            max_iters,
            rlimit,
            out,
        } => cmd_prove_verus(&file, max_iters, rlimit, out.as_deref()),
        Commands::BenchVerus {
            files,
            max_iters,
            rlimit,
            save_dir,
            report_out,
        } => cmd_bench_verus(
            &files,
            max_iters,
            rlimit,
            save_dir.as_deref(),
            report_out.as_deref(),
        ),
        Commands::Certify {
            file,
            manifest_path,
            harness,
            target_fn,
            out,
        } => cmd_certify(
            &file,
            manifest_path.as_deref(),
            harness.as_deref(),
            target_fn.as_deref(),
            &out,
            cli.json,
        ),
        Commands::Mcp => mcp::run_mcp_stdio_server(),
    }
}
