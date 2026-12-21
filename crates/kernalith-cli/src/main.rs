mod cert;
mod mcp;

use anyhow::{bail, Context, Result};
use cert::{
    default_signing_key_path, sha256_hex, sign_certificate, sign_dsse_in_toto, verify_certificate,
};
use clap::{Parser, Subcommand};
use kernalith_ast::{
    audit_source, audit_spec_preservation, audit_verifast_dir, audit_verus_candidate_delta,
    audit_verus_spec_preservation, build_repo_map, slice_function, slice_workspace_function,
    GatePolicy, VerifastPinManifest,
};
use kernalith_mutate::{generate_mutants, generate_verus_exec_mutants};
use kernalith_search::{
    build_cegis_prompt, build_verus_cegis_prompt, compute_spec_fingerprint,
    crossover_verus_candidates, diagnose_esbmc_repair_hints, diagnose_flux_repair_hints,
    diagnose_kani_repair_hints, diagnose_kmir_repair_hints, diagnose_verifast_repair_hints,
    diagnose_verus_repair_hints, run_tier0_verus_parallel, LlmClient, LlmConfig, ProofMemory,
    ProofSearchTree, ProofTactic, SearchConfig, VerifiedTrajectory, VstdIndex,
};
use kernalith_verifier::{
    cache::CachedOutcome, probe_ecosystem, run_aeneas_charon, run_creusot, run_esbmc, run_flux,
    run_hax, run_kani, run_kani_verify_std, run_kmir, run_miri_prefilter, run_rapx,
    run_refinement_checker, run_rust_security_audit, run_verifast, run_verus, run_verus_with_opts,
    KaniStatus, ProofCache,
};
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "kernalith",
    version,
    about = "Kernalith V3.0: Multi-Backend Formal Verification Engine, Security Audit & Cryptographic Proof Gate for Rust"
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
    /// Check local verification toolchain (rustc, kani, verus, z3, miri, verifast, flux, ollama, vstd index)
    Doctor,

    /// Extract Minimal Proof Slice for a Rust/Verus file OR across a multi-file Cargo workspace
    Slice {
        /// Path to the Rust/Verus source file (omit if using --workspace-manifest)
        file: Option<PathBuf>,
        /// Target function or method name (e.g. `push` or `RingBuffer::push`)
        #[arg(long = "fn")]
        target_fn: String,
        /// Optional Cargo.toml for multi-file workspace slicing
        #[arg(long)]
        workspace_manifest: Option<PathBuf>,
    },

    /// Run Kernalith's Adversarial CFG + `verus_syn` + VeriFast Zero-Cheat Gate on a file or VeriFast directory
    Gate {
        /// Path to the Rust/Verus/VeriFast source file or VeriFast `verified/` proof directory
        file: PathBuf,
        /// Forbid `unsafe` blocks inside proof harnesses
        #[arg(long)]
        forbid_unsafe_in_proofs: bool,
        /// Enforce strict `verify-rust-std` maintainer rubric (KRN-014 cfg body swaps, KRN-015 orphaned contracts as Error, KRN-016 trivial contracts)
        #[arg(long)]
        strict_std: bool,
        /// Optional JSON pin manifest to verify trusted file SHA-256 hashes & keyword counts (directory mode)
        #[arg(long)]
        pin_manifest: Option<PathBuf>,
        /// Write a JSON pin manifest for a passing VeriFast proof directory (directory mode)
        #[arg(long)]
        write_pin_manifest: Option<PathBuf>,
    },

    /// Run AST mutation generation & parallel Anti-Vacuous Mutation Kill Audit (Kani or Verus)
    Mutate {
        /// Path to the Rust/Verus source file containing the target function
        file: PathBuf,
        /// Target function name to mutate
        #[arg(long = "fn")]
        target_fn: String,
        /// Maximum number of AST mutants to generate/test
        #[arg(long, default_value_t = 4)]
        max_mutants: usize,
        /// Path to Cargo.toml to execute live parallel Kani mutation kill testing
        #[arg(long)]
        manifest_path: Option<PathBuf>,
        /// Kani proof harness name to test against the injected bugs
        #[arg(long)]
        harness: Option<String>,
        /// Run Verus `exec fn` Anti-Vacuous Mutation Kill testing instead of Kani
        #[arg(long)]
        verus: bool,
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

    /// Run `verus_syn` Zero-Cheat Gate + Verus SMT verification (`--output-json --profile`)
    VerifyVerus {
        /// Path to the Verus Rust source file
        file: PathBuf,
        /// Optional specific function name to verify
        #[arg(long = "fn")]
        target_fn: Option<String>,
        /// Z3 resource limit (default 20)
        #[arg(long, default_value_t = 20)]
        rlimit: u32,
        /// Collect full Z3 quantifier instantiation profile on the root module (`--profile-all --verify-root`)
        #[arg(long)]
        profile_all: bool,
        /// Skip AST Gate (not recommended)
        #[arg(long)]
        skip_gate: bool,
    },

    /// Run `kani verify-std` directly against `verify-rust-std/library` with full contract flags
    VerifyStd {
        /// Path to `verify-rust-std/library` directory
        #[arg(long)]
        std_path: PathBuf,
        /// Harness filter name
        #[arg(long)]
        harness: String,
        /// Enable Kani `-Z uninit-checks` (matches `verify-rust-std` #775)
        #[arg(long)]
        uninit_checks: bool,
        /// Enable Kani `-Z valid-value-checks` (matches `verify-rust-std` #777)
        #[arg(long)]
        valid_value_checks: bool,
    },

    /// Run ESBMC v8.8+ directly on a Kani-generated CBMC GOTO binary (matches `verify-rust-std/scripts/run-esbmc.sh`)
    VerifyEsbmc {
        /// Path to Kani-generated `.out` CBMC GOTO binary
        #[arg(long)]
        binary: PathBuf,
        /// Mangled or unmangled function entrypoint symbol (`--function`)
        #[arg(long)]
        function: String,
    },

    /// Run KMIR symbolic Rust MIR verification script (native or Docker `runtimeverificationinc/kmir`)
    VerifyKmir {
        /// Path to KMIR proof runner script (e.g. `kmir-proofs/0011-floats-ints/run-proofs.sh`)
        #[arg(long)]
        script: PathBuf,
        /// Run negative KMIR test suite (`--negative`)
        #[arg(long)]
        negative: bool,
    },

    /// Run Charon + Aeneas extraction to Lean 4, Coq, F*, or HOL4
    VerifyAeneas {
        /// Path to Cargo.toml
        #[arg(long)]
        manifest_path: PathBuf,
        /// Target theorem prover backend (`lean`, `coq`, `fstar`, `hol4`)
        #[arg(long, default_value = "lean")]
        backend: String,
    },

    /// Run Hax (`cargo hax into <backend>`) extraction to Lean, F*, Coq, or ProVerif
    VerifyHax {
        /// Path to Cargo.toml
        #[arg(long)]
        manifest_path: PathBuf,
        /// Target extraction backend (`lean`, `fstar`, `coq`, `proverif`)
        #[arg(long, default_value = "lean")]
        backend: String,
    },

    /// List verified GitHub Rust formal-verification ecosystem repos and live local installation status
    Ecosystem {
        /// Optional category filter (`verify-rust-std-ci`, `deductive-verifiers`, `mir-extractors`, `ub-and-static-analysis`, `proof-synthesis`, `testing-and-supply-chain`)
        #[arg(long)]
        category: Option<String>,
    },

    /// Run VeriFast for Rust (approved `verify-rust-std` separation-logic verifier)
    VerifyVerifast {
        /// Path to target `.rs` file
        file: PathBuf,
    },

    /// Run Flux refinement-type verifier (`cargo flux`, approved `verify-rust-std` backend)
    VerifyFlux {
        /// Path to Cargo.toml
        #[arg(long)]
        manifest_path: PathBuf,
    },

    /// Run VeriFast MIR `refinement-checker` to prove verified Rust code refines original semantics
    RefinementCheck {
        /// Original Rust source file
        #[arg(long)]
        original: PathBuf,
        /// Verified Rust source file
        #[arg(long)]
        verified: PathBuf,
    },

    /// Run Creusot deductive Rust verifier (`cargo creusot`)
    VerifyCreusot {
        /// Path to Cargo.toml
        #[arg(long)]
        manifest_path: PathBuf,
    },

    /// Run Artisan-Lab RAPx MIR unsafe/UAF/leak static analyzer (`cargo rapx`)
    VerifyRapx {
        /// Path to Cargo.toml
        #[arg(long)]
        manifest_path: PathBuf,
    },

    /// Build an Aider-inspired PageRank architectural symbol map of a Rust workspace
    RepoMap {
        /// Directory containing Rust sources (defaults to `.`)
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Maximum number of top-ranked files to include
        #[arg(long, default_value_t = 20)]
        max_files: usize,
        /// Maximum characters in compact text output
        #[arg(long, default_value_t = 12000)]
        max_chars: usize,
    },

    /// Translate raw Verus, VeriFast, Kani, ESBMC, KMIR, or Flux errors into concrete repair hints
    Diagnose {
        /// Target verifier backend (`verus`, `verifast`, `kani`, `esbmc`, `kmir`, or `flux`)
        #[arg(long, default_value = "verus")]
        backend: String,
        /// Raw diagnostic text from the verifier
        #[arg(long)]
        diagnostic: String,
    },

    /// Run Rust supply-chain & static analysis security audit (clippy, cargo-audit, cargo-deny, unsafe count)
    SecurityAudit {
        /// Path to Cargo.toml
        #[arg(long, default_value = "Cargo.toml")]
        manifest_path: PathBuf,
    },

    /// Build or query the zero-leakage official Verus `vstd` BM25 Lemma Index
    IndexVstd {
        /// Path to Verus `source/vstd` directory (defaults to `data/verus-vstd/source/vstd`)
        #[arg(long)]
        vstd_dir: Option<PathBuf>,
        /// Optional search query to test top-k BM25 lemma retrieval
        #[arg(long)]
        query: Option<String>,
        /// Number of results to display
        #[arg(long, default_value_t = 5)]
        top_k: usize,
    },

    /// Run closed-loop Persistent Best-First CEGIS Proof Search for Kani (Slice -> LLM -> Gate -> Kani -> Mutate)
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

    /// Run a multi-function autonomous Kani benchmark scoreboard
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

    /// Run Tier-0 Parallel Auto-Prover + Persistent Best-First Verus CEGIS + Proof Crossover
    ProveVerus {
        /// Path to the unverified Verus `.rs` task file
        file: PathBuf,
        /// Max LLM CEGIS synthesis iterations (after 0-token Tier-0)
        #[arg(long, default_value_t = 5)]
        max_iters: usize,
        /// Z3 resource limit
        #[arg(long, default_value_t = 20)]
        rlimit: u32,
        /// Strict cold-start mode: disable trajectory memory retrieval for clean benchmarks
        #[arg(long)]
        no_memory: bool,
        /// Optional output path to write the verified Verus `.rs` file
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Run a clean, zero-leakage multi-task VeruSAGE-Bench scoreboard
    BenchVerus {
        /// Comma-separated list of Verus `.rs` task files (or directories) to solve
        #[arg(long, value_delimiter = ',')]
        files: Vec<PathBuf>,
        /// Max LLM CEGIS iterations per task (0 = Tier-0 deterministic auto-prover only!)
        #[arg(long, default_value_t = 4)]
        max_iters: usize,
        /// Z3 resource limit
        #[arg(long, default_value_t = 20)]
        rlimit: u32,
        /// Strict cold-start mode: disable trajectory memory for zero-leakage evaluation
        #[arg(long)]
        no_memory: bool,
        /// Optional directory to save verified `.rs` proof files
        #[arg(long)]
        save_dir: Option<PathBuf>,
        /// Optional path to write the Markdown benchmark report
        #[arg(long)]
        report_out: Option<PathBuf>,
    },

    /// Emit an Ed25519 cryptographically signed Proof-Carrying Certificate (`kernalith.proof-certificate.v2`)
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
        /// Target function name for Anti-Vacuous Mutation Kill audit
        #[arg(long = "fn")]
        target_fn: Option<String>,
        /// Optional Ed25519 signing key path (defaults to `.kernalith/signing.key`)
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Emit standard in-toto v1 Statement wrapped in a DSSE Envelope instead of v2 schema
        #[arg(long)]
        dsse: bool,
        /// Output JSON certificate path
        #[arg(long, default_value = ".kernalith/certificate.json")]
        out: PathBuf,
    },

    /// Cryptographically verify an Ed25519-signed Kernalith v2 Certificate or in-toto v1 DSSE Envelope
    VerifyCert {
        /// Path to the `.cert.json` or `.intoto.jsonl` certificate
        #[arg(long)]
        cert: PathBuf,
        /// Optional source `.rs` file to verify live SHA-256 hash binding
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional expected signer Ed25519 public key hex
        #[arg(long)]
        pubkey: Option<String>,
    },

    /// Start Kernalith's JSON-RPC 2.0 MCP Proof Gate stdio server (17 tools)
    Mcp,
}

fn path_with_cargo() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let extra = format!("{home}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin");
    let current = std::env::var("PATH").unwrap_or_default();
    format!("{extra}:{current}")
}

fn check_binary_on_path(bin: &str) -> (bool, String) {
    let path_var = path_with_cargo();
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return (true, candidate.display().to_string());
        }
    }
    (false, "not installed".to_string())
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

fn resolve_crate_root(manifest_path: &Path) -> Result<PathBuf> {
    let manifest_parent = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    manifest_parent
        .canonicalize()
        .with_context(|| format!("Failed to resolve crate root for {}", manifest_path.display()))
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Builds a deterministic cache corpus from `Cargo.toml`, `Cargo.lock` (if present),
/// and all sorted `.rs` files under `src/` and `tests/`.
fn compute_kani_cache_corpus(crate_root: &Path) -> Result<String> {
    let mut corpus = String::new();
    for meta_file in ["Cargo.toml", "Cargo.lock"] {
        let p = crate_root.join(meta_file);
        if p.is_file() {
            corpus.push_str(meta_file);
            corpus.push('\0');
            corpus.push_str(&fs::read_to_string(&p)?);
            corpus.push('\0');
        }
    }
    let mut rs_paths = Vec::new();
    for subdir in ["src", "tests"] {
        let dir = crate_root.join(subdir);
        if dir.is_dir() {
            for entry in walkdir::WalkDir::new(&dir).into_iter().filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("rs") {
                    rs_paths.push(p.to_path_buf());
                }
            }
        }
    }
    rs_paths.sort();
    for p in rs_paths {
        let rel = p.strip_prefix(crate_root).unwrap_or(&p);
        corpus.push_str(&rel.to_string_lossy());
        corpus.push('\0');
        corpus.push_str(&fs::read_to_string(&p)?);
        corpus.push('\0');
    }
    Ok(corpus)
}

fn current_git_commit() -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

fn cmd_doctor(json_out: bool) -> Result<()> {
    let vstd_idx = VstdIndex::load_or_build(&std::env::current_dir()?);
    let (vstd_cnt, vf_cnt) = vstd_idx.count_by_backend();
    let checks = vec![
        ("rustc", check_tool("rustc", &["--version"])),
        ("cargo", check_tool("cargo", &["--version"])),
        ("kani", check_tool("cargo", &["kani", "--version"])),
        ("verus", check_tool("verus", &["--version"])),
        ("z3", check_tool("z3", &["--version"])),
        ("cvc5", check_tool("cvc5", &["--version"])),
        ("miri", check_tool("cargo", &["+nightly", "miri", "--version"])),
        ("verifast", check_tool("verifast", &["-help"])),
        ("ref-chk", check_binary_on_path("refinement-checker")),
        ("esbmc", check_tool("esbmc", &["--version"])),
        ("kmir", check_tool("kmir", &["--version"])),
        ("flux", check_tool("cargo", &["flux", "--version"])),
        ("creusot", check_tool("cargo", &["creusot", "--version"])),
        ("rapx", check_tool("cargo", &["rapx", "--version"])),
        ("charon", check_tool("charon", &["--version"])),
        ("aeneas", check_tool("aeneas", &["--version"])),
        ("hax", check_tool("cargo", &["hax", "--version"])),
        ("audit", check_tool("cargo", &["audit", "--version"])),
        ("deny", check_tool("cargo", &["deny", "--version"])),
        ("careful", check_tool("cargo", &["careful", "--version"])),
        ("geiger", check_tool("cargo", &["geiger", "--version"])),
        ("vet", check_tool("cargo", &["vet", "--version"])),
        ("mutants", check_tool("cargo", &["mutants", "--version"])),
        ("ollama", check_tool("ollama", &["--version"])),
        (
            "lemma-idx",
            (
                !vstd_idx.is_empty(),
                format!("{vstd_cnt} Verus vstd + {vf_cnt} VeriFast .rsspec lemmas indexed"),
            ),
        ),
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

    println!("Kernalith V3.0 Environment Doctor (Multi-Backend / Supply-Chain / Local-First)\n");
    for (name, (ok, info)) in checks {
        let icon = if ok { "[OK]  " } else { "[MISS]" };
        println!("  {icon} {name:<9} -> {info}");
    }
    Ok(())
}

fn cmd_slice(
    file: Option<&Path>,
    target_fn: &str,
    workspace_manifest: Option<&Path>,
    json_out: bool,
) -> Result<()> {
    let report = if let Some(manifest) = workspace_manifest {
        slice_workspace_function(manifest, target_fn)?
    } else {
        let f = file.context("Provide a source <FILE> or `--workspace-manifest <Cargo.toml>`")?;
        let src = fs::read_to_string(f)
            .with_context(|| format!("Failed to read {}", f.display()))?;
        slice_function(&src, target_fn)?
    };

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

fn cmd_gate(
    file: &Path,
    forbid_unsafe: bool,
    strict_std: bool,
    pin_manifest: Option<&Path>,
    write_pin_manifest: Option<&Path>,
    json_out: bool,
) -> Result<()> {
    if file.is_dir() {
        let loaded_pin = match pin_manifest {
            Some(p) => {
                let raw = fs::read_to_string(p)
                    .with_context(|| format!("Failed to read pin manifest {}", p.display()))?;
                let parsed: VerifastPinManifest = serde_json::from_str(&raw)
                    .with_context(|| format!("Invalid JSON in pin manifest {}", p.display()))?;
                Some(parsed)
            }
            None => None,
        };
        let report = audit_verifast_dir(file, loaded_pin.as_ref())?;

        if let Some(out_path) = write_pin_manifest {
            if report.passed {
                let pin = VerifastPinManifest {
                    pinned_file_sha256: report.trusted_file_sha256.clone(),
                    word_counts: report.word_counts.clone(),
                    line_sha256: report.line_sha256.clone(),
                };
                ensure_parent_dir(out_path)?;
                fs::write(out_path, serde_json::to_string_pretty(&pin)?)?;
            }
        }

        if json_out {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            let badge = if report.passed { "PASS" } else { "FAIL" };
            println!(
                "Kernalith VeriFast Proof Directory Gate: [{badge}] ({} .rs file(s), {} trusted spec(s))",
                report.rs_files_audited,
                report.trusted_file_sha256.len()
            );
            for (word, count) in &report.word_counts {
                if *count > 0 {
                    println!("  word `{word}`: {count}");
                }
            }
            for v in &report.violations {
                println!("  [{}] `{}` -> {}", v.rule_id, v.function, v.message);
            }
        }

        if !report.passed {
            std::process::exit(2);
        }
        return Ok(());
    }

    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let policy = GatePolicy {
        forbid_unsafe_in_proofs: forbid_unsafe,
        strict_verify_std_contracts: strict_std,
        ..GatePolicy::default()
    };
    let report = audit_source(&src, &policy)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let badge = if report.passed { "PASS" } else { "FAIL" };
        println!(
            "Kernalith Adversarial AST/CFG Gate: [{badge}] ({} proof harness(es)/block(s) audited)",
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
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        if file_type.is_dir() {
            copy_crate_dir(&src_path, &dst_path)?;
        } else if file_type.is_file() {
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
    verus_mode: bool,
    json_out: bool,
) -> Result<()> {
    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;

    if verus_mode {
        let mutants = generate_verus_exec_mutants(&src, target_fn, max_mutants)?;
        let tmp = tempfile::tempdir()?;
        let results: Vec<serde_json::Value> = mutants
            .par_iter()
            .map(|m| {
                let p = tmp.path().join(format!("verus_mut_{}.rs", m.id));
                let _ = fs::write(&p, &m.mutated_source);
                let rep = run_verus(&p, None, 15, None);
                let (killed, duration_ms, status_str, err_msg) = match rep {
                    Ok(r) => (
                        !r.verified,
                        r.duration_ms,
                        if r.verified { "SURVIVED" } else { "KILLED" },
                        None,
                    ),
                    Err(e) => (false, 0, "EXEC_ERROR", Some(e.to_string())),
                };
                serde_json::json!({
                    "mutant_id": m.id,
                    "category": m.category,
                    "mutation": m.description,
                    "killed": killed,
                    "verus_status": status_str,
                    "duration_ms": duration_ms,
                    "error": err_msg,
                })
            })
            .collect();

        let killed = results.iter().filter(|r| r["killed"].as_bool().unwrap_or(false)).count();
        let survived = results.len().saturating_sub(killed);
        let kill_rate = if results.is_empty() {
            0.0
        } else {
            (killed as f64 / results.len() as f64) * 100.0
        };
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "backend": "verus",
                    "target_fn": target_fn,
                    "mutants_tested": results.len(),
                    "killed": killed,
                    "survived": survived,
                    "kill_rate_percent": kill_rate,
                    "anti_vacuous_passed": killed > 0 && survived == 0,
                    "results": results,
                }))?
            );
        } else {
            println!("Kernalith Verus Anti-Vacuous Mutation Kill Test (parallel) | fn `{target_fn}`");
            for r in &results {
                let tag = if r["killed"].as_bool().unwrap_or(false) { "KILLED  " } else { "SURVIVED" };
                println!(
                    "  [{tag}] Mutant #{} [{}]: {} ({}ms)",
                    r["mutant_id"],
                    r["category"].as_str().unwrap_or(""),
                    r["mutation"].as_str().unwrap_or(""),
                    r["duration_ms"]
                );
            }
            println!("\nVerus Mutation Kill Score: {killed}/{} ({kill_rate:.1}%)", results.len());
        }
        if killed == 0 && !results.is_empty() {
            std::process::exit(3);
        }
        return Ok(());
    }

    let mutants = generate_mutants(&src, target_fn, max_mutants)?;

    let (Some(manifest), Some(harness_name)) = (manifest_path, harness) else {
        if json_out {
            println!("{}", serde_json::to_string_pretty(&mutants)?);
        } else {
            println!(
                "Generated {} AST mutant(s) for `{}`:",
                mutants.len(),
                target_fn
            );
            for m in &mutants {
                println!("  [Mutant #{} | {}] {}", m.id, m.category, m.description);
            }
            println!("\nPass `--manifest-path` and `--harness` (or `--verus`) to execute live Anti-Vacuous Mutation Kill testing.");
        }
        return Ok(());
    };

    let crate_root = resolve_crate_root(manifest)?;
    let rel_file = file
        .canonicalize()?
        .strip_prefix(&crate_root)
        .context("Source file must live inside the crate root of --manifest-path")?
        .to_path_buf();

    // Execute mutants in parallel across isolated sandboxes via Rayon!
    let results: Vec<serde_json::Value> = mutants
        .par_iter()
        .map(|m| {
            let tmp = match tempfile::tempdir() {
                Ok(t) => t,
                Err(e) => {
                    return serde_json::json!({
                        "mutant_id": m.id,
                        "category": m.category,
                        "mutation": m.description,
                        "killed": false,
                        "error": e.to_string(),
                    });
                }
            };
            if copy_crate_dir(&crate_root, tmp.path()).is_err() {
                return serde_json::json!({
                    "mutant_id": m.id,
                    "category": m.category,
                    "mutation": m.description,
                    "killed": false,
                });
            }
            let _ = fs::write(tmp.path().join(&rel_file), &m.mutated_source);
            let report = run_kani(&tmp.path().join("Cargo.toml"), harness_name, &[]);
            match report {
                Ok(rep) => {
                    let is_killed = rep.status != KaniStatus::Verified;
                    serde_json::json!({
                        "mutant_id": m.id,
                        "category": m.category,
                        "mutation": m.description,
                        "killed": is_killed,
                        "kani_status": rep.status,
                        "duration_ms": rep.duration_ms,
                    })
                }
                Err(e) => serde_json::json!({
                    "mutant_id": m.id,
                    "category": m.category,
                    "mutation": m.description,
                    "killed": false,
                    "kani_status": "ExecError",
                    "error": e.to_string(),
                    "duration_ms": 0,
                }),
            }
        })
        .collect();

    let killed = results.iter().filter(|r| r["killed"].as_bool().unwrap_or(false)).count();
    let survived = results.len().saturating_sub(killed);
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
            "Kernalith Anti-Vacuous Mutation Kill Test (parallel) | harness `{harness_name}` -> fn `{target_fn}`"
        );
        for r in &results {
            let tag = if r["killed"].as_bool().unwrap_or(false) {
                "KILLED  "
            } else {
                "SURVIVED"
            };
            println!(
                "  [{tag}] Mutant #{} [{}]: {} ({}ms)",
                r["mutant_id"],
                r["category"].as_str().unwrap_or(""),
                r["mutation"].as_str().unwrap_or(""),
                r["duration_ms"]
            );
        }
        println!(
            "\nMutation Kill Score: {killed}/{} ({kill_rate:.1}%) -> {}",
            mutants.len(),
            if gate_passed {
                "GENUINE NON-VACUOUS PROOF"
            } else if mutants.is_empty() {
                "NO MUTANTS GENERATED"
            } else if killed == 0 {
                "VACUOUS AI-SLOP DETECTED (0 MUTANTS KILLED!)"
            } else {
                "WEAK PROOF (SOME MUTANTS SURVIVED)"
            }
        );
    }

    if killed == 0 && !mutants.is_empty() {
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
    let crate_root = resolve_crate_root(manifest_path)?;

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

    let corpus = compute_kani_cache_corpus(&crate_root)?;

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

fn cmd_verify_std(
    std_path: &Path,
    harness: &str,
    uninit_checks: bool,
    valid_value_checks: bool,
    json_out: bool,
) -> Result<()> {
    let mut extra = Vec::new();
    if uninit_checks {
        extra.extend(["-Z", "uninit-checks"]);
    }
    if valid_value_checks {
        extra.extend(["-Z", "valid-value-checks"]);
    }
    let report = run_kani_verify_std(std_path, harness, &extra)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Kani verify-std `{}` -> {:?} ({}ms | {} checks, {} failed, {} covers)",
            report.harness,
            report.status,
            report.duration_ms,
            report.total_checks,
            report.failed_checks,
            report.satisfied_covers
        );
        if !report.raw_summary.is_empty() {
            println!("{}", report.raw_summary);
        }
    }
    if report.status != KaniStatus::Verified {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_verify_verifast(file: &Path, json_out: bool) -> Result<()> {
    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let gate = audit_source(&src, &GatePolicy::default())?;
    if !gate.passed {
        for v in &gate.violations {
            eprintln!("[{}] fn `{}` -> {}", v.rule_id, v.function, v.message);
        }
        bail!("VeriFast Zero-Cheat AST Gate FAILED (blocked assume/axiom/escape hatch).");
    }
    let report = run_verifast(file, &[])?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "VeriFast `{}` -> {} ({}ms)",
            report.target,
            if report.verified { "VERIFIED" } else { "FAILED" },
            report.duration_ms
        );
        println!("  {}", report.raw_summary);
    }
    if !report.verified {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_verify_flux(manifest_path: &Path, json_out: bool) -> Result<()> {
    let report = run_flux(manifest_path, &[])?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Flux `{}` -> {} ({}ms)",
            report.target,
            if report.verified { "VERIFIED" } else { "FAILED" },
            report.duration_ms
        );
        println!("  {}", report.raw_summary);
    }
    if !report.verified {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_index_vstd(
    vstd_dir: Option<&Path>,
    query: Option<&str>,
    top_k: usize,
    json_out: bool,
) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let idx = if let Some(dir) = vstd_dir {
        let built = VstdIndex::build_from_dir(dir)?;
        let cache = cwd.join(".kernalith/vstd_index.json");
        built.save(&cache)?;
        built
    } else {
        VstdIndex::load_or_build(&cwd)
    };

    if let Some(q) = query {
        let hits = idx.search(q, top_k);
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "indexed_lemmas": idx.len(),
                    "query": q,
                    "hits": hits
                }))?
            );
        } else {
            println!(
                "Kernalith vstd BM25 Index ({} official lemmas) | Query: `{q}`\n",
                idx.len()
            );
            for (i, h) in hits.iter().enumerate() {
                println!(
                    "  {}. [score={:.2}] {}\n     ensures: {}",
                    i + 1,
                    h.score,
                    h.lemma.full_path(),
                    h.lemma.ensures.as_deref().unwrap_or("")
                );
            }
        }
    } else if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "indexed_lemmas": idx.len()
            }))?
        );
    } else {
        println!(
            "Kernalith vstd Index ready: {} official Verus `vstd` lemmas indexed (zero benchmark leakage).",
            idx.len()
        );
    }
    Ok(())
}

fn extract_rust_code_block(text: &str) -> String {
    let mut fallback: Option<String> = None;
    let mut rest = text;
    while let Some(open) = rest.find("```") {
        let after_ticks = &rest[open + 3..];
        let Some(nl) = after_ticks.find('\n') else {
            break;
        };
        let lang = after_ticks[..nl].trim().to_ascii_lowercase();
        let body_start = &after_ticks[nl + 1..];
        let Some(close) = body_start.find("```") else {
            break;
        };
        let block = body_start[..close].trim().to_string();
        if matches!(lang.as_str(), "rust" | "rs" | "verus") {
            return block;
        }
        if fallback.is_none() && !block.is_empty() {
            fallback = Some(block);
        }
        rest = &body_start[close + 3..];
    }
    fallback.unwrap_or_else(|| text.trim().to_string())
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
        "Kernalith V2.0 Persistent Best-First CEGIS | fn `{target_fn}` | slice reduced context by {:.1}%",
        slice.reduction_percent
    );

    let crate_root = resolve_crate_root(manifest_path)?;
    let rel_file = file
        .canonicalize()?
        .strip_prefix(&crate_root)?
        .to_path_buf();

    let mut llm = LlmClient::new(LlmConfig::default());
    let mut tree = ProofSearchTree::new(SearchConfig {
        max_iterations: max_iters,
        ..SearchConfig::default()
    });

    for iter in 1..=max_iters {
        let tier = tree.recommended_tier();
        let parent = tree.select_best_for_expansion();
        let parent_id = parent.as_ref().map(|p| p.id);
        let parent_depth = parent.as_ref().map(|p| p.depth).unwrap_or(0);
        let (sys, usr) = build_cegis_prompt(
            &slice,
            harness,
            parent.as_ref().map(|p| p.harness_code.as_str()),
            parent.as_ref().map(|p| p.last_diagnostic.as_str()),
        );
        let temp = match iter {
            1 => 0.15,
            2 => 0.30,
            3 => 0.50,
            _ => 0.65,
        };
        println!(
            "[Iter {iter}/{max_iters}] Querying {:?} model (parent={:?}, temp={temp:.2}, spent ${:.4})...",
            tier,
            parent_id,
            llm.spent_usd()
        );

        let resp = llm.complete_with_temp(tier, &sys, &usr, temp)?;
        let candidate_harness = extract_rust_code_block(&resp.content);

        let combined_src = format!(
            "{orig_src}\n\n#[cfg(kani)]\nmod kernalith_generated {{\n    use super::*;\n{candidate_harness}\n}}\n"
        );

        let gate = match audit_source(&combined_src, &GatePolicy::default()) {
            Ok(g) => g,
            Err(e) => {
                let msg = format!("Rust syntax parse error in generated harness: {e}");
                println!("  -> {msg}");
                tree.push(parent_id, parent_depth + 1, -500, candidate_harness, msg);
                continue;
            }
        };
        let spec_viols = audit_spec_preservation(&orig_src, &combined_src, target_fn)?;
        if !gate.passed || !spec_viols.is_empty() {
            let mut msg = String::new();
            for v in gate.violations.into_iter().chain(spec_viols) {
                msg.push_str(&format!("[{}] {}\n", v.rule_id, v.message));
            }
            println!("  -> Rejected by Adversarial CFG/AST Gate:\n{msg}");
            tree.push(parent_id, parent_depth + 1, -500, candidate_harness, msg);
            continue;
        }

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
            println!("  -> Kani VERIFIED! Running parallel Anti-Vacuous Mutation Kill Gate...");
            let mutants = generate_mutants(&combined_src, target_fn, 4).unwrap_or_default();
            if mutants.is_empty() {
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

            let mut_results: Vec<(usize, String, bool)> = mutants
                .par_iter()
                .map(|m| {
                    let mt = match tempfile::tempdir() {
                        Ok(t) => t,
                        Err(_) => return (m.id, m.description.clone(), false),
                    };
                    if copy_crate_dir(&crate_root, mt.path()).is_err() {
                        return (m.id, m.description.clone(), false);
                    }
                    let _ = fs::write(mt.path().join(&rel_file), &m.mutated_source);
                    let killed = run_kani(&mt.path().join("Cargo.toml"), harness, &[])
                        .map(|r| r.status != KaniStatus::Verified)
                        .unwrap_or(false);
                    (m.id, m.description.clone(), killed)
                })
                .collect();

            let killed = mut_results.iter().filter(|(_, _, k)| *k).count();
            let mut surviving_desc = Vec::new();
            for (id, desc, k) in &mut_results {
                if *k {
                    println!("     [KILLED  ] Mutant #{id}: {desc}");
                } else {
                    println!("     [SURVIVED] Mutant #{id}: {desc}");
                    surviving_desc.push(desc.clone());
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
                    "ANTI-VACUOUS MUTATION GATE REJECTED YOUR PROOF! Kani passed, but 0/{} mutants were killed. Surviving: {}. Strengthen postcondition assertions!",
                    mutants.len(),
                    surviving_desc.join(", ")
                );
                println!("  -> {mut_diag}");
                tree.push(parent_id, parent_depth + 1, -250, candidate_harness, mut_diag);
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
        tree.push(parent_id, parent_depth + 1, score, candidate_harness, diag);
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
        let sanitized_fn: String = f
            .replace("::", "_")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
            .collect();
        let harness = format!("verify_{}", sanitized_fn.to_lowercase());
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

    println!("\n================ KERNALITH V2.0 BENCHMARK SCOREBOARD ================");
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
    profile_all: bool,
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
            bail!("Verus Zero-Cheat AST Gate FAILED (blocked admit/assume/axiom/external_body).");
        }
    }

    let report = run_verus_with_opts(file, target_fn, rlimit, None, profile_all)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Verus Verification `{}` -> {} ({}ms | {} verified, {} errors, {} QI, rlimit={})",
            report.file,
            if report.verified { "VERIFIED" } else { "FAILED" },
            report.duration_ms,
            report.verified_count,
            report.errors_count,
            report.total_quantifier_instantiations,
            report.rlimit
        );
        for d in &report.diagnostics {
            println!(
                "  [{:?}] {} {}",
                d.class,
                d.message,
                d.span.as_deref().map(|s| format!("({s})")).unwrap_or_default()
            );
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
    solved_by: String,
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
    no_memory: bool,
    vstd_index: &VstdIndex,
) -> Result<VerusProveOutcome> {
    let started = std::time::Instant::now();
    let orig_src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let task_name = file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("task.rs")
        .to_string();

    println!(
        "Kernalith V2.0 Verus Engine | task `{task_name}` (rlimit={rlimit}, clean_eval={no_memory})"
    );

    // Baseline check
    let baseline = run_verus(file, None, rlimit, None)?;
    if baseline.verified {
        println!(
            "  -> Already VERIFIED at baseline ({} verified, 0 errors)",
            baseline.verified_count
        );
        return Ok(VerusProveOutcome {
            task_name,
            iterations_used: 0,
            solved_by: "baseline".to_string(),
            verified: true,
            verified_fns: baseline.verified_count,
            cost_usd: 0.0,
            duration_ms: started.elapsed().as_millis(),
            verified_code: Some(orig_src),
        });
    }

    let tmp = tempfile::tempdir()?;

    // STAGE 0: 0-Token Parallel Deterministic Auto-Prover (Rayon across all CPU cores!)
    let t0 = run_tier0_verus_parallel(&orig_src, &task_name, rlimit, vstd_index, tmp.path());
    if t0.solved {
        let tactic = t0.winning_tactic.unwrap_or_else(|| "tier0".to_string());
        let verified_fns = t0.report.as_ref().map(|r| r.verified_count).unwrap_or(1);
        println!(
            "  -> [TIER-0 0-TOKEN WIN!] Solved via `{tactic}` ({verified_fns} verified, {} tactics tried in {}ms, $0.0000)!",
            t0.tactics_tried,
            started.elapsed().as_millis()
        );
        return Ok(VerusProveOutcome {
            task_name,
            iterations_used: 0,
            solved_by: tactic,
            verified: true,
            verified_fns,
            cost_usd: 0.0,
            duration_ms: started.elapsed().as_millis(),
            verified_code: t0.verified_code,
        });
    } else if t0.tactics_tried > 0 {
        println!(
            "  -> Tier-0 tried {} deterministic tactics ({}ms); escalating to Persistent Best-First Proof Tree...",
            t0.tactics_tried,
            started.elapsed().as_millis()
        );
    }

    if max_iters == 0 {
        return Ok(VerusProveOutcome {
            task_name,
            iterations_used: 0,
            solved_by: "none".to_string(),
            verified: false,
            verified_fns: 0,
            cost_usd: 0.0,
            duration_ms: started.elapsed().as_millis(),
            verified_code: None,
        });
    }

    let mut memory = if no_memory {
        ProofMemory::empty_ephemeral()
    } else {
        ProofMemory::open(&std::env::current_dir()?)?
    };
    let mut llm = LlmClient::new(LlmConfig::default());
    let mut tree = ProofSearchTree::new(SearchConfig {
        max_iterations: max_iters,
        ..SearchConfig::default()
    });

    // Seed root diagnostic in the tree so Iter 1 sees the exact failing proof obligation
    let vstd_hits = vstd_index.search(&orig_src, 4);
    let tmp_file = tmp.path().join(&task_name);
    let tactics_schedule = [
        ProofTactic::DirectSynthesis,
        ProofTactic::ExtensionalAndBroadcast,
        ProofTactic::NonlinearOrBitVector,
        ProofTactic::InductionAndHelperLemma,
        ProofTactic::SurgicalErrorRepair,
    ];

    for iter in 1..=max_iters {
        let tier = tree.recommended_tier();
        let tactic = tactics_schedule[(iter - 1) % tactics_schedule.len()];
        let parent = tree.select_best_for_expansion();
        let parent_id = parent.as_ref().map(|p| p.id);
        let parent_depth = parent.as_ref().map(|p| p.depth).unwrap_or(0);

        let diag_for_prompt = parent.as_ref().map(|p| p.last_diagnostic.as_str()).or(
            if baseline.raw_summary.is_empty() {
                None
            } else {
                Some(baseline.raw_summary.as_str())
            },
        );

        let mem_hits = if no_memory {
            Vec::new()
        } else {
            memory.retrieve("verus", &orig_src, &task_name, 2)
        };

        let (sys, usr) = build_verus_cegis_prompt(
            &orig_src,
            parent.as_ref().map(|p| p.harness_code.as_str()),
            diag_for_prompt,
            &mem_hits,
            &vstd_hits,
            tactic,
        );

        let temp = match iter {
            1 => 0.15,
            2 => 0.35,
            3 => 0.55,
            _ => 0.70,
        };
        println!(
            "[Iter {iter}/{max_iters}] {:?} | tactic={} | parent={:?} | vstd_hits={} | temp={temp:.2} | spent=${:.4}",
            tier,
            tactic.label(),
            parent_id,
            vstd_hits.len(),
            llm.spent_usd()
        );

        let resp = llm.complete_with_temp(tier, &sys, &usr, temp)?;
        let candidate = extract_rust_code_block(&resp.content);

        // 1. `verus_syn` Delta Zero-Cheat AST Gate + Full Spec & Struct Preservation Gate
        let gate_viols = match audit_verus_candidate_delta(&orig_src, &candidate, &GatePolicy::default()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("Rust/Verus syntax parse error: {e}");
                println!("  -> {msg}");
                tree.push_with_tactic(parent_id, parent_depth + 1, -500, tactic, candidate, msg);
                continue;
            }
        };
        let spec_viols = audit_verus_spec_preservation(&orig_src, &candidate)?;
        if !gate_viols.is_empty() || !spec_viols.is_empty() {
            let mut msg = String::new();
            for v in gate_viols.into_iter().chain(spec_viols) {
                msg.push_str(&format!("[{}] {}\n", v.rule_id, v.message));
            }
            println!("  -> Rejected by `verus_syn` Zero-Cheat / Spec Gate:\n{msg}");
            tree.push_with_tactic(parent_id, parent_depth + 1, -500, tactic, candidate, msg);
            continue;
        }

        // 2. Live Verus + Z3 verification (`--output-json --profile`)
        fs::write(&tmp_file, &candidate)?;
        let report = run_verus(&tmp_file, None, rlimit, None)?;
        let score = ProofSearchTree::score_verus_report(&report, true);
        println!(
            "  -> Verus {} | score={score} | {} verified, {} errors, {} QI ({}ms)",
            if report.verified { "VERIFIED" } else { "FAILED" },
            report.verified_count,
            report.errors_count,
            report.total_quantifier_instantiations,
            report.duration_ms
        );

        if report.verified {
            println!("  -> ACCEPTED! 100% Machine-Checked by Verus + Z3 (Zero Cheats, Specs Locked).");
            if !no_memory {
                let _ = memory.record(VerifiedTrajectory {
                    backend: "verus".to_string(),
                    task_name: task_name.clone(),
                    spec_fingerprint: compute_spec_fingerprint(&orig_src),
                    spec_summary: orig_src.clone(),
                    verified_code: candidate.clone(),
                    iterations_used: iter,
                    cost_usd: llm.spent_usd(),
                });
            }
            return Ok(VerusProveOutcome {
                task_name,
                iterations_used: iter,
                solved_by: format!("{:?}:{}", tier, tactic.label()),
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
        tree.push_with_tactic(
            parent_id,
            parent_depth + 1,
            score,
            tactic,
            candidate,
            report.raw_summary.clone(),
        );

        // 3. Compositional Proof Crossover across top-2 distinct branches!
        let top2 = tree.top_k_nodes(2);
        if top2.len() == 2 {
            if let Some(crossed) = crossover_verus_candidates(
                &orig_src,
                &top2[0].harness_code,
                &top2[1].harness_code,
            ) {
                let c_gate = audit_verus_candidate_delta(&orig_src, &crossed, &GatePolicy::default())
                    .map(|v| v.is_empty())
                    .unwrap_or(false);
                let c_spec = audit_verus_spec_preservation(&orig_src, &crossed)
                    .map(|v| v.is_empty())
                    .unwrap_or(false);
                if c_gate && c_spec {
                    let cross_file = tmp.path().join(format!("cross_{iter}_{task_name}"));
                    fs::write(&cross_file, &crossed)?;
                    if let Ok(c_rep) = run_verus(&cross_file, None, rlimit, None) {
                        if c_rep.verified {
                            println!("  -> [CROSSOVER WIN!] Compositional AST Crossover verified with 0 errors!");
                            if !no_memory {
                                let _ = memory.record(VerifiedTrajectory {
                                    backend: "verus".to_string(),
                                    task_name: task_name.clone(),
                                    spec_fingerprint: compute_spec_fingerprint(&orig_src),
                                    spec_summary: orig_src.clone(),
                                    verified_code: crossed.clone(),
                                    iterations_used: iter,
                                    cost_usd: llm.spent_usd(),
                                });
                            }
                            return Ok(VerusProveOutcome {
                                task_name,
                                iterations_used: iter,
                                solved_by: "crossover".to_string(),
                                verified: true,
                                verified_fns: c_rep.verified_count,
                                cost_usd: llm.spent_usd(),
                                duration_ms: started.elapsed().as_millis(),
                                verified_code: Some(crossed),
                            });
                        }
                    }
                }
            }
        }
    }

    Ok(VerusProveOutcome {
        task_name,
        iterations_used: max_iters,
        solved_by: "none".to_string(),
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
    no_memory: bool,
    out: Option<&Path>,
) -> Result<()> {
    let vstd_index = VstdIndex::load_or_build(&std::env::current_dir()?);
    let outcome = run_prove_verus_task(file, max_iters, rlimit, no_memory, &vstd_index)?;
    if let Some(code) = outcome.verified_code {
        if let Some(out_path) = out {
            ensure_parent_dir(out_path)?;
            fs::write(out_path, &code)?;
            println!("Wrote verified Verus proof to {}", out_path.display());
        }
        println!("\nVerified Verus Proof (solved by `{}`):\n```rust\n{code}\n```", outcome.solved_by);
        Ok(())
    } else {
        bail!("Verus search exhausted {max_iters} iterations without verification.")
    }
}

fn cmd_bench_verus(
    files: &[PathBuf],
    max_iters: usize,
    rlimit: u32,
    no_memory: bool,
    save_dir: Option<&Path>,
    report_out: Option<&Path>,
) -> Result<()> {
    if let Some(dir) = save_dir {
        fs::create_dir_all(dir)?;
    }

    let vstd_index = VstdIndex::load_or_build(&std::env::current_dir()?);
    println!(
        "Loaded official `vstd` BM25 index ({} lemmas) | clean_eval (no_memory)={no_memory}",
        vstd_index.len()
    );

    // Expand directories if user passed a directory of `.rs` benchmark tasks
    let mut expanded_files = Vec::new();
    for f in files {
        if f.is_dir() {
            let mut dir_rs: Vec<PathBuf> = walkdir::WalkDir::new(f)
                .follow_links(true)
                .max_depth(1)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.path().is_file()
                        && e.path().extension().and_then(|s| s.to_str()) == Some("rs")
                })
                .map(|e| e.path().to_path_buf())
                .collect();
            dir_rs.sort();
            expanded_files.extend(dir_rs);
        } else {
            expanded_files.push(f.clone());
        }
    }

    let mut outcomes = Vec::new();
    for f in &expanded_files {
        println!("\n============================================================");
        match run_prove_verus_task(f, max_iters, rlimit, no_memory, &vstd_index) {
            Ok(out) => {
                if let (Some(dir), Some(code)) = (save_dir, &out.verified_code) {
                    let _ = fs::write(dir.join(&out.task_name), code);
                }
                outcomes.push(out);
            }
            Err(e) => {
                println!("  [ERROR] {}: {e}", f.display());
                outcomes.push(VerusProveOutcome {
                    task_name: f
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("err")
                        .to_string(),
                    iterations_used: max_iters,
                    solved_by: "error".to_string(),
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
    let tier0_wins = outcomes
        .iter()
        .filter(|o| o.verified && o.solved_by.starts_with("tier0"))
        .count();
    let total_cost: f64 = outcomes.iter().map(|o| o.cost_usd).sum();
    let total_ms: u128 = outcomes.iter().map(|o| o.duration_ms).sum();
    let pct = if outcomes.is_empty() {
        0.0
    } else {
        (passed as f64 / outcomes.len() as f64) * 100.0
    };

    let mut md = String::new();
    md.push_str("# Kernalith V2.0 VeruSAGE-Bench Clean Scoreboard (Zero Leakage)\n\n");
    md.push_str(&format!(
        "- **Mode:** `no_memory={no_memory}`, `max_iters={max_iters}`, `rlimit={rlimit}`, `vstd_lemmas_indexed={}`\n\n",
        vstd_index.len()
    ));
    md.push_str("| VeruSAGE-Bench Task | Solved By | Iters | Status | Verified Fns | Cost ($) | Time |\n");
    md.push_str("|---|---|---:|---|---:|---:|---:|\n");
    for o in &outcomes {
        md.push_str(&format!(
            "| `{}` | `{}` | {} | {} | {} | ${:.4} | {:.1}s |\n",
            o.task_name,
            o.solved_by,
            o.iterations_used,
            if o.verified { "VERIFIED" } else { "FAILED" },
            o.verified_fns,
            o.cost_usd,
            o.duration_ms as f64 / 1000.0
        ));
    }
    md.push_str(&format!(
        "\n**SUMMARY:** {passed}/{} verified ({pct:.1}%) | **Tier-0 0-Token Wins:** {tier0_wins} | **Total Cost:** ${total_cost:.4} | **Total Time:** {:.1}s\n",
        outcomes.len(),
        total_ms as f64 / 1000.0
    ));

    println!("\n{md}");
    if let Some(rp) = report_out {
        ensure_parent_dir(rp)?;
        fs::write(rp, &md)?;
        println!("Saved benchmark report to {}", rp.display());
    }
    Ok(())
}

struct CertifyOpts<'a> {
    file: &'a Path,
    manifest_path: Option<&'a Path>,
    harness: Option<&'a str>,
    target_fn: Option<&'a str>,
    signing_key: Option<&'a Path>,
    dsse: bool,
    out_path: &'a Path,
    json_out: bool,
}

fn cmd_certify(opts: CertifyOpts<'_>) -> Result<()> {
    let CertifyOpts {
        file,
        manifest_path,
        harness,
        target_fn,
        signing_key,
        dsse,
        out_path,
        json_out,
    } = opts;
    let src = fs::read_to_string(file)
        .with_context(|| format!("Failed to read {}", file.display()))?;
    let source_sha256 = sha256_hex(&src);
    let git_commit = current_git_commit();
    let (_, rustc_ver) = check_tool("rustc", &["--version"]);

    let gate = audit_source(&src, &GatePolicy::default())?;
    let payload = if let (Some(manifest), Some(harness_name)) = (manifest_path, harness) {
        let (_, kani_ver) = check_tool("cargo", &["kani", "--version"]);
        let crate_root = resolve_crate_root(manifest)?;
        let lock_sha = fs::read_to_string(crate_root.join("Cargo.lock"))
            .ok()
            .map(|s| sha256_hex(&s));

        let kani = run_kani(manifest, harness_name, &[])?;
        let mut killed = 0usize;
        let mut total_muts = 0usize;

        if kani.status == KaniStatus::Verified {
            if let Some(tfn) = target_fn {
                let mutants = generate_mutants(&src, tfn, 4)?;
                total_muts = mutants.len();
                let rel_file = file.canonicalize()?.strip_prefix(&crate_root)?.to_path_buf();
                let kill_flags: Vec<bool> = mutants
                    .par_iter()
                    .map(|m| {
                        let Ok(tmp) = tempfile::tempdir() else {
                            return false;
                        };
                        if copy_crate_dir(&crate_root, tmp.path()).is_err() {
                            return false;
                        }
                        let _ = fs::write(tmp.path().join(&rel_file), &m.mutated_source);
                        run_kani(&tmp.path().join("Cargo.toml"), harness_name, &[])
                            .map(|mr| mr.status != KaniStatus::Verified)
                            .unwrap_or(false)
                    })
                    .collect();
                killed = kill_flags.into_iter().filter(|b| *b).count();
            }
        }

        let harness_short = harness_name.rsplit("::").next().unwrap_or(harness_name);
        let target_short = target_fn
            .map(|t| t.rsplit("::").next().unwrap_or(t))
            .unwrap_or("");
        let harness_gate_passed = !gate.violations.iter().any(|v| {
            v.severity == kernalith_ast::Severity::Error
                && (v.function == harness_name
                    || v.function == harness_short
                    || (!target_short.is_empty()
                        && (v.function == target_fn.unwrap_or("") || v.function == target_short)))
        });
        let certified = harness_gate_passed
            && kani.status == KaniStatus::Verified
            && (total_muts == 0 || killed > 0);
        serde_json::json!({
            "kernalith_version": env!("CARGO_PKG_VERSION"),
            "backend": "kani",
            "toolchain": { "rustc": rustc_ver, "kani": kani_ver },
            "git_commit": git_commit,
            "file": file.display().to_string(),
            "source_sha256": source_sha256,
            "cargo_lock_sha256": lock_sha,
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
        let (_, verus_ver) = check_tool("verus", &["--version"]);
        let (_, z3_ver) = check_tool("z3", &["--version"]);
        let verus = run_verus(file, target_fn, 20, None)?;
        serde_json::json!({
            "kernalith_version": env!("CARGO_PKG_VERSION"),
            "backend": "verus",
            "toolchain": { "rustc": rustc_ver, "verus": verus_ver, "z3": z3_ver },
            "git_commit": git_commit,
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

    let key_path = signing_key
        .map(|p| p.to_path_buf())
        .unwrap_or_else(default_signing_key_path);
    let ok = payload["certified"].as_bool().unwrap_or(false);

    ensure_parent_dir(out_path)?;

    if dsse {
        let env = sign_dsse_in_toto(payload, &key_path)?;
        let cert_str = serde_json::to_string_pretty(&env)?;
        fs::write(out_path, &cert_str)?;
        if json_out {
            println!("{cert_str}");
        } else {
            println!(
                "Kernalith in-toto v1 DSSE Attestation -> {} ({})",
                if ok { "CERTIFIED" } else { "REJECTED" },
                out_path.display()
            );
            println!("  payloadType:    {}", env.payload_type);
            println!("  source_sha256:  {}", source_sha256);
            if let Some(sig) = env.signatures.first() {
                println!("  keyid:          {}", sig.keyid);
            }
        }
    } else {
        let signed = sign_certificate(payload, &key_path)?;
        let cert_str = serde_json::to_string_pretty(&signed)?;
        fs::write(out_path, &cert_str)?;
        if json_out {
            println!("{cert_str}");
        } else {
            println!(
                "Kernalith Ed25519 Signed Proof Certificate -> {} ({})",
                if ok { "CERTIFIED" } else { "REJECTED" },
                out_path.display()
            );
            println!("  source_sha256:  {}", source_sha256);
            println!("  payload_sha256: {}", signed.attestation.payload_sha256);
            println!("  ed25519_pubkey: {}", signed.attestation.public_key_hex);
        }
    }

    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_repo_map(dir: &Path, max_files: usize, max_chars: usize, json_out: bool) -> Result<()> {
    let report = build_repo_map(dir, max_files, max_chars)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Kernalith PageRank RepoMap ({} files scanned, {} symbols)\n\n{}",
            report.files_scanned, report.total_symbols, report.map_text
        );
    }
    Ok(())
}

fn cmd_refinement_check(original: &Path, verified: &Path, json_out: bool) -> Result<()> {
    let report = run_refinement_checker(original, verified, &[])?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "VeriFast refinement-checker -> {} ({}ms)\n{}",
            if report.verified { "PASS" } else { "FAIL" },
            report.duration_ms,
            report.raw_summary
        );
    }
    if !report.verified {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_diagnose(backend: &str, diagnostic: &str, json_out: bool) -> Result<()> {
    let hints = match backend {
        "verus" => diagnose_verus_repair_hints(diagnostic),
        "verifast" => diagnose_verifast_repair_hints(diagnostic),
        "kani" => diagnose_kani_repair_hints(diagnostic),
        "esbmc" => diagnose_esbmc_repair_hints(diagnostic),
        "kmir" => diagnose_kmir_repair_hints(diagnostic),
        "flux" => diagnose_flux_repair_hints(diagnostic),
        other => bail!(
            "Unsupported backend `{other}` (use verus, verifast, kani, esbmc, kmir, or flux)"
        ),
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "backend": backend,
                "hint_count": hints.len(),
                "hints": hints,
            }))?
        );
    } else if hints.is_empty() {
        println!("No specialized repair hints matched for backend `{backend}`.");
    } else {
        println!("Kernalith Repair Advisor ({backend}):");
        for (i, h) in hints.iter().enumerate() {
            println!("  {}. {h}", i + 1);
        }
    }
    Ok(())
}

fn cmd_security_audit(manifest_path: &Path, json_out: bool) -> Result<()> {
    let report = run_rust_security_audit(manifest_path)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Kernalith Rust Security Audit ({}) -> {}",
            report.manifest,
            if report.passed { "PASS" } else { "FAIL" }
        );
        println!(
            "  passed: {} | failed: {} | unavailable: {} | unsafe occurrences: {}",
            report.checks_passed,
            report.checks_failed,
            report.checks_unavailable,
            report.unsafe_occurrences
        );
        for c in &report.checks {
            println!("  [{:<11}] {:<20} ({}ms) {}", c.status, c.tool, c.duration_ms, c.summary);
        }
    }
    if !report.passed {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_external_cargo_backend(
    label: &str,
    report: kernalith_verifier::ExternalBackendReport,
    json_out: bool,
) -> Result<()> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{label} -> {} ({}ms)\n{}",
            if report.verified { "VERIFIED" } else { "FAILED" },
            report.duration_ms,
            report.raw_summary
        );
    }
    if !report.verified {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_ecosystem(category: Option<&str>, json_out: bool) -> Result<()> {
    let items = probe_ecosystem(category);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "total": items.len(),
                "installed": items.iter().filter(|i| i.installed_locally).count(),
                "repositories": items,
            }))?
        );
    } else {
        let installed = items.iter().filter(|i| i.installed_locally).count();
        println!(
            "Kernalith Rust Verification GitHub Ecosystem ({} repos tracked, {} local tools available)\n",
            items.len(),
            installed
        );
        for item in &items {
            let badge = if item.installed_locally {
                "[LOCAL]"
            } else {
                "[REPO ]"
            };
            println!(
                "  {badge} {:<20} ({:<36}) | {:<18} | {}",
                item.id, item.github_repo, item.verify_rust_std_role, item.kernalith_integration
            );
        }
    }
    Ok(())
}

fn cmd_verify_cert(
    cert_path: &Path,
    file: Option<&Path>,
    pubkey: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let report = verify_certificate(cert_path, file, pubkey)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Kernalith Certificate Verification -> {}",
            if report.certified_claim { "VALID" } else { "INVALID" }
        );
        println!("  {}", report.message);
        println!("  ed25519_pubkey: {}", report.public_key_hex);
        println!("  payload_sha256: {}", report.payload_sha256);
    }
    if !report.certified_claim {
        std::process::exit(1);
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor => cmd_doctor(cli.json),
        Commands::Slice {
            file,
            target_fn,
            workspace_manifest,
        } => cmd_slice(
            file.as_deref(),
            &target_fn,
            workspace_manifest.as_deref(),
            cli.json,
        ),
        Commands::Gate {
            file,
            forbid_unsafe_in_proofs,
            strict_std,
            pin_manifest,
            write_pin_manifest,
        } => cmd_gate(
            &file,
            forbid_unsafe_in_proofs,
            strict_std,
            pin_manifest.as_deref(),
            write_pin_manifest.as_deref(),
            cli.json,
        ),
        Commands::Mutate {
            file,
            target_fn,
            max_mutants,
            manifest_path,
            harness,
            verus,
        } => cmd_mutate(
            &file,
            &target_fn,
            max_mutants,
            manifest_path.as_deref(),
            harness.as_deref(),
            verus,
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
            profile_all,
            skip_gate,
        } => cmd_verify_verus(
            &file,
            target_fn.as_deref(),
            rlimit,
            profile_all,
            skip_gate,
            cli.json,
        ),
        Commands::VerifyStd {
            std_path,
            harness,
            uninit_checks,
            valid_value_checks,
        } => cmd_verify_std(&std_path, &harness, uninit_checks, valid_value_checks, cli.json),
        Commands::VerifyEsbmc { binary, function } => {
            let rep = run_esbmc(&binary, &function, &[])?;
            cmd_external_cargo_backend("ESBMC", rep, cli.json)
        }
        Commands::VerifyKmir { script, negative } => {
            let rep = run_kmir(&script, negative, &[])?;
            cmd_external_cargo_backend("KMIR", rep, cli.json)
        }
        Commands::VerifyAeneas {
            manifest_path,
            backend,
        } => {
            let rep = run_aeneas_charon(&manifest_path, &backend, &[])?;
            cmd_external_cargo_backend("Aeneas", rep, cli.json)
        }
        Commands::VerifyHax {
            manifest_path,
            backend,
        } => {
            let rep = run_hax(&manifest_path, &backend, &[])?;
            cmd_external_cargo_backend("Hax", rep, cli.json)
        }
        Commands::Ecosystem { category } => cmd_ecosystem(category.as_deref(), cli.json),
        Commands::VerifyVerifast { file } => cmd_verify_verifast(&file, cli.json),
        Commands::VerifyFlux { manifest_path } => cmd_verify_flux(&manifest_path, cli.json),
        Commands::RefinementCheck { original, verified } => {
            cmd_refinement_check(&original, &verified, cli.json)
        }
        Commands::VerifyCreusot { manifest_path } => {
            let rep = run_creusot(&manifest_path, &[])?;
            cmd_external_cargo_backend("Creusot", rep, cli.json)
        }
        Commands::VerifyRapx { manifest_path } => {
            let rep = run_rapx(&manifest_path, &[])?;
            cmd_external_cargo_backend("RAPx", rep, cli.json)
        }
        Commands::RepoMap {
            dir,
            max_files,
            max_chars,
        } => cmd_repo_map(&dir, max_files, max_chars, cli.json),
        Commands::Diagnose {
            backend,
            diagnostic,
        } => cmd_diagnose(&backend, &diagnostic, cli.json),
        Commands::SecurityAudit { manifest_path } => cmd_security_audit(&manifest_path, cli.json),
        Commands::IndexVstd {
            vstd_dir,
            query,
            top_k,
        } => cmd_index_vstd(vstd_dir.as_deref(), query.as_deref(), top_k, cli.json),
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
            no_memory,
            out,
        } => cmd_prove_verus(&file, max_iters, rlimit, no_memory, out.as_deref()),
        Commands::BenchVerus {
            files,
            max_iters,
            rlimit,
            no_memory,
            save_dir,
            report_out,
        } => cmd_bench_verus(
            &files,
            max_iters,
            rlimit,
            no_memory,
            save_dir.as_deref(),
            report_out.as_deref(),
        ),
        Commands::Certify {
            file,
            manifest_path,
            harness,
            target_fn,
            signing_key,
            dsse,
            out,
        } => cmd_certify(CertifyOpts {
            file: &file,
            manifest_path: manifest_path.as_deref(),
            harness: harness.as_deref(),
            target_fn: target_fn.as_deref(),
            signing_key: signing_key.as_deref(),
            dsse,
            out_path: &out,
            json_out: cli.json,
        }),
        Commands::VerifyCert { cert, file, pubkey } => {
            cmd_verify_cert(&cert, file.as_deref(), pubkey.as_deref(), cli.json)
        }
        Commands::Mcp => mcp::run_mcp_stdio_server(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_rust_code_block_handles_rs_verus_and_multiple_fences() {
        let md = "Reasoning:\n```text\nignore me\n```\nSolution:\n```rs\nfn ok() -> u32 { 1 }\n```\n";
        assert_eq!(extract_rust_code_block(md), "fn ok() -> u32 { 1 }");

        let verus_md = "```verus\nverus! { proof fn p() {} }\n```";
        assert_eq!(
            extract_rust_code_block(verus_md),
            "verus! { proof fn p() {} }"
        );
    }

    #[test]
    fn resolve_crate_root_and_ensure_parent_dir_handle_bare_filenames() {
        let root = resolve_crate_root(Path::new("Cargo.toml"))
            .expect("bare Cargo.toml should resolve to current directory");
        assert!(root.is_dir());
        ensure_parent_dir(Path::new("bare_output.json"))
            .expect("bare output filename should not fail with ENOENT");
    }

    #[test]
    fn kani_cache_corpus_is_deterministic_and_sensitive_to_cargo_toml() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(tmp.path().join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        fs::write(tmp.path().join("src/a.rs"), "pub fn a() {}\n").unwrap();
        fs::write(tmp.path().join("src/b.rs"), "pub fn b() {}\n").unwrap();

        let c1 = compute_kani_cache_corpus(tmp.path()).unwrap();
        let c2 = compute_kani_cache_corpus(tmp.path()).unwrap();
        assert_eq!(c1, c2);
        assert!(c1.contains("src/a.rs") && c1.contains("src/b.rs"));

        fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname = \"a\"\n[features]\nfast = []\n",
        )
        .unwrap();
        let c3 = compute_kani_cache_corpus(tmp.path()).unwrap();
        assert_ne!(c1, c3, "Cargo.toml edits must invalidate Kani cache key");
    }
}
