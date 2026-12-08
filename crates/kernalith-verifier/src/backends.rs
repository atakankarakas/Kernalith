use crate::kani::{parse_kani_output, KaniReport, KaniStatus};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn build_tool_path_env() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let extra = format!("{home}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin");
    let current = std::env::var("PATH").unwrap_or_default();
    format!("{extra}:{current}")
}

/// Official `verify-rust-std` unstable flags matching `scripts/run-kani.sh`
pub const VERIFY_STD_UNSTABLE_FLAGS: &[&str] = &[
    "-Z",
    "function-contracts",
    "-Z",
    "mem-predicates",
    "-Z",
    "float-lib",
    "-Z",
    "c-ffi",
    "-Z",
    "loop-contracts",
    "-Z",
    "quantifiers",
    "-Z",
    "stubbing",
    "-Z",
    "unstable-options",
];

/// Runs `kani verify-std <std_library_path> --harness <harness>` directly against an
/// official `model-checking/verify-rust-std` `library/` directory using the exact
/// unstable contract & memory-predicate flags used by AWS/Rust Foundation CI.
pub fn run_kani_verify_std(
    std_library_path: &Path,
    harness: &str,
    extra_args: &[&str],
) -> Result<KaniReport> {
    let timeout_secs: u64 = std::env::var("KERNALITH_STD_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(180);

    let started = Instant::now();
    let mut cmd = Command::new("kani");
    cmd.env("PATH", build_tool_path_env())
        .arg("verify-std")
        .arg(std_library_path)
        .args(VERIFY_STD_UNSTABLE_FLAGS)
        .arg("--harness")
        .arg(harness)
        .args(extra_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("Failed to execute `kani verify-std`. Ensure `kani` is installed on PATH.")?;

    let mut stdout_pipe = child.stdout.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let out_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout_pipe.read_to_string(&mut s);
        s
    });
    let err_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr_pipe.read_to_string(&mut s);
        s
    });

    let deadline = Duration::from_secs(timeout_secs);
    let status_opt = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if started.elapsed() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };

    let duration_ms = started.elapsed().as_millis();
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();

    if status_opt.is_none() {
        return Ok(KaniReport {
            harness: harness.to_string(),
            status: KaniStatus::SolverTimeout,
            duration_ms,
            total_checks: 0,
            failed_checks: 0,
            satisfied_covers: 0,
            unreachable_covers: 0,
            failures: vec![],
            concrete_playback: None,
            raw_summary: format!("kani verify-std TIMEOUT after {timeout_secs}s"),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    Ok(parse_kani_output(harness, &combined, exit_ok, duration_ms))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalBackendReport {
    pub backend: String,
    pub target: String,
    pub verified: bool,
    pub duration_ms: u128,
    pub errors: Vec<String>,
    pub raw_summary: String,
}

/// Runs **VeriFast for Rust** (`verifast` — approved `verify-rust-std` separation-logic backend
/// for unbounded generic `T`, `BTreeMap`, `LinkedList`, `Rc`, `Arc`, `Vec`, `str::pattern`).
pub fn run_verifast(target_rs: &Path, extra_args: &[&str]) -> Result<ExternalBackendReport> {
    let started = Instant::now();
    let bin = std::env::var("KERNALITH_VERIFAST_BIN").unwrap_or_else(|_| "verifast".to_string());
    let output = Command::new(&bin)
        .env("PATH", build_tool_path_env())
        .args(extra_args)
        .arg(target_rs)
        .output()
        .with_context(|| {
            format!("Failed to execute `{bin}`. Install VeriFast for Rust or set KERNALITH_VERIFAST_BIN.")
        })?;

    let duration_ms = started.elapsed().as_millis();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    let verified = output.status.success()
        && (combined.contains("0 errors found") || !combined.to_lowercase().contains("error"));

    let errors: Vec<String> = combined
        .lines()
        .filter(|l| {
            let lo = l.to_lowercase();
            lo.contains("error") || lo.contains("cannot prove") || lo.contains("assertion")
        })
        .take(20)
        .map(|s| s.trim().to_string())
        .collect();

    Ok(ExternalBackendReport {
        backend: "verifast".to_string(),
        target: target_rs.display().to_string(),
        verified,
        duration_ms,
        errors: errors.clone(),
        raw_summary: if verified {
            "0 errors found (VeriFast separation-logic verified)".to_string()
        } else {
            errors.join("\n")
        },
    })
}

/// Runs **Flux** (`cargo flux` — approved `verify-rust-std` refinement-type verifier for
/// unbounded generic slices, bounds invariants, and bitwise/numeric contracts).
pub fn run_flux(manifest_path: &Path, extra_args: &[&str]) -> Result<ExternalBackendReport> {
    let started = Instant::now();
    let output = Command::new("cargo")
        .env("PATH", build_tool_path_env())
        .arg("flux")
        .arg("--manifest-path")
        .arg(manifest_path)
        .args(extra_args)
        .output()
        .context("Failed to execute `cargo flux`. Install Flux (`cargo install flux-bin`) to enable refinement-type verification.")?;

    let duration_ms = started.elapsed().as_millis();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}\n{stderr}");
    let verified = output.status.success() && !combined.contains("error[E0999]");

    let errors: Vec<String> = combined
        .lines()
        .filter(|l| l.contains("error[") || l.contains("refinement type error"))
        .take(20)
        .map(|s| s.trim().to_string())
        .collect();

    Ok(ExternalBackendReport {
        backend: "flux".to_string(),
        target: manifest_path.display().to_string(),
        verified,
        duration_ms,
        errors: errors.clone(),
        raw_summary: if verified {
            "Flux refinement-type verification passed".to_string()
        } else {
            errors.join("\n")
        },
    })
}
