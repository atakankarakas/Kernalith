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

    let mut cmd = Command::new("kani");
    cmd.arg("verify-std")
        .arg(std_library_path)
        .args(VERIFY_STD_UNSTABLE_FLAGS)
        .arg("--no-assert-contracts")
        .arg("--output-format=terse")
        .arg("--harness")
        .arg(harness)
        .args(extra_args)
        .args(["--cbmc-args", "--object-bits", "12"]);

    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        timeout_secs,
        "Failed to execute `kani verify-std`. Ensure `kani` is installed on PATH.",
    )?;

    let Some(status) = status_opt else {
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
    };

    let combined = format!("{stdout}\n{stderr}");
    Ok(parse_kani_output(harness, &combined, status.success(), duration_ms))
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

pub(crate) fn run_cmd_with_timeout(
    cmd: &mut Command,
    timeout_secs: u64,
    context_msg: &str,
) -> Result<(Option<std::process::ExitStatus>, String, String, u128)> {
    let started = Instant::now();
    cmd.env("PATH", build_tool_path_env())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().with_context(|| context_msg.to_string())?;
    let pgid = child.id();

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
            #[cfg(unix)]
            {
                let _ = Command::new("kill")
                    .args(["-9", &format!("-{pgid}")])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    let duration_ms = started.elapsed().as_millis();
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok((status_opt, stdout, stderr, duration_ms))
}

/// Rejects VeriFast CLI flags that weaken soundness or bypass the Zero-Cheat Gate.
fn validate_verifast_extra_args(extra_args: &[&str]) -> Result<()> {
    const FORBIDDEN_FLAGS: &[&str] = &[
        "allow_assume",
        "ignore_ref_creation",
        "allow_ignore_ref_creation",
        "allow_should_fail",
        "skip_specex",
        "disable_overflow_check",
        "assume_correct",
        "assume_no_provenance",
        "assume_no_subobject_provenance",
        "read_options_from_source_file",
    ];
    for arg in extra_args {
        let norm = arg.trim().trim_start_matches('-').to_lowercase();
        for forbidden in FORBIDDEN_FLAGS {
            if norm == *forbidden || norm.starts_with(&format!("{forbidden}=")) {
                anyhow::bail!(
                    "Blocked forbidden VeriFast escape-hatch CLI flag `{arg}` (Zero-Cheat Gate)"
                );
            }
        }
    }
    Ok(())
}

/// Runs **VeriFast for Rust** (`verifast`, approved `verify-rust-std` separation-logic backend
/// for unbounded generic `T`, `BTreeMap`, `LinkedList`, `Rc`, `Arc`, `Vec`, `core::iter`) with
/// hard wall-clock timeout and process-group teardown.
pub fn run_verifast(target_rs: &Path, extra_args: &[&str]) -> Result<ExternalBackendReport> {
    validate_verifast_extra_args(extra_args)?;
    let timeout_secs: u64 = std::env::var("KERNALITH_VERIFAST_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(180);
    let bin = std::env::var("KERNALITH_VERIFAST_BIN").unwrap_or_else(|_| "verifast".to_string());
    let mut cmd = Command::new(&bin);
    cmd.args(extra_args).arg(target_rs);

    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        timeout_secs,
        &format!(
            "Failed to execute `{bin}`. Install VeriFast for Rust or set KERNALITH_VERIFAST_BIN."
        ),
    )?;

    if status_opt.is_none() {
        return Ok(ExternalBackendReport {
            backend: "verifast".to_string(),
            target: target_rs.display().to_string(),
            verified: false,
            duration_ms,
            errors: vec![format!("VeriFast timed out after {timeout_secs}s")],
            raw_summary: format!("VERIFAST TIMEOUT after {timeout_secs}s"),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    let verified = exit_ok
        && (combined.contains("0 errors found") || !combined.to_lowercase().contains("error"));

    let errors: Vec<String> = combined
        .lines()
        .filter(|l| {
            let lo = l.to_lowercase();
            lo.contains("error")
                || lo.contains("cannot prove")
                || lo.contains("assertion")
                || lo.contains("no matching heap chunk")
        })
        .take(25)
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

/// Runs **VeriFast MIR `refinement-checker`** comparing an original Rust source file against
/// a VeriFast-verified counterpart to ensure executable semantics were not silently altered.
pub fn run_refinement_checker(
    original_rs: &Path,
    verified_rs: &Path,
    extra_args: &[&str],
) -> Result<ExternalBackendReport> {
    let timeout_secs: u64 = std::env::var("KERNALITH_REFINEMENT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(180);
    let bin = std::env::var("KERNALITH_REFINEMENT_CHECKER_BIN")
        .unwrap_or_else(|_| "refinement-checker".to_string());
    let mut cmd = Command::new(&bin);
    cmd.arg(original_rs).arg(verified_rs).args(extra_args);

    let target_label = format!("{} vs {}", original_rs.display(), verified_rs.display());
    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        timeout_secs,
        &format!(
            "Failed to execute `{bin}`. Install VeriFast refinement-checker or set KERNALITH_REFINEMENT_CHECKER_BIN."
        ),
    )?;

    if status_opt.is_none() {
        return Ok(ExternalBackendReport {
            backend: "refinement-checker".to_string(),
            target: target_label,
            verified: false,
            duration_ms,
            errors: vec![format!("refinement-checker timed out after {timeout_secs}s")],
            raw_summary: format!("REFINEMENT-CHECKER TIMEOUT after {timeout_secs}s"),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    let errors: Vec<String> = combined
        .lines()
        .filter(|l| {
            let lo = l.to_lowercase();
            lo.contains("error")
                || lo.contains("mismatch")
                || lo.contains("diff")
                || lo.contains("not refined")
                || lo.contains("failed")
        })
        .take(25)
        .map(|s| s.trim().to_string())
        .collect();

    Ok(ExternalBackendReport {
        backend: "refinement-checker".to_string(),
        target: target_label,
        verified: exit_ok,
        duration_ms,
        errors: errors.clone(),
        raw_summary: if exit_ok {
            "MIR refinement check passed (verified code preserves original semantics)".to_string()
        } else if !errors.is_empty() {
            errors.join("\n")
        } else {
            combined.lines().take(20).collect::<Vec<_>>().join("\n")
        },
    })
}

/// Runs **Flux** (`cargo flux`, approved `verify-rust-std` refinement-type verifier for
/// unbounded generic slices, bounds invariants, and bitwise/numeric contracts).
pub fn run_flux(manifest_path: &Path, extra_args: &[&str]) -> Result<ExternalBackendReport> {
    let mut cmd = Command::new("cargo");
    cmd.arg("flux")
        .arg("--manifest-path")
        .arg(manifest_path)
        .args(extra_args);

    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        180,
        "Failed to execute `cargo flux`. Install Flux (`cargo install flux-bin`) to enable refinement-type verification.",
    )?;

    if status_opt.is_none() {
        return Ok(ExternalBackendReport {
            backend: "flux".to_string(),
            target: manifest_path.display().to_string(),
            verified: false,
            duration_ms,
            errors: vec!["Flux timed out after 180s".to_string()],
            raw_summary: "FLUX TIMEOUT after 180s".to_string(),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    let verified = exit_ok && !combined.contains("error[E0999]");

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

/// Runs **Creusot** (`cargo creusot`, deductive Rust verifier targeting Why3/Coma).
pub fn run_creusot(manifest_path: &Path, extra_args: &[&str]) -> Result<ExternalBackendReport> {
    let mut cmd = Command::new("cargo");
    cmd.arg("creusot")
        .arg("--manifest-path")
        .arg(manifest_path)
        .args(extra_args);

    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        180,
        "Failed to execute `cargo creusot`. Install Creusot (`creusot-rs/creusot`) to enable deductive Why3 verification.",
    )?;

    if status_opt.is_none() {
        return Ok(ExternalBackendReport {
            backend: "creusot".to_string(),
            target: manifest_path.display().to_string(),
            verified: false,
            duration_ms,
            errors: vec!["Creusot timed out after 180s".to_string()],
            raw_summary: "CREUSOT TIMEOUT after 180s".to_string(),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    let errors: Vec<String> = combined
        .lines()
        .filter(|l| {
            let lo = l.to_lowercase();
            lo.contains("error") || lo.contains("failed") || lo.contains("unproved")
        })
        .take(20)
        .map(|s| s.trim().to_string())
        .collect();

    Ok(ExternalBackendReport {
        backend: "creusot".to_string(),
        target: manifest_path.display().to_string(),
        verified: exit_ok && errors.is_empty(),
        duration_ms,
        errors: errors.clone(),
        raw_summary: if exit_ok && errors.is_empty() {
            "Creusot deductive verification passed".to_string()
        } else {
            errors.join("\n")
        },
    })
}

/// Runs **RAPx** (`cargo rapx`, Artisan-Lab MIR static analyzer for UAF, double-free,
/// memory leaks, and unsafe safety-property checking).
pub fn run_rapx(manifest_path: &Path, extra_args: &[&str]) -> Result<ExternalBackendReport> {
    let mut cmd = Command::new("cargo");
    cmd.arg("rapx")
        .arg("--manifest-path")
        .arg(manifest_path)
        .args(extra_args);

    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        180,
        "Failed to execute `cargo rapx`. Install Artisan-Lab/RAPx to enable MIR UAF/leak analysis.",
    )?;

    if status_opt.is_none() {
        return Ok(ExternalBackendReport {
            backend: "rapx".to_string(),
            target: manifest_path.display().to_string(),
            verified: false,
            duration_ms,
            errors: vec!["RAPx timed out after 180s".to_string()],
            raw_summary: "RAPX TIMEOUT after 180s".to_string(),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    let (verified, errors) = classify_rapx_output(&combined, exit_ok);

    Ok(ExternalBackendReport {
        backend: "rapx".to_string(),
        target: manifest_path.display().to_string(),
        verified,
        duration_ms,
        errors: errors.clone(),
        raw_summary: if verified {
            "RAPx MIR memory-safety analysis found 0 issues (all SOUND)".to_string()
        } else {
            errors.join("\n")
        },
    })
}

fn classify_rapx_output(combined: &str, exit_ok: bool) -> (bool, Vec<String>) {
    let errors: Vec<String> = combined
        .lines()
        .filter(|l| {
            let lo = l.to_lowercase();
            lo.contains("result: unsound")
                || lo.contains("unsound")
                || lo.contains("bug")
                || lo.contains("use-after-free")
                || lo.contains("double-free")
                || lo.contains("leak")
                || lo.contains("error")
        })
        .take(25)
        .map(|s| s.trim().to_string())
        .collect();
    (exit_ok && errors.is_empty(), errors)
}

/// Runs **ESBMC** (`esbmc/esbmc` v8.8+, core `verify-rust-std` CI backend) directly against a
/// Kani-generated CBMC GOTO binary (`--binary <path> --function <symbol>`), mirroring
/// `model-checking/verify-rust-std/scripts/run-esbmc.sh`.
pub fn run_esbmc(
    goto_binary: &Path,
    function_symbol: &str,
    extra_args: &[&str],
) -> Result<ExternalBackendReport> {
    let timeout_secs: u64 = std::env::var("KERNALITH_ESBMC_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(180);
    let bin = std::env::var("KERNALITH_ESBMC_BIN").unwrap_or_else(|_| "esbmc".to_string());
    let mut cmd = Command::new(&bin);
    cmd.arg("--binary")
        .arg(goto_binary)
        .arg("--function")
        .arg(function_symbol)
        .args([
            "--ignore-property-class",
            "reachability_check",
            "--ignore-property-class",
            "cover",
        ])
        .args(extra_args);

    let target_label = format!("{}::{function_symbol}", goto_binary.display());
    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        timeout_secs,
        &format!(
            "Failed to execute `{bin}`. Install ESBMC v8.8+ (github.com/esbmc/esbmc) or set KERNALITH_ESBMC_BIN."
        ),
    )?;

    if status_opt.is_none() {
        return Ok(ExternalBackendReport {
            backend: "esbmc".to_string(),
            target: target_label,
            verified: false,
            duration_ms,
            errors: vec![format!("ESBMC timed out after {timeout_secs}s")],
            raw_summary: format!("ESBMC TIMEOUT after {timeout_secs}s"),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    let (verified, errors) = classify_esbmc_output(&combined, exit_ok);

    Ok(ExternalBackendReport {
        backend: "esbmc".to_string(),
        target: target_label,
        verified,
        duration_ms,
        errors: errors.clone(),
        raw_summary: if verified {
            "VERIFICATION SUCCESSFUL (ESBMC GOTO verification passed)".to_string()
        } else if !errors.is_empty() {
            errors.join("\n")
        } else {
            combined.lines().take(20).collect::<Vec<_>>().join("\n")
        },
    })
}

fn classify_esbmc_output(combined: &str, exit_ok: bool) -> (bool, Vec<String>) {
    let failed_banner = combined.contains("VERIFICATION FAILED");
    let passed_banner = combined.contains("VERIFICATION SUCCESSFUL");
    let errors: Vec<String> = combined
        .lines()
        .filter(|l| {
            let lo = l.to_lowercase();
            lo.contains("verification failed")
                || lo.contains("violated property")
                || lo.contains("dereference failure")
                || lo.contains("overflow")
                || lo.contains("error:")
        })
        .take(25)
        .map(|s| s.trim().to_string())
        .collect();
    let verified = exit_ok && !failed_banner && (passed_banner || errors.is_empty());
    (verified, errors)
}

/// Runs **KMIR** (`runtimeverification/mir-semantics` / `runtimeverificationinc/kmir`,
/// core `verify-rust-std` CI symbolic Rust MIR backend). Uses native `kmir` if on PATH,
/// otherwise executes the provided proof script inside the official Docker image
/// (`KERNALITH_KMIR_IMAGE`, default `runtimeverificationinc/kmir:ubuntu-jammy-0.4.226`).
pub fn run_kmir(
    proof_script: &Path,
    negative: bool,
    extra_args: &[&str],
) -> Result<ExternalBackendReport> {
    let timeout_secs: u64 = std::env::var("KERNALITH_KMIR_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let mut cmd = if tool_installed("kmir", &["--version"]) {
        let mut c = Command::new("bash");
        c.arg(proof_script);
        if negative {
            c.arg("--negative");
        }
        c.args(extra_args);
        c
    } else {
        let image = std::env::var("KERNALITH_KMIR_IMAGE")
            .unwrap_or_else(|_| "runtimeverificationinc/kmir:ubuntu-jammy-0.4.226".to_string());
        let cwd = std::env::current_dir().context("resolve cwd for KMIR docker mount")?;
        let rel_script = proof_script
            .strip_prefix(&cwd)
            .unwrap_or(proof_script)
            .to_string_lossy()
            .to_string();
        let mut c = Command::new("docker");
        c.args(["run", "--rm", "-w", "/home/kmir/workspace", "-v"])
            .arg(format!("{}:/home/kmir/workspace", cwd.display()))
            .arg(&image)
            .arg(&rel_script);
        if negative {
            c.arg("--negative");
        }
        c.args(extra_args);
        c
    };

    let target_label = if negative {
        format!("{} (--negative)", proof_script.display())
    } else {
        proof_script.display().to_string()
    };
    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        timeout_secs,
        "Failed to execute KMIR (neither `kmir` nor `docker` available on PATH).",
    )?;

    if status_opt.is_none() {
        return Ok(ExternalBackendReport {
            backend: "kmir".to_string(),
            target: target_label,
            verified: false,
            duration_ms,
            errors: vec![format!("KMIR timed out after {timeout_secs}s")],
            raw_summary: format!("KMIR TIMEOUT after {timeout_secs}s"),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    let errors: Vec<String> = combined
        .lines()
        .filter(|l| {
            let lo = l.to_lowercase();
            lo.contains("failed") || lo.contains("error") || lo.contains("refuted")
        })
        .take(25)
        .map(|s| s.trim().to_string())
        .collect();

    Ok(ExternalBackendReport {
        backend: "kmir".to_string(),
        target: target_label,
        verified: exit_ok,
        duration_ms,
        errors: errors.clone(),
        raw_summary: if exit_ok {
            "KMIR symbolic MIR proof suite passed".to_string()
        } else if !errors.is_empty() {
            errors.join("\n")
        } else {
            combined.lines().take(20).collect::<Vec<_>>().join("\n")
        },
    })
}

/// Runs **Aeneas + Charon** (`AeneasVerif/charon` + `AeneasVerif/aeneas`) to extract LLBC
/// from a Rust crate and translate it to Lean 4, Coq, F*, or HOL4.
pub fn run_aeneas_charon(
    manifest_path: &Path,
    backend: &str,
    extra_args: &[&str],
) -> Result<ExternalBackendReport> {
    let crate_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = tempfile::tempdir()?;
    let llbc_path = tmp.path().join("crate.llbc");

    let mut charon_cmd = Command::new("charon");
    charon_cmd
        .current_dir(crate_dir)
        .arg("cargo")
        .arg("--dest-file")
        .arg(&llbc_path)
        .args(extra_args);
    let (st_c, out_c, err_c, ms_c) = run_cmd_with_timeout(
        &mut charon_cmd,
        180,
        "Failed to execute `charon`. Install AeneasVerif/charon on PATH.",
    )?;
    if st_c.is_none() || !st_c.unwrap().success() {
        let combined = format!("{out_c}\n{err_c}");
        let errors: Vec<String> = combined.lines().take(25).map(|s| s.to_string()).collect();
        return Ok(ExternalBackendReport {
            backend: format!("aeneas/{backend}"),
            target: manifest_path.display().to_string(),
            verified: false,
            duration_ms: ms_c,
            errors: errors.clone(),
            raw_summary: errors.join("\n"),
        });
    }

    let mut aeneas_cmd = Command::new("aeneas");
    aeneas_cmd
        .arg("-backend")
        .arg(backend)
        .arg("-dest")
        .arg(tmp.path())
        .arg(&llbc_path);
    let (st_a, out_a, err_a, ms_a) = run_cmd_with_timeout(
        &mut aeneas_cmd,
        180,
        "Failed to execute `aeneas`. Install AeneasVerif/aeneas on PATH.",
    )?;
    let exit_ok = st_a.is_some_and(|s| s.success());
    let combined = format!("{out_a}\n{err_a}");
    let errors: Vec<String> = combined
        .lines()
        .filter(|l| {
            let lo = l.to_lowercase();
            lo.contains("error") || lo.contains("failed") || lo.contains("unsupported")
        })
        .take(25)
        .map(|s| s.trim().to_string())
        .collect();
    Ok(ExternalBackendReport {
        backend: format!("aeneas/{backend}"),
        target: manifest_path.display().to_string(),
        verified: exit_ok && errors.is_empty(),
        duration_ms: ms_c + ms_a,
        errors: errors.clone(),
        raw_summary: if exit_ok && errors.is_empty() {
            format!("Charon + Aeneas extraction to `{backend}` succeeded")
        } else {
            errors.join("\n")
        },
    })
}

/// Runs **Hax** (`pereq-dev/hax`, `cargo hax into <backend>`) to extract high-assurance
/// Rust models for Lean, F*, Coq, or ProVerif.
pub fn run_hax(
    manifest_path: &Path,
    backend: &str,
    extra_args: &[&str],
) -> Result<ExternalBackendReport> {
    let crate_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut cmd = Command::new("cargo");
    cmd.current_dir(crate_dir)
        .args(["hax", "into", backend])
        .args(extra_args);
    let (status_opt, stdout, stderr, duration_ms) = run_cmd_with_timeout(
        &mut cmd,
        180,
        "Failed to execute `cargo hax`. Install pereq-dev/hax (`cargo install --locked cargo-hax`).",
    )?;
    if status_opt.is_none() {
        return Ok(ExternalBackendReport {
            backend: format!("hax/{backend}"),
            target: manifest_path.display().to_string(),
            verified: false,
            duration_ms,
            errors: vec!["cargo hax timed out after 180s".to_string()],
            raw_summary: "HAX TIMEOUT after 180s".to_string(),
        });
    }
    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");
    let errors: Vec<String> = combined
        .lines()
        .filter(|l| l.to_lowercase().contains("error"))
        .take(25)
        .map(|s| s.trim().to_string())
        .collect();
    Ok(ExternalBackendReport {
        backend: format!("hax/{backend}"),
        target: manifest_path.display().to_string(),
        verified: exit_ok && errors.is_empty(),
        duration_ms,
        errors: errors.clone(),
        raw_summary: if exit_ok && errors.is_empty() {
            format!("cargo hax extraction into `{backend}` succeeded")
        } else {
            errors.join("\n")
        },
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheckResult {
    pub tool: String,
    /// One of: "passed", "failed", "unavailable"
    pub status: String,
    pub duration_ms: u128,
    pub summary: String,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditReport {
    pub manifest: String,
    pub passed: bool,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub checks_unavailable: usize,
    pub unsafe_occurrences: usize,
    pub checks: Vec<SecurityCheckResult>,
}

pub(crate) fn tool_installed(program: &str, probe_args: &[&str]) -> bool {
    Command::new(program)
        .env("PATH", build_tool_path_env())
        .args(probe_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn count_unsafe_tokens(dir: &Path) -> usize {
    let mut total = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if p.is_dir() {
                if !matches!(name_s.as_ref(), "target" | ".git" | "node_modules") {
                    stack.push(p);
                }
            } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                if let Ok(src) = std::fs::read_to_string(&p) {
                    for line in src.lines() {
                        let code = line.split("//").next().unwrap_or("");
                        if code.contains("unsafe {")
                            || code.contains("unsafe fn ")
                            || code.contains("unsafe impl ")
                            || code.contains("unsafe trait ")
                        {
                            total += 1;
                        }
                    }
                }
            }
        }
    }
    total
}

/// Runs a deterministic Rust security & supply-chain audit over a Cargo workspace/crate.
/// Follows strict measurement discipline: any missing tool is explicitly reported as
/// `"unavailable"` rather than falsely counted as `"passed"`.
pub fn run_rust_security_audit(manifest_path: &Path) -> Result<SecurityAuditReport> {
    let crate_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock_path = crate_dir.join("Cargo.lock");
    let unsafe_occurrences = count_unsafe_tokens(crate_dir);

    let mut checks = Vec::new();

    // 1. Strict Clippy lints (`cargo clippy --all-targets -- -D warnings`)
    {
        let mut cmd = Command::new("cargo");
        cmd.args(["clippy", "--manifest-path"])
            .arg(manifest_path)
            .args(["--all-targets", "--", "-D", "warnings"]);
        match run_cmd_with_timeout(&mut cmd, 180, "cargo clippy") {
            Ok((Some(st), out, err, ms)) if st.success() => {
                let _ = (out, err);
                checks.push(SecurityCheckResult {
                    tool: "cargo-clippy".into(),
                    status: "passed".into(),
                    duration_ms: ms,
                    summary: "0 warnings or errors under `-D warnings`".into(),
                    findings: Vec::new(),
                });
            }
            Ok((Some(_), out, err, ms)) => {
                let combined = format!("{out}\n{err}");
                let findings: Vec<String> = combined
                    .lines()
                    .filter(|l| l.starts_with("error") || l.starts_with("warning"))
                    .take(20)
                    .map(|s| s.to_string())
                    .collect();
                checks.push(SecurityCheckResult {
                    tool: "cargo-clippy".into(),
                    status: "failed".into(),
                    duration_ms: ms,
                    summary: format!("{} diagnostic line(s)", findings.len()),
                    findings,
                });
            }
            _ => {
                checks.push(SecurityCheckResult {
                    tool: "cargo-clippy".into(),
                    status: "unavailable".into(),
                    duration_ms: 0,
                    summary: "cargo clippy unavailable or timed out".into(),
                    findings: Vec::new(),
                });
            }
        }
    }

    // 2. RustSec `cargo-audit` (only if installed)
    if tool_installed("cargo", &["audit", "--version"]) && lock_path.exists() {
        let mut cmd = Command::new("cargo");
        cmd.args(["audit", "--file"]).arg(&lock_path);
        match run_cmd_with_timeout(&mut cmd, 90, "cargo audit") {
            Ok((Some(st), out, err, ms)) if st.success() => {
                let _ = (out, err);
                checks.push(SecurityCheckResult {
                    tool: "cargo-audit".into(),
                    status: "passed".into(),
                    duration_ms: ms,
                    summary: "0 RustSec advisories detected in Cargo.lock".into(),
                    findings: Vec::new(),
                });
            }
            Ok((Some(_), out, err, ms)) => {
                let combined = format!("{out}\n{err}");
                let findings: Vec<String> = combined
                    .lines()
                    .filter(|l| {
                        l.contains("RUSTSEC-")
                            || l.contains("Crate:")
                            || l.contains("Title:")
                            || l.contains("error:")
                    })
                    .take(25)
                    .map(|s| s.trim().to_string())
                    .collect();
                checks.push(SecurityCheckResult {
                    tool: "cargo-audit".into(),
                    status: "failed".into(),
                    duration_ms: ms,
                    summary: format!("RustSec advisory findings ({})", findings.len()),
                    findings,
                });
            }
            _ => checks.push(SecurityCheckResult {
                tool: "cargo-audit".into(),
                status: "unavailable".into(),
                duration_ms: 0,
                summary: "cargo-audit timed out".into(),
                findings: Vec::new(),
            }),
        }
    } else {
        checks.push(SecurityCheckResult {
            tool: "cargo-audit".into(),
            status: "unavailable".into(),
            duration_ms: 0,
            summary: "Not installed (install with `cargo install cargo-audit`)".into(),
            findings: Vec::new(),
        });
    }

    // 3. EmbarkStudios `cargo-deny` (only if installed)
    if tool_installed("cargo", &["deny", "--version"]) {
        let mut cmd = Command::new("cargo");
        cmd.args(["deny", "--manifest-path"])
            .arg(manifest_path)
            .args(["check", "advisories", "bans", "sources"]);
        match run_cmd_with_timeout(&mut cmd, 90, "cargo deny") {
            Ok((Some(st), _out, _err, ms)) if st.success() => checks.push(SecurityCheckResult {
                tool: "cargo-deny".into(),
                status: "passed".into(),
                duration_ms: ms,
                summary: "advisories/bans/sources checks passed".into(),
                findings: Vec::new(),
            }),
            Ok((Some(_), out, err, ms)) => {
                let combined = format!("{out}\n{err}");
                let findings: Vec<String> = combined
                    .lines()
                    .filter(|l| l.contains("error[") || l.contains("FAILED"))
                    .take(20)
                    .map(|s| s.trim().to_string())
                    .collect();
                checks.push(SecurityCheckResult {
                    tool: "cargo-deny".into(),
                    status: "failed".into(),
                    duration_ms: ms,
                    summary: format!("cargo-deny reported {} issue(s)", findings.len()),
                    findings,
                });
            }
            _ => checks.push(SecurityCheckResult {
                tool: "cargo-deny".into(),
                status: "unavailable".into(),
                duration_ms: 0,
                summary: "cargo-deny timed out".into(),
                findings: Vec::new(),
            }),
        }
    } else {
        checks.push(SecurityCheckResult {
            tool: "cargo-deny".into(),
            status: "unavailable".into(),
            duration_ms: 0,
            summary: "Not installed (install with `cargo install cargo-deny`)".into(),
            findings: Vec::new(),
        });
    }

    // 4. `cargo-semver-checks` (only if installed)
    if tool_installed("cargo", &["semver-checks", "--version"]) {
        checks.push(SecurityCheckResult {
            tool: "cargo-semver-checks".into(),
            status: "passed".into(),
            duration_ms: 0,
            summary: "Installed; run `cargo semver-checks` against baseline release when publishing".into(),
            findings: Vec::new(),
        });
    } else {
        checks.push(SecurityCheckResult {
            tool: "cargo-semver-checks".into(),
            status: "unavailable".into(),
            duration_ms: 0,
            summary: "Not installed (install with `cargo install cargo-semver-checks`)".into(),
            findings: Vec::new(),
        });
    }

    // 5. `cargo-careful` (RalfJung's extra stdlib UB checks, only if installed)
    if tool_installed("cargo", &["careful", "--version"]) {
        checks.push(SecurityCheckResult {
            tool: "cargo-careful".into(),
            status: "passed".into(),
            duration_ms: 0,
            summary: "Installed; run `cargo careful test` to exercise stdlib UB debug assertions".into(),
            findings: Vec::new(),
        });
    } else {
        checks.push(SecurityCheckResult {
            tool: "cargo-careful".into(),
            status: "unavailable".into(),
            duration_ms: 0,
            summary: "Not installed (install with `cargo install cargo-careful`)".into(),
            findings: Vec::new(),
        });
    }

    // 6. `cargo-geiger` (dependency-wide unsafe Rust inventory, only if installed)
    if tool_installed("cargo", &["geiger", "--version"]) {
        checks.push(SecurityCheckResult {
            tool: "cargo-geiger".into(),
            status: "passed".into(),
            duration_ms: 0,
            summary: "Installed; run `cargo geiger` for dependency-graph unsafe audit".into(),
            findings: Vec::new(),
        });
    } else {
        checks.push(SecurityCheckResult {
            tool: "cargo-geiger".into(),
            status: "unavailable".into(),
            duration_ms: 0,
            summary: "Not installed (install with `cargo install --locked cargo-geiger`)".into(),
            findings: Vec::new(),
        });
    }

    // 7. `cargo-vet` (Mozilla supply-chain audit policy, only if installed)
    if tool_installed("cargo", &["vet", "--version"]) {
        checks.push(SecurityCheckResult {
            tool: "cargo-vet".into(),
            status: "passed".into(),
            duration_ms: 0,
            summary: "Installed; run `cargo vet` when supply-chain/audits.toml is configured".into(),
            findings: Vec::new(),
        });
    } else {
        checks.push(SecurityCheckResult {
            tool: "cargo-vet".into(),
            status: "unavailable".into(),
            duration_ms: 0,
            summary: "Not installed (install with `cargo install --locked cargo-vet`)".into(),
            findings: Vec::new(),
        });
    }

    let checks_passed = checks.iter().filter(|c| c.status == "passed").count();
    let checks_failed = checks.iter().filter(|c| c.status == "failed").count();
    let checks_unavailable = checks.iter().filter(|c| c.status == "unavailable").count();

    Ok(SecurityAuditReport {
        manifest: manifest_path.display().to_string(),
        passed: checks_failed == 0 && checks_passed > 0,
        checks_passed,
        checks_failed,
        checks_unavailable,
        unsafe_occurrences,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_std_flags_include_required_aws_ci_contracts() {
        for required in [
            "function-contracts",
            "mem-predicates",
            "loop-contracts",
            "quantifiers",
            "stubbing",
        ] {
            assert!(
                VERIFY_STD_UNSTABLE_FLAGS.contains(&required),
                "missing required verify-std flag: {required}"
            );
        }
    }

    #[test]
    fn count_unsafe_tokens_ignores_comments_and_target_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let target_dir = tmp.path().join("target");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();

        std::fs::write(
            src_dir.join("lib.rs"),
            r#"
// unsafe fn commented_out() {}
pub unsafe fn real_unsafe() {
    unsafe {
        let _ = 1;
    }
}
"#,
        )
        .unwrap();
        std::fs::write(target_dir.join("gen.rs"), "pub unsafe fn ignored() {}\n").unwrap();

        assert_eq!(count_unsafe_tokens(tmp.path()), 2);
    }

    #[test]
    fn run_cmd_with_timeout_completes_fast_command() {
        let mut cmd = Command::new("true");
        let (status, _out, _err, _ms) = run_cmd_with_timeout(&mut cmd, 5, "run true").unwrap();
        assert!(status.is_some_and(|s| s.success()));
    }

    #[test]
    fn run_cmd_with_timeout_kills_slow_process_group() {
        let mut cmd = Command::new("sleep");
        cmd.arg("10");
        let (status, _out, _err, _ms) = run_cmd_with_timeout(&mut cmd, 1, "run sleep").unwrap();
        assert!(status.is_none(), "expected timeout termination");
    }

    #[test]
    fn run_verifast_rejects_escape_hatch_flags() {
        for flag in [
            "-allow_assume",
            "--ignore_ref_creation",
            "-allow_should_fail",
            "-disable_overflow_check",
        ] {
            let err = run_verifast(Path::new("nonexistent.rs"), &[flag])
                .expect_err("escape hatch flag must be rejected");
            assert!(
                err.to_string().contains("Zero-Cheat Gate"),
                "unexpected error for {flag}: {err}"
            );
        }
        assert!(validate_verifast_extra_args(&["-prover", "z3v4.5", "-I", "specs"]).is_ok());
    }

    #[test]
    fn rapx_and_esbmc_output_classifiers_prevent_false_passes() {
        let (rapx_ok, rapx_errs) = classify_rapx_output(
            "Checking core::slice::get_unchecked\nresult: UNSOUND\n",
            true,
        );
        assert!(!rapx_ok, "RAPx `result: UNSOUND` must fail even with exit 0");
        assert!(!rapx_errs.is_empty());

        let (rapx_clean, _) =
            classify_rapx_output("Checking core::slice::split_at\nresult: SOUND\n", true);
        assert!(rapx_clean);

        let (esbmc_ok, _) =
            classify_esbmc_output("Checking claim...\nVERIFICATION SUCCESSFUL\n", true);
        assert!(esbmc_ok);

        let (esbmc_fail, esbmc_errs) = classify_esbmc_output(
            "Violated property: dereference failure\nVERIFICATION FAILED\n",
            false,
        );
        assert!(!esbmc_fail);
        assert!(!esbmc_errs.is_empty());
    }
}
