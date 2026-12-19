use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerusFailureClass {
    PostconditionFailed,
    PreconditionFailed,
    AssertionFailed,
    LoopInvariantFailed,
    TerminationDecreasesFailed,
    Z3QuantifierTimeout,
    TriggerInferenceError,
    GhostBorrowError,
    SyntaxOrTypeError,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerusDiagnostic {
    pub class: VerusFailureClass,
    pub message: String,
    pub span: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Z3Hotspot {
    pub quantifier: String,
    pub instantiations: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerusReport {
    pub file: String,
    pub target_fn: Option<String>,
    pub rlimit: u32,
    pub verified: bool,
    pub duration_ms: u128,
    pub verified_count: usize,
    pub errors_count: usize,
    pub total_quantifier_instantiations: u64,
    pub diagnostics: Vec<VerusDiagnostic>,
    pub z3_hotspots: Vec<Z3Hotspot>,
    pub raw_summary: String,
}

fn build_cargo_path_env() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    let cargo_bin = format!("{home}/.cargo/bin");
    let current = std::env::var("PATH").unwrap_or_default();
    if current.split(':').any(|p| p == cargo_bin) {
        current
    } else {
        format!("{cargo_bin}:{current}")
    }
}

/// Runs `verus --output-json --profile --rlimit <rlimit>` with a hard wall-clock timeout
/// (default 30s, configurable via `KERNALITH_VERUS_TIMEOUT_SECS`) and parses structured JSON
/// verification counts, span-localized diagnostics, and Z3 quantifier instantiation hotspots.
pub fn run_verus(
    file_path: &Path,
    target_fn: Option<&str>,
    rlimit: u32,
    verus_bin: Option<&Path>,
) -> Result<VerusReport> {
    run_verus_with_opts(file_path, target_fn, rlimit, verus_bin, false)
}

/// Extended Verus runner allowing `--profile-all --verify-root` for deep Z3 quantifier profiling
/// on single-file targets or `--verify-function` isolated subgoal checks.
pub fn run_verus_with_opts(
    file_path: &Path,
    target_fn: Option<&str>,
    rlimit: u32,
    verus_bin: Option<&Path>,
    profile_all_root: bool,
) -> Result<VerusReport> {
    let timeout_secs: u64 = std::env::var("KERNALITH_VERUS_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    let started = Instant::now();
    let bin = verus_bin
        .map(|p| p.to_path_buf())
        .or_else(|| std::env::var("KERNALITH_VERUS_BIN").ok().map(std::path::PathBuf::from))
        .unwrap_or_else(|| Path::new("verus").to_path_buf());

    let mut cmd = Command::new(&bin);
    cmd.env("PATH", build_cargo_path_env())
        .arg("--output-json")
        .arg("--rlimit")
        .arg(rlimit.to_string())
        .arg("--multiple-errors")
        .arg("5")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if profile_all_root {
        cmd.arg("--profile-all").arg("--verify-root");
    } else {
        cmd.arg("--profile");
    }

    if let Some(f) = target_fn {
        cmd.arg("--verify-function").arg(f);
        if !profile_all_root {
            cmd.arg("--verify-root");
        }
    }
    cmd.arg(file_path);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .context("Failed to execute `verus`. Install Verus or set KERNALITH_VERUS_BIN.")?;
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
            // Kill the ENTIRE process group (`verus` -> `z3`) so Z3 never orphans on timeout!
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

    if status_opt.is_none() {
        return Ok(VerusReport {
            file: file_path.display().to_string(),
            target_fn: target_fn.map(|s| s.to_string()),
            rlimit,
            verified: false,
            duration_ms,
            verified_count: 0,
            errors_count: 1,
            total_quantifier_instantiations: 0,
            diagnostics: vec![VerusDiagnostic {
                class: VerusFailureClass::Z3QuantifierTimeout,
                message: format!(
                    "Verus/Z3 wall-clock timeout after {timeout_secs}s — split complex proof into smaller `assert(...) by {{ ... }}` sub-goals or invoke a `vstd` lemma."
                ),
                span: None,
            }],
            z3_hotspots: Vec::new(),
            raw_summary: format!("VERUS TIMEOUT after {timeout_secs}s"),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");

    Ok(parse_verus_output(
        &file_path.display().to_string(),
        target_fn,
        rlimit,
        &stdout,
        &combined,
        exit_ok,
        duration_ms,
    ))
}

fn extract_json_counts(stdout: &str) -> Option<(usize, usize, bool)> {
    // Verus `--output-json` prints a top-level JSON object on stdout
    let start = stdout.find('{')?;
    let end = stdout.rfind('}')?;
    if end <= start {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(&stdout[start..=end]).ok()?;
    let vr = val.get("verification-results")?;
    let verified = vr.get("verified").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let errors = vr.get("errors").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let encountered_err = vr
        .get("encountered-error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || vr
            .get("encountered-vir-error")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    Some((verified, errors, encountered_err))
}

pub fn parse_verus_output(
    file: &str,
    target_fn: Option<&str>,
    rlimit: u32,
    stdout: &str,
    combined: &str,
    exit_ok: bool,
    duration_ms: u128,
) -> VerusReport {
    let mut verified_count = 0usize;
    let mut errors_count = 0usize;
    let mut encountered_err = false;

    if let Some((v, e, enc)) = extract_json_counts(stdout) {
        verified_count = v;
        errors_count = e;
        encountered_err = enc;
    } else {
        let summary_re =
            Regex::new(r"verification results::\s+(\d+)\s+verified,\s+(\d+)\s+errors").unwrap();
        if let Some(cap) = summary_re.captures(combined) {
            verified_count = cap[1].parse().unwrap_or(0);
            errors_count = cap[2].parse().unwrap_or(0);
        }
    }

    let lines: Vec<&str> = combined.lines().collect();
    let mut diagnostics = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_lowercase();
        if lower.trim_start().starts_with("note:") {
            continue;
        }
        let class = if lower.contains("postcondition not satisfied") {
            Some(VerusFailureClass::PostconditionFailed)
        } else if lower.contains("precondition not satisfied") {
            Some(VerusFailureClass::PreconditionFailed)
        } else if lower.contains("assertion failed") {
            Some(VerusFailureClass::AssertionFailed)
        } else if lower.contains("invariant not satisfied") {
            Some(VerusFailureClass::LoopInvariantFailed)
        } else if lower.contains("decreases") && lower.contains("not satisfied") {
            Some(VerusFailureClass::TerminationDecreasesFailed)
        } else if lower.contains("rlimit") || lower.contains("timed out") {
            Some(VerusFailureClass::Z3QuantifierTimeout)
        } else if lower.contains("could not automatically infer triggers") {
            Some(VerusFailureClass::TriggerInferenceError)
        } else if lower.contains("cannot call function with mode")
            || lower.contains("mode mismatch")
            || lower.contains("expression has mode")
            || lower.contains("cannot be read in mode")
            || (lower.contains("ghost") && lower.contains("error"))
        {
            Some(VerusFailureClass::GhostBorrowError)
        } else if lower.starts_with("error[e") {
            Some(VerusFailureClass::SyntaxOrTypeError)
        } else {
            None
        };

        if let Some(c) = class {
            // Grab the `--> file:line:col` span line right after the error header if present
            let span = lines
                .get(idx + 1)
                .and_then(|next| next.trim().strip_prefix("--> "))
                .map(|s| s.to_string());
            diagnostics.push(VerusDiagnostic {
                class: c,
                message: line.trim().to_string(),
                span,
            });
        }
    }

    // Parse total quantifier instantiations & top quantifier hotspots from Verus `--profile` output
    let total_qi_re =
        Regex::new(r"Observed\s+(\d+)\s+total instantiations of user-level quantifiers").unwrap();
    let total_quantifier_instantiations = total_qi_re
        .captures(combined)
        .and_then(|c| c[1].parse::<u64>().ok())
        .unwrap_or(0);

    let qi_re = Regex::new(
        r"(?:([A-Za-z0-9_:$<>.-]+):\s+(\d+)\s+instantiations|(\d+)\s+instantiations\s+for\s+([^\n]+))",
    )
    .unwrap();
    let mut z3_hotspots = Vec::new();
    for cap in qi_re.captures_iter(combined) {
        if let (Some(q), Some(cnt)) = (cap.get(1), cap.get(2)) {
            if let Ok(count) = cnt.as_str().parse::<u64>() {
                z3_hotspots.push(Z3Hotspot {
                    quantifier: q.as_str().trim().to_string(),
                    instantiations: count,
                });
            }
        } else if let (Some(cnt), Some(q)) = (cap.get(3), cap.get(4)) {
            if let Ok(count) = cnt.as_str().parse::<u64>() {
                z3_hotspots.push(Z3Hotspot {
                    quantifier: q.as_str().trim().to_string(),
                    instantiations: count,
                });
            }
        }
    }
    z3_hotspots.sort_by_key(|a| std::cmp::Reverse(a.instantiations));
    z3_hotspots.truncate(5);

    let verified = exit_ok && !encountered_err && errors_count == 0 && verified_count > 0;

    let mut summary_lines = Vec::new();
    for (idx, l) in lines.iter().enumerate() {
        if l.starts_with("error") {
            let end = (idx + 9).min(lines.len());
            for s in &lines[idx..end] {
                summary_lines.push((*s).to_string());
            }
            summary_lines.push(String::new());
            if summary_lines.len() >= 45 {
                break;
            }
        }
    }
    if !z3_hotspots.is_empty() {
        summary_lines.push("Z3 Quantifier Hotspots:".to_string());
        for h in &z3_hotspots {
            summary_lines.push(format!("  - {} ({} instantiations)", h.quantifier, h.instantiations));
        }
    }
    summary_lines.push(format!(
        "verification results:: {verified_count} verified, {errors_count} errors"
    ));
    let raw_summary = summary_lines.join("\n");

    VerusReport {
        file: file.to_string(),
        target_fn: target_fn.map(|s| s.to_string()),
        rlimit,
        verified,
        duration_ms,
        verified_count,
        errors_count,
        total_quantifier_instantiations,
        diagnostics,
        z3_hotspots,
        raw_summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verus_json_and_profile_hotspots() {
        let stdout = r#"
{
  "verification-results": {
    "encountered-error": true,
    "encountered-vir-error": false,
    "verified": 2,
    "errors": 1
  }
}
"#;
        let combined = r#"
error: postcondition not satisfied
  --> test.rs:10:13
note: Observed 1420 total instantiations of user-level quantifiers
vstd::seq_lib::lemma_foo: 980 instantiations
"#;
        let rep = parse_verus_output("test.rs", None, 20, stdout, combined, false, 150);
        assert!(!rep.verified);
        assert_eq!(rep.verified_count, 2);
        assert_eq!(rep.errors_count, 1);
        assert_eq!(rep.total_quantifier_instantiations, 1420);
        assert_eq!(rep.z3_hotspots.len(), 1);
        assert_eq!(rep.z3_hotspots[0].instantiations, 980);
        assert_eq!(rep.diagnostics[0].span.as_deref(), Some("test.rs:10:13"));
    }
}
