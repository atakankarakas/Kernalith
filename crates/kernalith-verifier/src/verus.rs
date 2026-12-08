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
    LoopInvariantFailed,
    TerminationDecreasesFailed,
    Z3QuantifierTimeout,
    GhostBorrowError,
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

/// Runs `verus --rlimit <rlimit>` with a hard wall-clock timeout (default 30s)
/// and classifies Z3 profiler hotspots & assertion failures into structured CEGIS classes.
pub fn run_verus(
    file_path: &Path,
    target_fn: Option<&str>,
    rlimit: u32,
    verus_bin: Option<&Path>,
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
        .arg("--rlimit")
        .arg(rlimit.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(f) = target_fn {
        cmd.arg("--verify-function").arg(f);
    }
    cmd.arg(file_path);

    let mut child = cmd
        .spawn()
        .context("Failed to execute `verus`. Install Verus or set KERNALITH_VERUS_BIN.")?;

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
        &combined,
        exit_ok,
        duration_ms,
    ))
}

pub fn parse_verus_output(
    file: &str,
    target_fn: Option<&str>,
    rlimit: u32,
    combined: &str,
    exit_ok: bool,
    duration_ms: u128,
) -> VerusReport {
    let summary_re = Regex::new(r"verification results::\s+(\d+)\s+verified,\s+(\d+)\s+errors").unwrap();
    let mut verified_count = 0usize;
    let mut errors_count = 0usize;

    if let Some(cap) = summary_re.captures(combined) {
        verified_count = cap[1].parse().unwrap_or(0);
        errors_count = cap[2].parse().unwrap_or(0);
    }

    let mut diagnostics = Vec::new();
    for line in combined.lines() {
        let lower = line.to_lowercase();
        let class = if lower.contains("postcondition not satisfied") {
            Some(VerusFailureClass::PostconditionFailed)
        } else if lower.contains("precondition not satisfied") {
            Some(VerusFailureClass::PreconditionFailed)
        } else if lower.contains("invariant not satisfied") {
            Some(VerusFailureClass::LoopInvariantFailed)
        } else if lower.contains("decreases") && lower.contains("not satisfied") {
            Some(VerusFailureClass::TerminationDecreasesFailed)
        } else if lower.contains("rlimit") || lower.contains("timed out") {
            Some(VerusFailureClass::Z3QuantifierTimeout)
        } else if lower.contains("mode") || lower.contains("ghost") && lower.contains("error") {
            Some(VerusFailureClass::GhostBorrowError)
        } else {
            None
        };

        if let Some(c) = class {
            diagnostics.push(VerusDiagnostic {
                class: c,
                message: line.trim().to_string(),
                span: None,
            });
        }
    }

    // Parse top quantifier instantiation hotspots from Verus profiler output
    let qi_re = Regex::new(r"([A-Za-z0-9_:$<>]+):\s+(\d+)\s+instantiations").unwrap();
    let mut z3_hotspots = Vec::new();
    for cap in qi_re.captures_iter(combined) {
        if let Ok(count) = cap[2].parse::<u64>() {
            z3_hotspots.push(Z3Hotspot {
                quantifier: cap[1].to_string(),
                instantiations: count,
            });
        }
    }
    z3_hotspots.sort_by_key(|a| std::cmp::Reverse(a.instantiations));
    z3_hotspots.truncate(5);

    let verified = exit_ok && errors_count == 0 && verified_count > 0;
    let lines: Vec<&str> = combined.lines().collect();
    let mut summary_lines = Vec::new();
    // Put concrete error blocks FIRST so CEGIS always sees the exact failing assertion/span
    for (idx, l) in lines.iter().enumerate() {
        if l.starts_with("error") {
            let end = (idx + 9).min(lines.len());
            for s in &lines[idx..end] {
                summary_lines.push((*s).to_string());
            }
            summary_lines.push(String::new());
            if summary_lines.len() >= 40 {
                break;
            }
        }
    }
    for l in &lines {
        if l.contains("verification results::") {
            summary_lines.push((*l).to_string());
        }
    }
    let raw_summary = summary_lines.join("\n");

    VerusReport {
        file: file.to_string(),
        target_fn: target_fn.map(|s| s.to_string()),
        rlimit,
        verified,
        duration_ms,
        verified_count,
        errors_count,
        diagnostics,
        z3_hotspots,
        raw_summary,
    }
}
