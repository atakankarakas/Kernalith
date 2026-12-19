use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KaniStatus {
    Verified,
    Failed,
    CompileError,
    VacuousCoverUnreachable,
    SolverTimeout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KaniFailure {
    pub check_name: String,
    pub status: String,
    pub description: String,
    pub location: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KaniReport {
    pub harness: String,
    pub status: KaniStatus,
    pub duration_ms: u128,
    pub total_checks: usize,
    pub failed_checks: usize,
    pub satisfied_covers: usize,
    pub unreachable_covers: usize,
    pub failures: Vec<KaniFailure>,
    pub concrete_playback: Option<String>,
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

/// Runs `cargo kani --manifest-path <manifest> --harness <harness> --concrete-playback=print`
/// with a hard solver timeout (default 35s, configurable via `KERNALITH_KANI_TIMEOUT_SECS`)
/// so unbounded symbolic division/modulo cannot hang autonomous proof search.
pub fn run_kani(manifest_path: &Path, harness: &str, extra_args: &[&str]) -> Result<KaniReport> {
    let timeout_secs: u64 = std::env::var("KERNALITH_KANI_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(35);
    let started = Instant::now();
    let mut cmd = Command::new("cargo");
    cmd.env("PATH", build_cargo_path_env())
        .arg("kani")
        .arg("--manifest-path")
        .arg(manifest_path)
        .arg("--harness")
        .arg(harness)
        .arg("-Z")
        .arg("concrete-playback")
        .arg("--concrete-playback=print")
        .args(extra_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .context("Failed to execute `cargo kani`. Run `kernalith doctor` to check setup.")?;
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
            // Kill the ENTIRE process group (`cargo` -> `cargo-kani` -> `cbmc`) so orphaned solvers
            // never leak CPU or hold stdout/stderr pipes open!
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
            failures: vec![KaniFailure {
                check_name: "solver.timeout".to_string(),
                status: "TIMEOUT".to_string(),
                description: format!(
                    "CBMC solver timed out after {timeout_secs}s (likely unbounded symbolic division/modulo or bitwidth explosion). Bound symbolic operands or use bitwise checks (e.g. `v & (align - 1) == 0` instead of `v % align == 0`)."
                ),
                location: None,
            }],
            concrete_playback: None,
            raw_summary: format!(
                "SOLVER TIMEOUT after {timeout_secs}s — bound symbolic inputs or avoid unbounded 64-bit `%`/`/` in CBMC."
            ),
        });
    }

    let exit_ok = status_opt.unwrap().success();
    let combined = format!("{stdout}\n{stderr}");

    Ok(parse_kani_output(harness, &combined, exit_ok, duration_ms))
}

pub fn parse_kani_output(
    harness: &str,
    combined: &str,
    exit_ok: bool,
    duration_ms: u128,
) -> KaniReport {
    let check_re = Regex::new(r"Check \d+:\s+([^\n]+)\n\s+- Status:\s+([A-Z]+)\n\s+- Description:\s+\x22([^\x22]+)\x22(?:\n\s+- Location:\s+([^\n]+))?").unwrap();

    let mut total_checks = 0usize;
    let mut failed_checks = 0usize;
    let mut satisfied_covers = 0usize;
    let mut unreachable_covers = 0usize;
    let mut failures = Vec::new();

    for cap in check_re.captures_iter(combined) {
        total_checks += 1;
        let check_name = cap[1].trim().to_string();
        let status = cap[2].trim().to_string();
        let description = cap[3].trim().to_string();
        let location = cap.get(4).map(|m| m.as_str().trim().to_string());

        let desc_lower = description.to_lowercase();
        let name_lower = check_name.to_lowercase();
        let is_cover = name_lower.contains(".cover.")
            || desc_lower.starts_with("cover property")
            || desc_lower.starts_with("cover:")
            || matches!(status.as_str(), "SATISFIED" | "UNSATISFIABLE");

        if is_cover {
            if status == "SATISFIED" {
                satisfied_covers += 1;
            } else if status == "UNSATISFIABLE" || status == "UNREACHABLE" || status == "FAILURE" {
                unreachable_covers += 1;
                failures.push(KaniFailure {
                    check_name,
                    status,
                    description,
                    location,
                });
            }
        } else if status == "FAILURE" || status == "UNDETERMINED" {
            failed_checks += 1;
            failures.push(KaniFailure {
                check_name,
                status,
                description,
                location,
            });
        }
    }

    // Fallback for `--output-format=terse` summary lines when full `Check N:` blocks are absent
    if total_checks == 0 {
        if let Ok(terse_checks_re) = Regex::new(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+failed") {
            if let Some(cap) = terse_checks_re.captures(combined) {
                failed_checks = cap[1].parse().unwrap_or(0);
                total_checks = cap[2].parse().unwrap_or(0);
            }
        }
        if let Ok(terse_cover_re) =
            Regex::new(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+cover properties satisfied")
        {
            if let Some(cap) = terse_cover_re.captures(combined) {
                let sat: usize = cap[1].parse().unwrap_or(0);
                let tot: usize = cap[2].parse().unwrap_or(0);
                satisfied_covers = sat;
                unreachable_covers = tot.saturating_sub(sat);
            }
        }
    }

    // Extract concrete playback snippet if Kani printed one
    let concrete_playback = combined
        .find("Concrete playback unit test")
        .map(|pos| combined[pos..].chars().take(1800).collect::<String>());

    let has_compile_err = combined.contains("error[E") || combined.contains("could not compile");

    let status = if has_compile_err && total_checks == 0 {
        KaniStatus::CompileError
    } else if unreachable_covers > 0 {
        // Anti-vacuous enforcement: if a cover! check is UNSATISFIABLE/UNREACHABLE,
        // the assumptions were contradictory!
        KaniStatus::VacuousCoverUnreachable
    } else if exit_ok
        && failed_checks == 0
        && combined.contains("VERIFICATION:- SUCCESSFUL")
    {
        KaniStatus::Verified
    } else {
        KaniStatus::Failed
    };

    let mut summary_lines = Vec::new();
    if status == KaniStatus::CompileError {
        let lines: Vec<&str> = combined.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if line.contains("error[E") || line.starts_with("error:") {
                let end = (idx + 7).min(lines.len());
                for l in &lines[idx..end] {
                    summary_lines.push((*l).to_string());
                }
                summary_lines.push(String::new());
            }
            if summary_lines.len() >= 45 {
                break;
            }
        }
    } else {
        for f in &failures {
            summary_lines.push(format!(
                "[{}] {} -> \"{}\" (at {})",
                f.status,
                f.check_name,
                f.description,
                f.location.as_deref().unwrap_or("unknown")
            ));
        }
        for l in combined.lines() {
            if l.contains("SUMMARY:")
                || l.contains("VERIFICATION:-")
                || l.contains("Failed Checks:")
            {
                summary_lines.push(l.to_string());
            }
        }
    }
    let raw_summary = summary_lines.join("\n");

    KaniReport {
        harness: harness.to_string(),
        status,
        duration_ms,
        total_checks,
        failed_checks,
        satisfied_covers,
        unreachable_covers,
        failures,
        concrete_playback,
        raw_summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unsatisfiable_cover_as_vacuous() {
        let sample = r#"
RESULTS:
Check 1: sneaky.assertion.1
         - Status: SUCCESS
         - Description: "assertion failed: x == 999"
         - Location: src/lib.rs:42:5

Check 2: sneaky.cover.1
         - Status: UNSATISFIABLE
         - Description: "cover property: true"
         - Location: src/lib.rs:41:5

VERIFICATION:- SUCCESSFUL
"#;
        let report = parse_kani_output("sneaky", sample, true, 120);
        assert_eq!(report.status, KaniStatus::VacuousCoverUnreachable);
        assert_eq!(report.unreachable_covers, 1);
    }

    #[test]
    fn does_not_misclassify_failed_assertion_mentioning_recover_as_cover() {
        let sample = r#"
RESULTS:
Check 1: discover_node.assertion.1
         - Status: FAILURE
         - Description: "assertion failed: recover_val == expected"
         - Location: src/lib.rs:88:9

VERIFICATION:- FAILED
"#;
        let report = parse_kani_output("discover_node", sample, false, 45);
        assert_eq!(report.status, KaniStatus::Failed);
        assert_eq!(report.failed_checks, 1);
        assert_eq!(report.unreachable_covers, 0);
        assert_eq!(report.failures.len(), 1);
    }

    #[test]
    fn parses_terse_kani_output_with_unsatisfied_cover() {
        let sample = r#"
VERIFICATION RESULT:
 ** 0 of 12 failed
 ** 1 of 3 cover properties satisfied

VERIFICATION:- SUCCESSFUL
"#;
        let report = parse_kani_output("terse_harness", sample, true, 30);
        assert_eq!(report.total_checks, 12);
        assert_eq!(report.satisfied_covers, 1);
        assert_eq!(report.unreachable_covers, 2);
        assert_eq!(report.status, KaniStatus::VacuousCoverUnreachable);
    }
}
