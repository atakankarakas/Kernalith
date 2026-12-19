use crate::backends::run_cmd_with_timeout;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiriReport {
    pub used_miri: bool,
    pub passed: bool,
    pub duration_ms: u128,
    pub summary: String,
}

/// 0-token local pre-filter: runs `cargo +nightly miri test` if Miri is installed,
/// falling back cleanly to `cargo test` to falsify broken invariants in milliseconds
/// before spending any SMT solver time or LLM tokens. Enforces a wall-clock timeout
/// with Unix process-group cleanup (`KERNALITH_MIRI_TIMEOUT_SECS`, default 60s).
pub fn run_miri_prefilter(manifest_path: &Path) -> Result<MiriReport> {
    let timeout_secs: u64 = std::env::var("KERNALITH_MIRI_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);

    let mut miri_probe = Command::new("cargo");
    miri_probe.args(["+nightly", "miri", "--version"]);
    let has_miri = matches!(
        run_cmd_with_timeout(&mut miri_probe, 10, "probe miri"),
        Ok((Some(st), _, _, _)) if st.success()
    );

    let mut cmd = Command::new("cargo");
    if has_miri {
        cmd.args(["+nightly", "miri", "test", "--manifest-path"])
            .arg(manifest_path);
    } else {
        cmd.args(["test", "--manifest-path"]).arg(manifest_path);
    }

    let (status_opt, stdout, stderr, duration_ms) =
        run_cmd_with_timeout(&mut cmd, timeout_secs, "Failed to run Miri/cargo pre-filter")?;

    let Some(status) = status_opt else {
        return Ok(MiriReport {
            used_miri: has_miri,
            passed: false,
            duration_ms,
            summary: format!("Pre-filter TIMEOUT after {timeout_secs}s"),
        });
    };

    let summary = format!("{stdout}\n{stderr}")
        .lines()
        .filter(|l| {
            l.contains("test result:")
                || l.contains("Undefined Behavior")
                || l.contains("FAILED")
                || l.contains("error[E")
        })
        .take(12)
        .collect::<Vec<_>>()
        .join("\n");

    Ok(MiriReport {
        used_miri: has_miri,
        passed: status.success(),
        duration_ms,
        summary,
    })
}
