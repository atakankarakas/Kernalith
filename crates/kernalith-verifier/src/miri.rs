use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiriReport {
    pub used_miri: bool,
    pub passed: bool,
    pub duration_ms: u128,
    pub summary: String,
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

/// 0-token local pre-filter: runs `cargo +nightly miri test` if Miri is installed,
/// falling back cleanly to `cargo test` to falsify broken invariants in milliseconds
/// before spending any SMT solver time or LLM tokens.
pub fn run_miri_prefilter(manifest_path: &Path) -> Result<MiriReport> {
    let started = Instant::now();
    let path_env = build_cargo_path_env();

    let miri_check = Command::new("cargo")
        .env("PATH", &path_env)
        .args(["+nightly", "miri", "--version"])
        .output();

    let has_miri = matches!(miri_check, Ok(out) if out.status.success());

    let output = if has_miri {
        Command::new("cargo")
            .env("PATH", &path_env)
            .args(["+nightly", "miri", "test", "--manifest-path"])
            .arg(manifest_path)
            .output()?
    } else {
        Command::new("cargo")
            .env("PATH", &path_env)
            .args(["test", "--manifest-path"])
            .arg(manifest_path)
            .output()?
    };

    let duration_ms = started.elapsed().as_millis();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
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
        passed: output.status.success(),
        duration_ms,
        summary,
    })
}
