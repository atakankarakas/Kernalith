#!/usr/bin/env bash
set -euo pipefail

# Kernalith V3.0 Unified CI Script (runs identically on local macOS/Linux, Google Colab, or CI)
# Optional GitHub Commit Status reporting (no GitHub Actions required):
#   Export GITHUB_STATUS_TOKEN=<fine-grained PAT with statuses:write>
#   Optional: CI_REPO="atakankarakas/Kernalith" CI_STATUS_CONTEXT="kernalith-ci"

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CI_REPO="${CI_REPO:-atakankarakas/Kernalith}"
CI_STATUS_CONTEXT="${CI_STATUS_CONTEXT:-kernalith-ci}"
COMMIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo "")"
START_TS="$(date +%s)"

post_status() {
  local state="$1"
  local desc="$2"
  if [ -z "${GITHUB_STATUS_TOKEN:-}" ] || [ -z "$COMMIT_SHA" ]; then
    return 0
  fi
  local payload
  payload="$(python3 -c '
import json, sys
print(json.dumps({
    "state": sys.argv[1],
    "context": sys.argv[2],
    "description": sys.argv[3][:140],
}))
' "$state" "$CI_STATUS_CONTEXT" "$desc")"
  curl -fsSL -X POST \
    -H "Accept: application/vnd.github+json" \
    -H "Authorization: Bearer ${GITHUB_STATUS_TOKEN}" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    "https://api.github.com/repos/${CI_REPO}/statuses/${COMMIT_SHA}" \
    -d "$payload" >/dev/null || echo "WARN: failed to post GitHub commit status (${state})"
}

on_exit() {
  local rc=$?
  local elapsed=$(( $(date +%s) - START_TS ))
  if [ "$rc" -eq 0 ]; then
    post_status "success" "Kernalith V3.0 CI passed in ${elapsed}s ($(uname -s)/$(uname -m))"
  else
    post_status "failure" "Kernalith V3.0 CI failed (exit ${rc}) after ${elapsed}s"
  fi
}
trap on_exit EXIT

post_status "pending" "Running Kernalith V3.0 CI on $(uname -s)/$(uname -m)..."

echo "=================================================================="
echo "  KERNALITH V3.0 CI | $(uname -s)/$(uname -m) | ${COMMIT_SHA:0:10}"
echo "=================================================================="

echo ""
echo "[1/6] Strict Clippy & Release Build"
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p kernalith-cli
BIN="$ROOT/target/release/kernalith"

echo ""
echo "[2/6] Workspace Unit, Red-Team & Integration Tests"
if command -v verus >/dev/null 2>&1; then
  cargo test --workspace
else
  echo "  (verus not on PATH: skipping live Verus certify CLI integration tests)"
  cargo test --workspace -- \
    --skip cli_certify_and_verify_cert_ed25519_detects_tampering \
    --skip cli_v3_repo_map_diagnose_and_dsse_intoto_attestation
fi

echo ""
echo "[3/6] V3.0 RepoMap, Repair Advisor & Supply-Chain Security Audit"
"$BIN" --json repo-map crates --max-files 8 >/dev/null
"$BIN" --json diagnose --backend verifast --diagnostic "No matching heap chunk: points_to(p, _)" >/dev/null
"$BIN" security-audit --manifest-path Cargo.toml

echo ""
echo "[4/6] Reference Target Kani Verification, Parallel Mutation Kill & in-toto DSSE"
if command -v cargo-kani >/dev/null 2>&1 || command -v kani >/dev/null 2>&1; then
  "$BIN" verify \
    --manifest-path examples/ring_buffer/Cargo.toml \
    --harness verify_ring_buffer_push_pop \
    --no-cache
  "$BIN" mutate examples/ring_buffer/src/lib.rs \
    --fn push \
    --manifest-path examples/ring_buffer/Cargo.toml \
    --harness verify_ring_buffer_push_pop \
    --max-mutants 4
  "$BIN" certify \
    --dsse \
    --file examples/ring_buffer/src/lib.rs \
    --manifest-path examples/ring_buffer/Cargo.toml \
    --harness verify_ring_buffer_push_pop \
    --fn push \
    --out .kernalith/ring_buffer.intoto.jsonl
  "$BIN" verify-cert \
    --cert .kernalith/ring_buffer.intoto.jsonl \
    --file examples/ring_buffer/src/lib.rs
else
  echo "  ERROR: kani not installed; install with: cargo install --locked kani-verifier && cargo kani setup"
  exit 1
fi

echo ""
echo "[5/6] Bounty Pack #1 Gate & Kani Verification (Challenge 30: Integer Logarithms)"
"$BIN" gate bounties/challenge-30-int-log10/src/lib.rs
JOBS="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)"
cargo kani --manifest-path bounties/challenge-30-int-log10/Cargo.toml --output-format=terse --jobs "$JOBS"

echo ""
echo "[6/6] Verify Signed Bounty Certificates"
for cert in \
  bounties/challenge-30-int-log10/proof.cert.json \
  bounties/challenge-08-smallsort/kani.cert.json \
  bounties/challenge-08-smallsort/verus.cert.json \
  bounties/challenge-10-string/kani.cert.json \
  bounties/challenge-10-string/verus.cert.json; do
  "$BIN" verify-cert --cert "$cert" >/dev/null
  echo "  [VALID] $cert"
done

echo ""
echo "=================================================================="
echo "  KERNALITH V3.0 CI PASSED"
echo "=================================================================="
