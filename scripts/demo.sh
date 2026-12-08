#!/usr/bin/env bash
set -euo pipefail

# Kernalith V1.0 — 15-Second Live Proof Gate & Formal Verification Demo
# Reproduces AST slicing, Anti-Vacuous AI-Slop Detection, Kani + Mutation Kill,
# Verus + Z3 Deductive Verification, and SHA-256 Proof Certificate issuance locally ($0 cost).

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if command -v kernalith >/dev/null 2>&1; then
  BIN="kernalith"
elif [ -x "$ROOT/target/release/kernalith" ]; then
  BIN="$ROOT/target/release/kernalith"
else
  BIN="$ROOT/target/debug/kernalith"
fi

echo "=================================================================="
echo "  KERNALITH V1.0 — AUTONOMOUS FORMAL VERIFICATION & PROOF GATE"
echo "  Binary: $BIN"
echo "=================================================================="

echo ""
echo "[1/7] Toolchain Doctor (rustc, Kani/CBMC, Verus, Z3, local Ollama)"
"$BIN" doctor

echo ""
echo "[2/7] Minimal Proof Slicer (syn AST transitive dependency subgraph)"
"$BIN" slice examples/ring_buffer/src/lib.rs --fn push | head -n 5

echo ""
echo "[3/7] Zero-Cheat AST Gate catches AI-Slop Proof (expected: FAIL on KRN-005)"
if "$BIN" gate examples/ring_buffer/src/lib.rs; then
  echo "ERROR: Expected AST Gate to catch verify_vacuous_slop_example!"
  exit 1
else
  echo "  -> BLOCKED vacuous AI-slop proof deterministically in <10ms!"
fi

echo ""
echo "[4/7] Live AWS Kani Verification (unsafe RingBuffer::push/pop)"
"$BIN" verify \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_ring_buffer_push_pop \
  --skip-prefilter

echo ""
echo "[5/7] Anti-Vacuous AST Mutation Kill Audit (Valid Proof vs. AI-Slop)"
echo "  -> Auditing REAL proof (verify_ring_buffer_push_pop):"
"$BIN" mutate examples/ring_buffer/src/lib.rs \
  --fn push \
  --max-mutants 2 \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_ring_buffer_push_pop

echo "  -> Auditing VACUOUS AI-SLOP proof (verify_vacuous_slop_example — expected REJECT):"
if "$BIN" mutate examples/ring_buffer/src/lib.rs \
  --fn push \
  --max-mutants 1 \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_vacuous_slop_example; then
  echo "ERROR: Expected Mutation Gate to reject vacuous AI-slop proof!"
  exit 1
else
  echo "  -> REJECTED vacuous AI-slop proof (0% mutants killed)!"
fi

echo ""
echo "[6/7] Live Verus + Z3 Deductive SMT Verification (SlotAllocator)"
"$BIN" verify-verus examples/verus_allocator/src/main.rs

echo ""
echo "[7/7] Issuing Tamper-Evident SHA-256 Proof-Carrying Certificates"
"$BIN" certify \
  --file examples/verus_allocator/src/main.rs \
  --out .kernalith/verus_allocator.cert.json
"$BIN" certify \
  --file examples/ring_buffer/src/lib.rs \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_ring_buffer_push_pop \
  --fn push \
  --out .kernalith/ring_buffer.cert.json

echo ""
echo "=================================================================="
echo "  DEMO COMPLETE — Certificates written to .kernalith/*.cert.json"
echo "=================================================================="
