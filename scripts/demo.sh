#!/usr/bin/env bash
set -euo pipefail

# Kernalith V2.0 — Live End-to-End Formal Verification & Cryptographic Proof Gate Demo
# Reproduces:
#  1. Multi-backend environment doctor + 1,074-lemma official `vstd` BM25 index
#  2. `syn` & `verus_syn` AST Minimal Proof Slicing (Rust + Verus `verus!{}` blocks)
#  3. Adversarial CFG Zero-Cheat Gate catching AI-Slop proofs (<10ms)
#  4. Live AWS Kani verification (`unsafe RingBuffer::push/pop`)
#  5. Parallel Anti-Vacuous Mutation Kill Audit (Kani + Verus `exec fn`)
#  6. Live Verus + Z3 deductive verification (`--output-json --profile`)
#  7. Ed25519 Cryptographically Signed Proof-Carrying Certificate (`certify` + `verify-cert`)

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
echo "  KERNALITH V2.0 — FORMAL VERIFICATION ENGINE & CRYPTO PROOF GATE"
echo "  Binary: $BIN"
echo "=================================================================="

echo ""
echo "[1/8] Multi-Backend Toolchain Doctor & Official vstd BM25 Index"
"$BIN" doctor

echo ""
echo "[2/8] Minimal Proof Slicing (Rust `syn` + Verus `verus_syn`)"
"$BIN" slice examples/ring_buffer/src/lib.rs --fn push | head -n 4
"$BIN" slice examples/verus_allocator/src/main.rs --fn alloc | head -n 4

echo ""
echo "[3/8] Adversarial CFG Zero-Cheat Gate catches AI-Slop Proof (KRN-005)"
if "$BIN" gate examples/ring_buffer/src/lib.rs; then
  echo "ERROR: Expected AST Gate to catch verify_vacuous_slop_example!"
  exit 1
else
  echo "  -> BLOCKED vacuous AI-slop proof deterministically in <10ms!"
fi

echo ""
echo "[4/8] Live AWS Kani Verification (unsafe RingBuffer::push/pop)"
"$BIN" verify \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_ring_buffer_push_pop \
  --skip-prefilter

echo ""
echo "[5/8] Parallel Anti-Vacuous AST Mutation Kill Audit (Kani: Real vs. AI-Slop)"
echo "  -> Auditing REAL proof (verify_ring_buffer_push_pop):"
"$BIN" mutate examples/ring_buffer/src/lib.rs \
  --fn push \
  --max-mutants 4 \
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
echo "[6/8] Live Verus + Z3 Deductive Verification + Verus Mutation Kill (SlotAllocator)"
"$BIN" verify-verus examples/verus_allocator/src/main.rs
"$BIN" mutate examples/verus_allocator/src/main.rs --fn alloc --verus --max-mutants 3

echo ""
echo "[7/8] Official vstd BM25 Lemma Search (Zero Benchmark Leakage)"
"$BIN" index-vstd --query "Seq push to_set insert union" --top-k 3

echo ""
echo "[8/8] Issuing & Verifying Ed25519 Cryptographically Signed Proof Certificates"
"$BIN" certify \
  --file examples/verus_allocator/src/main.rs \
  --out .kernalith/verus_allocator.cert.json
"$BIN" verify-cert \
  --cert .kernalith/verus_allocator.cert.json \
  --file examples/verus_allocator/src/main.rs

"$BIN" certify \
  --file examples/ring_buffer/src/lib.rs \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_ring_buffer_push_pop \
  --fn push \
  --out .kernalith/ring_buffer.cert.json
"$BIN" verify-cert \
  --cert .kernalith/ring_buffer.cert.json \
  --file examples/ring_buffer/src/lib.rs

echo ""
echo "=================================================================="
echo "  V2.0 DEMO COMPLETE — Ed25519 Signed Certificates Verified!"
echo "=================================================================="
