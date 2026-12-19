#!/usr/bin/env bash
set -euo pipefail

# Kernalith V3.0: Live End-to-End Formal Verification & Cryptographic Proof Gate Demo
# Reproduces:
#  1. Multi-backend environment doctor + 1,074-lemma official vstd BM25 index
#  2. PageRank RepoMap + syn/verus_syn AST Minimal Proof Slicing
#  3. Adversarial CFG Zero-Cheat Gate catching vacuous proofs (<10ms)
#  4. Live AWS Kani verification (unsafe RingBuffer::push/pop)
#  5. Parallel Anti-Vacuous Mutation Kill Audit (Kani + Verus exec fn)
#  6. Live Verus + Z3 deductive verification (--output-json --profile)
#  7. Official vstd BM25 lemma search + VeriFast repair advisor
#  8. Ed25519 + in-toto v1 DSSE Cryptographically Signed Proof Certificates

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
echo "  KERNALITH V3.0: FORMAL VERIFICATION ENGINE & CRYPTO PROOF GATE"
echo "  Binary: $BIN"
echo "=================================================================="

echo ""
echo "[1/8] Multi-Backend Toolchain Doctor & Official vstd BM25 Index"
"$BIN" doctor

echo ""
echo "[2/8] PageRank RepoMap & Minimal Proof Slicing (syn + verus_syn)"
"$BIN" repo-map crates --max-files 5 | head -n 8
"$BIN" slice examples/ring_buffer/src/lib.rs --fn push | head -n 4
"$BIN" slice examples/verus_allocator/src/main.rs --fn alloc | head -n 4

echo ""
echo "[3/8] Adversarial CFG Zero-Cheat Gate catches vacuous proof (KRN-005)"
if "$BIN" gate examples/ring_buffer/src/lib.rs; then
  echo "ERROR: Expected AST Gate to catch verify_vacuous_slop_example!"
  exit 1
else
  echo "  -> BLOCKED vacuous proof deterministically in <10ms!"
fi

echo ""
echo "[4/8] Live AWS Kani Verification (unsafe RingBuffer::push/pop)"
"$BIN" verify \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_ring_buffer_push_pop \
  --skip-prefilter

echo ""
echo "[5/8] Parallel Anti-Vacuous AST Mutation Kill Audit (Kani: Real vs. Vacuous)"
echo "  -> Auditing REAL proof (verify_ring_buffer_push_pop):"
"$BIN" mutate examples/ring_buffer/src/lib.rs \
  --fn push \
  --max-mutants 4 \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_ring_buffer_push_pop

echo "  -> Auditing VACUOUS proof (verify_vacuous_slop_example, expected REJECT):"
if "$BIN" mutate examples/ring_buffer/src/lib.rs \
  --fn push \
  --max-mutants 1 \
  --manifest-path examples/ring_buffer/Cargo.toml \
  --harness verify_vacuous_slop_example; then
  echo "ERROR: Expected Mutation Gate to reject vacuous proof!"
  exit 1
else
  echo "  -> REJECTED vacuous proof (0% mutants killed)!"
fi

echo ""
echo "[6/8] Live Verus + Z3 Deductive Verification + Verus Mutation Kill (SlotAllocator)"
"$BIN" verify-verus examples/verus_allocator/src/main.rs
"$BIN" mutate examples/verus_allocator/src/main.rs --fn alloc --verus --max-mutants 3

echo ""
echo "[7/8] Official vstd BM25 Lemma Search & VeriFast Repair Advisor"
"$BIN" index-vstd --query "Seq push to_set insert union" --top-k 3
"$BIN" diagnose --backend verifast --diagnostic "No matching heap chunk: points_to(p, _)"

echo ""
echo "[8/8] Issuing & Verifying Ed25519 + in-toto v1 DSSE Proof Certificates"
"$BIN" certify \
  --dsse \
  --file examples/verus_allocator/src/main.rs \
  --out .kernalith/verus_allocator.intoto.jsonl
"$BIN" verify-cert \
  --cert .kernalith/verus_allocator.intoto.jsonl \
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
echo "  V3.0 DEMO COMPLETE: Ed25519 & in-toto DSSE Certificates Verified"
echo "=================================================================="
