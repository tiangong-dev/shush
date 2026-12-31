#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TLA_DIR="$ROOT_DIR/formal/tla"
LEAN_DIR="$ROOT_DIR/formal/lean"
FUZZ_TIME="${FUZZ_TIME:-3s}"

# Locate tla2tools.jar
if [[ -z "${TLA2TOOLS_JAR:-}" ]]; then
  for candidate in \
    "/workspace/tools/tla2tools.jar" \
    "$HOME/.cache/tla/tla2tools.jar" \
    "$ROOT_DIR/tla2tools.jar"; do
    if [[ -f "$candidate" ]]; then
      TLA2TOOLS_JAR="$candidate"
      break
    fi
  done
fi

if [[ -z "${TLA2TOOLS_JAR:-}" || ! -f "$TLA2TOOLS_JAR" ]]; then
  echo "ERROR: tla2tools.jar not found. Set TLA2TOOLS_JAR=/path/to/tla2tools.jar" >&2
  exit 1
fi

TRACE_FILE="$TLA_DIR/ShushAgentTraceData.tla"
cleanup() {
  rm -f "$TRACE_FILE"
}
trap cleanup EXIT

echo "============================================================"
echo "[1/6] Go unit tests with race detector"
echo "============================================================"
(cd "$ROOT_DIR" && go test -count=1 -race ./...)

echo "============================================================"
echo "[2/6] Lean 4 proofs & verified oracle (lake build + axiom check)"
echo "============================================================"
(
  cd "$LEAN_DIR"
  lake build
  if grep -rnE '\b(sorry|axiom|admit)\b' ShushFormal.lean ShushFormal/ Main.lean; then
    echo "ERROR: found sorry/axiom/admit in Lean 4 sources!" >&2
    exit 1
  fi
  AXIOM_OUT="$(lake env lean --stdin <<'EOF'
import ShushFormal
#print axioms ShushFormal.wipe_all_zero
#print axioms ShushFormal.auth_ok_iff
#print axioms ShushFormal.consumeCount_le_budget
#print axioms ShushFormal.cacheGet_never_returns_expired
#print axioms ShushFormal.withCapabilityEnv_count_one
EOF
)"
  echo "$AXIOM_OUT"
  if echo "$AXIOM_OUT" | grep -q "sorryAx"; then
    echo "ERROR: sorryAx detected in axiom check!" >&2
    exit 1
  fi
)

echo "============================================================"
echo "[3/6] Go-vs-Lean differential conformance tests (strict mode)"
echo "============================================================"
(
  cd "$ROOT_DIR"
  SHUSH_STRICT_CONFORMANCE=1 \
  SHUSH_LEAN_ORACLE="$LEAN_DIR/.lake/build/bin/shush-oracle" \
  go test -count=1 -v -run TestFormalConformance .
)

echo "============================================================"
echo "[4/6] TLA+ / TLC exhaustive model checking"
echo "============================================================"
(
  cd "$TLA_DIR"
  java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers auto -cleanup -config ShushAgent.cfg ShushAgent.tla
  java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers auto -cleanup -config ShushStartup.cfg ShushStartup.tla
)

echo "============================================================"
echo "[5/6] Go-to-TLA+ execution trace export & TLC validation"
echo "============================================================"
(
  cd "$ROOT_DIR"
  SHUSH_TLA_TRACE_OUT="$TRACE_FILE" go test -count=1 -v -run TestExportTLAExecutionTrace .
)
(
  cd "$TLA_DIR"
  java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers 1 -cleanup -config ShushAgentTrace.cfg ShushAgentTrace.tla
)

echo "============================================================"
echo "[6/6] Go native fuzzing smoke suite (FUZZ_TIME=$FUZZ_TIME per target)"
echo "============================================================"
(
  cd "$ROOT_DIR"
  for target in \
    FuzzAgentStateApply \
    FuzzTokenLifecycle \
    FuzzSecretCacheStateMachine \
    FuzzClearByKeyPattern \
    FuzzResolveArgsAndEnv; do
    echo "--- Fuzzing $target ($FUZZ_TIME) ---"
    go test -run=^$ -fuzz="^${target}$" -fuzztime="$FUZZ_TIME" .
  done
)

echo "============================================================"
if command -v pawl >/dev/null 2>&1; then
  echo "============================================================"
  echo "[7/7] Quality ratchet (pawl check)"
  echo "============================================================"
  (cd "$ROOT_DIR" && pawl check)
fi

echo "ALL FORMAL VERIFICATION & ANTI-DRIFT GATES PASSED"
echo "============================================================"
