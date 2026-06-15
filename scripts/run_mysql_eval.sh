#!/usr/bin/env bash
# run_mysql_eval.sh - Launch a Nautilus campaign against a running MySQL server.
#
# Build the harness first:
#   make -C harness/src mysql-build mysql-test-build
#
# Start mysqld separately, then run:
#   MYSQL_USER=root MYSQL_PASSWORD='' DURATION=300 ./scripts/run_mysql_eval.sh mysql-8.0.20 pilot

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TARGET_NAME="${1:-mysql}"
RUN_ID="${2:-run1}"

HARNESS_BIN="${HARNESS_BIN:-$ROOT/harness/mysql/mysql_harness}"
GRAMMAR="${GRAMMAR:-$ROOT/grammars/mysql/mysql_optimizer.py}"
WORKDIR_BASE="${WORKDIR_BASE:-$ROOT/workdirs}"
WORKDIR="$WORKDIR_BASE/${TARGET_NAME}_${RUN_ID}"

MYSQL_HOST="${MYSQL_HOST:-127.0.0.1}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_USER="${MYSQL_USER:-root}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-}"
MYSQL_SOCKET="${MYSQL_SOCKET:-}"
MYSQL_DB_PREFIX="${MYSQL_DB_PREFIX:-nautilus_fuzz}"
MYSQL_CONNECT_TIMEOUT="${MYSQL_CONNECT_TIMEOUT:-2}"
MYSQL_QUERY_TIMEOUT_MS="${MYSQL_QUERY_TIMEOUT_MS:-1000}"

MAX_TREE_SIZE="${MAX_TREE_SIZE:-320}"
TIMEOUT_MS="${TIMEOUT_MS:-2500}"
THREADS="${THREADS:-1}"
DURATION="${DURATION:-3600}"
POLICY="${POLICY:-uniform}"
GENERATE_INPUTS="${GENERATE_INPUTS:-1000}"

if [[ ! -x "$HARNESS_BIN" ]]; then
    echo "Error: MySQL harness not found or not executable: $HARNESS_BIN"
    echo "Build it first: make -C harness/src mysql-build"
    exit 1
fi

if [[ ! -f "$GRAMMAR" ]]; then
    echo "Error: grammar not found: $GRAMMAR"
    exit 1
fi

ron_string() {
    python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"
}

mkdir -p "$WORKDIR"

HOST_RON="$(ron_string "$MYSQL_HOST")"
PORT_RON="$(ron_string "$MYSQL_PORT")"
USER_RON="$(ron_string "$MYSQL_USER")"
PASS_RON="$(ron_string "$MYSQL_PASSWORD")"
SOCKET_RON="$(ron_string "$MYSQL_SOCKET")"
DB_PREFIX_RON="$(ron_string "$MYSQL_DB_PREFIX")"
CONNECT_TIMEOUT_RON="$(ron_string "$MYSQL_CONNECT_TIMEOUT")"
QUERY_TIMEOUT_RON="$(ron_string "$MYSQL_QUERY_TIMEOUT_MS")"

CONFIG="$WORKDIR/config.ron"

if [[ -n "$MYSQL_SOCKET" ]]; then
    SOCKET_ARGS=", \"--socket\", $SOCKET_RON"
else
    SOCKET_ARGS=""
fi

cat > "$CONFIG" <<EOF
Config(
    path_to_bin_target: "$HARNESS_BIN",
    arguments: [
        "@@",
        "--host", $HOST_RON,
        "--port", $PORT_RON,
        "--user", $USER_RON,
        "--password", $PASS_RON$SOCKET_ARGS,
        "--database-prefix", $DB_PREFIX_RON,
        "--connect-timeout", $CONNECT_TIMEOUT_RON,
        "--query-timeout-ms", $QUERY_TIMEOUT_RON,
    ],
    path_to_grammar: "$GRAMMAR",
    path_to_workdir: "$WORKDIR",
    number_of_threads: $THREADS,
    timeout_in_millis: $TIMEOUT_MS,
    bitmap_size: 2097152,
    thread_size: 4194304,
    number_of_generate_inputs: $GENERATE_INPUTS,
    max_tree_size: $MAX_TREE_SIZE,
    number_of_deterministic_mutations: 1,
    rl_enabled: false,
)
EOF

echo "=============================================="
echo " Nautilus MySQL Fuzzing Campaign"
echo "=============================================="
echo " Target:        $TARGET_NAME"
echo " Run ID:        $RUN_ID"
echo " Harness:       $HARNESS_BIN"
echo " Grammar:       $GRAMMAR"
echo " Workdir:       $WORKDIR"
echo " MySQL:         $MYSQL_HOST:$MYSQL_PORT"
echo " User:          $MYSQL_USER"
echo " max_tree_size: $MAX_TREE_SIZE"
echo " Timeout:       ${TIMEOUT_MS}ms"
echo " Query timeout: ${MYSQL_QUERY_TIMEOUT_MS}ms"
echo " Duration:      ${DURATION}s"
echo " Threads:       $THREADS"
echo " Gen batch:     $GENERATE_INPUTS"
echo "=============================================="
echo "Config written to: $CONFIG"
echo ""

"$SCRIPT_DIR/weight_dump.sh" "$WORKDIR" "$GRAMMAR" 2>&1 || true

POLICY_FLAG=""
if [[ "$POLICY" != "uniform" ]]; then
    POLICY_FLAG="--policy $POLICY"
fi

if command -v timeout >/dev/null 2>&1; then
    timeout "$DURATION" "$ROOT/target/release/fuzzer" -c "$CONFIG" $POLICY_FLAG || true
else
    "$ROOT/target/release/fuzzer" -c "$CONFIG" $POLICY_FLAG
fi

echo ""
echo "=============================================="
echo " Campaign finished"
echo " Crashes: $(ls "$WORKDIR/outputs/signaled/" 2>/dev/null | wc -l) (outputs/signaled/)"
echo " Queue:   $(ls "$WORKDIR/outputs/queue/" 2>/dev/null | wc -l) (outputs/queue/)"
echo " Timeout: $(ls "$WORKDIR/outputs/timeout/" 2>/dev/null | wc -l) (outputs/timeout/)"
echo "=============================================="
echo ""
echo "Triage manually with:"
echo "  python3 triage/classify.py $WORKDIR --harness $HARNESS_BIN --report $WORKDIR/triage_report.md"
