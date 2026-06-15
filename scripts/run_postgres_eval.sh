#!/usr/bin/env bash
# run_postgres_eval.sh - Launch a Nautilus campaign against a running PostgreSQL server.
#
# Build the harness first:
#   make -C harness/src postgres-build postgres-test-build PG_CONFIG=/home/duc/pgsql841_afl/bin/pg_config
#
# Start postgres separately, then run:
#   DURATION=300 ./scripts/run_postgres_eval.sh postgres-8.4.1 pilot

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TARGET_NAME="${1:-postgres-8.4.1}"
RUN_ID="${2:-run1}"

HARNESS_BIN="${HARNESS_BIN:-$ROOT/harness/postgres/postgres_harness}"
GRAMMAR="${GRAMMAR:-$ROOT/grammars/postgres/postgres_leftjoin_841.py}"
WORKDIR_BASE="${WORKDIR_BASE:-$ROOT/workdirs}"
WORKDIR="$WORKDIR_BASE/${TARGET_NAME}_${RUN_ID}"

PG_HOST="${PG_HOST:-127.0.0.1}"
PG_PORT="${PG_PORT:-55432}"
PG_USER="${PG_USER:-${USER:-postgres}}"
PG_PASSWORD="${PG_PASSWORD:-}"
PG_DB="${PG_DB:-postgres}"
PG_SCHEMA_PREFIX="${PG_SCHEMA_PREFIX:-nautilus_pg}"
PG_STATEMENT_TIMEOUT_MS="${PG_STATEMENT_TIMEOUT_MS:-3000}"
PG_LIBRARY_PATH="${PG_LIBRARY_PATH:-/home/duc/pgsql841_afl/lib}"

MAX_TREE_SIZE="${MAX_TREE_SIZE:-420}"
TIMEOUT_MS="${TIMEOUT_MS:-6000}"
THREADS="${THREADS:-1}"
DURATION="${DURATION:-3600}"
POLICY="${POLICY:-uniform}"
GENERATE_INPUTS="${GENERATE_INPUTS:-100}"

if [[ ! -x "$HARNESS_BIN" ]]; then
    echo "Error: PostgreSQL harness not found or not executable: $HARNESS_BIN"
    echo "Build it first: make -C harness/src postgres-build PG_CONFIG=/home/duc/pgsql841_afl/bin/pg_config"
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

HOST_RON="$(ron_string "$PG_HOST")"
PORT_RON="$(ron_string "$PG_PORT")"
USER_RON="$(ron_string "$PG_USER")"
PASS_RON="$(ron_string "$PG_PASSWORD")"
DB_RON="$(ron_string "$PG_DB")"
SCHEMA_PREFIX_RON="$(ron_string "$PG_SCHEMA_PREFIX")"
STATEMENT_TIMEOUT_RON="$(ron_string "$PG_STATEMENT_TIMEOUT_MS")"

CONFIG="$WORKDIR/config.ron"

cat > "$CONFIG" <<EOF
Config(
    path_to_bin_target: "$HARNESS_BIN",
    arguments: [
        "@@",
        "--host", $HOST_RON,
        "--port", $PORT_RON,
        "--user", $USER_RON,
        "--password", $PASS_RON,
        "--dbname", $DB_RON,
        "--schema-prefix", $SCHEMA_PREFIX_RON,
        "--statement-timeout-ms", $STATEMENT_TIMEOUT_RON,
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

export AFL_MAP_SIZE="${AFL_MAP_SIZE:-2097152}"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0,abort_on_error=1,symbolize=1,replace_str=0,intercept_strlen=0,intercept_strchr=0,intercept_strndup=0}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1,exitcode=1,print_stacktrace=1}"
export LD_LIBRARY_PATH="$PG_LIBRARY_PATH:${LD_LIBRARY_PATH:-}"
unset AFL_NO_FORKSRV

echo "=============================================="
echo " Nautilus PostgreSQL Fuzzing Campaign"
echo "=============================================="
echo " Target:          $TARGET_NAME"
echo " Run ID:          $RUN_ID"
echo " Harness:         $HARNESS_BIN"
echo " Grammar:         $GRAMMAR"
echo " Workdir:         $WORKDIR"
echo " PostgreSQL:      $PG_HOST:$PG_PORT/$PG_DB"
echo " User:            $PG_USER"
echo " max_tree_size:   $MAX_TREE_SIZE"
echo " Timeout:         ${TIMEOUT_MS}ms"
echo " SQL timeout:     ${PG_STATEMENT_TIMEOUT_MS}ms"
echo " Duration:        ${DURATION}s"
echo " Threads:         $THREADS"
echo " Gen batch:       $GENERATE_INPUTS"
echo " AFL_MAP_SIZE:    $AFL_MAP_SIZE"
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
