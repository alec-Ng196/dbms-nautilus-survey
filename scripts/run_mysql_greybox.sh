#!/usr/bin/env bash
# run_mysql_greybox.sh - Nautilus campaign with supervisor-managed mysqld.
#
# Unlike run_mysql_eval.sh, this runner does not connect to an already running
# server. The target binary starts an AFL-instrumented mysqld before the AFL
# fork-server handshake, so mysqld inherits __AFL_SHM_ID and contributes server
# coverage to Nautilus.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TARGET_NAME="${1:-mysql-8.0.20-greybox}"
RUN_ID="${2:-run1}"

HARNESS_BIN="${HARNESS_BIN:-$ROOT/harness/mysql/mysql_supervisor_harness}"
GRAMMAR="${GRAMMAR:-$ROOT/grammars/mysql/mysql_optimizer.py}"
WORKDIR_BASE="${WORKDIR_BASE:-$ROOT/workdirs}"
WORKDIR="$WORKDIR_BASE/${TARGET_NAME}_${RUN_ID}"

MYSQLD="${MYSQLD:-/home/duc/mysql-8.0.20/build_afl/runtime_output_directory/mysqld}"
MYSQL_BASEDIR="${MYSQL_BASEDIR:-/home/duc/mysql-8.0.20/build_afl}"
MYSQL_FUZZ_HOME="${MYSQL_FUZZ_HOME:-/home/duc/mysql-fuzz/mysql8020-greybox}"
MYSQL_DATADIR="${MYSQL_DATADIR:-$MYSQL_FUZZ_HOME/data}"
MYSQL_SOCKET="${MYSQL_SOCKET:-$MYSQL_FUZZ_HOME/run/mysql.sock}"
MYSQL_LOG_ERROR="${MYSQL_LOG_ERROR:-$MYSQL_FUZZ_HOME/logs/error.log}"
MYSQL_TMPDIR="${MYSQL_TMPDIR:-$MYSQL_FUZZ_HOME/tmp}"
MYSQL_LIBRARY_PATH="${MYSQL_LIBRARY_PATH:-/home/duc/openssl_1.1_local/lib:/home/duc/mysql-8.0.20/build_afl/library_output_directory}"

MYSQL_HOST="${MYSQL_HOST:-127.0.0.1}"
MYSQL_PORT="${MYSQL_PORT:-3307}"
MYSQL_USER="${MYSQL_USER:-root}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-}"
MYSQL_DB_PREFIX="${MYSQL_DB_PREFIX:-nautilus_gb}"
MYSQL_CONNECT_TIMEOUT="${MYSQL_CONNECT_TIMEOUT:-2}"
MYSQL_QUERY_TIMEOUT_MS="${MYSQL_QUERY_TIMEOUT_MS:-2000}"
MYSQL_SERVER_START_TIMEOUT="${MYSQL_SERVER_START_TIMEOUT:-25}"

MAX_TREE_SIZE="${MAX_TREE_SIZE:-320}"
TIMEOUT_MS="${TIMEOUT_MS:-5000}"
THREADS="${THREADS:-1}"
DURATION="${DURATION:-3600}"
POLICY="${POLICY:-uniform}"
GENERATE_INPUTS="${GENERATE_INPUTS:-1000}"

if [[ "$THREADS" != "1" ]]; then
    echo "Error: grey-box MySQL supervisor requires THREADS=1 for one mysqld/datadir/socket."
    exit 1
fi

if [[ ! -x "$HARNESS_BIN" ]]; then
    echo "Error: supervisor harness not found or not executable: $HARNESS_BIN"
    echo "Build it first: make -C harness/src mysql-supervisor-build"
    exit 1
fi

if [[ ! -x "$MYSQLD" ]]; then
    echo "Error: instrumented mysqld not found or not executable: $MYSQLD"
    exit 1
fi

if [[ ! -d "$MYSQL_DATADIR/mysql" ]]; then
    echo "Error: datadir is not initialized: $MYSQL_DATADIR"
    echo "Initialize it with:"
    echo "  mkdir -p \"$MYSQL_FUZZ_HOME\"/{data,run,logs,tmp}"
    echo "  LD_LIBRARY_PATH=\"$MYSQL_LIBRARY_PATH\" \"$MYSQLD\" --no-defaults --initialize-insecure --basedir=\"$MYSQL_BASEDIR\" --datadir=\"$MYSQL_DATADIR\" --user=\"$USER\""
    exit 1
fi

if [[ ! -f "$GRAMMAR" ]]; then
    echo "Error: grammar not found: $GRAMMAR"
    exit 1
fi

ron_string() {
    python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"
}

mkdir -p "$WORKDIR" "$MYSQL_FUZZ_HOME/run" "$MYSQL_FUZZ_HOME/logs" "$MYSQL_TMPDIR"
rm -f "$MYSQL_SOCKET" "$MYSQL_SOCKET.pid"

MYSQLD_RON="$(ron_string "$MYSQLD")"
BASEDIR_RON="$(ron_string "$MYSQL_BASEDIR")"
DATADIR_RON="$(ron_string "$MYSQL_DATADIR")"
SOCKET_RON="$(ron_string "$MYSQL_SOCKET")"
LOG_ERROR_RON="$(ron_string "$MYSQL_LOG_ERROR")"
TMPDIR_RON="$(ron_string "$MYSQL_TMPDIR")"
LIBRARY_PATH_RON="$(ron_string "$MYSQL_LIBRARY_PATH")"
HOST_RON="$(ron_string "$MYSQL_HOST")"
PORT_RON="$(ron_string "$MYSQL_PORT")"
USER_RON="$(ron_string "$MYSQL_USER")"
PASS_RON="$(ron_string "$MYSQL_PASSWORD")"
DB_PREFIX_RON="$(ron_string "$MYSQL_DB_PREFIX")"
CONNECT_TIMEOUT_RON="$(ron_string "$MYSQL_CONNECT_TIMEOUT")"
QUERY_TIMEOUT_RON="$(ron_string "$MYSQL_QUERY_TIMEOUT_MS")"
SERVER_START_TIMEOUT_RON="$(ron_string "$MYSQL_SERVER_START_TIMEOUT")"

CONFIG="$WORKDIR/config.ron"
cat > "$CONFIG" <<EOF
Config(
    path_to_bin_target: "$HARNESS_BIN",
    arguments: [
        "@@",
        "--mysqld", $MYSQLD_RON,
        "--basedir", $BASEDIR_RON,
        "--datadir", $DATADIR_RON,
        "--socket", $SOCKET_RON,
        "--log-error", $LOG_ERROR_RON,
        "--tmpdir", $TMPDIR_RON,
        "--library-path", $LIBRARY_PATH_RON,
        "--host", $HOST_RON,
        "--port", $PORT_RON,
        "--user", $USER_RON,
        "--password", $PASS_RON,
        "--database-prefix", $DB_PREFIX_RON,
        "--connect-timeout", $CONNECT_TIMEOUT_RON,
        "--query-timeout-ms", $QUERY_TIMEOUT_RON,
        "--server-start-timeout", $SERVER_START_TIMEOUT_RON,
    ],
    path_to_grammar: "$GRAMMAR",
    path_to_workdir: "$WORKDIR",
    number_of_threads: 1,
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
echo " Nautilus MySQL Grey-box Campaign"
echo "=============================================="
echo " Target:        $TARGET_NAME"
echo " Run ID:        $RUN_ID"
echo " Harness:       $HARNESS_BIN"
echo " mysqld:        $MYSQLD"
echo " Datadir:       $MYSQL_DATADIR"
echo " Socket:        $MYSQL_SOCKET"
echo " Workdir:       $WORKDIR"
echo " Grammar:       $GRAMMAR"
echo " max_tree_size: $MAX_TREE_SIZE"
echo " Timeout:       ${TIMEOUT_MS}ms"
echo " Duration:      ${DURATION}s"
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
echo " MySQL log tail:"
tail -40 "$MYSQL_LOG_ERROR" 2>/dev/null || true
echo "=============================================="
