# PostgreSQL 8.4.1 Fuzzing With Nautilus

This repo adds a PostgreSQL-specific libpq harness and a narrow grammar for
PostgreSQL 8.4.1:

- Grammar: `grammars/postgres/postgres_leftjoin_841.py`
- Harness: `harness/src/postgres_harness.c`
- Runner: `scripts/run_postgres_eval.sh`

The grammar is intentionally not a full PostgreSQL dialect. It focuses on the
query shape associated with CVE-2010-0733: many `LEFT JOIN` clauses, repeated
aliases, integer join keys, and planner settings that prefer hash joins.

## Target

PostgreSQL 8.4.1 was selected because CVE-2010-0733 affects PostgreSQL 8.4.1
and earlier. Public advisories describe an integer overflow in
`src/backend/executor/nodeHash.c` reachable through `SELECT` statements with
many `LEFT JOIN` clauses. PostgreSQL 8.4.2 contains the corresponding fix.

## Build PostgreSQL 8.4.1 With AFL++/ASAN

```bash
cd /home/duc
wget https://ftp.postgresql.org/pub/source/v8.4.1/postgresql-8.4.1.tar.gz
tar -xzf postgresql-8.4.1.tar.gz
cd /home/duc/postgresql-8.4.1

export CC=afl-clang-fast
export AFL_USE_ASAN=1
export CFLAGS="-O1 -g -std=gnu89 -fno-omit-frame-pointer"

./configure \
  --prefix=/home/duc/pgsql841_afl \
  --without-readline \
  --without-zlib \
  --disable-nls

make -j4
make install
```

## Initialize And Start A Persistent Server

```bash
export PG841=/home/duc/pgsql841_afl
export PGFUZZ_HOME=/home/duc/pg-fuzz/pg841
export PGDATA=$PGFUZZ_HOME/data

rm -rf "$PGDATA"
mkdir -p "$PGFUZZ_HOME"/{data,logs,tmp}

AFL_NO_FORKSRV=1 \
AFL_IGNORE_PROBLEMS=1 \
AFL_MAP_SIZE=131072 \
ASAN_OPTIONS=detect_leaks=0,abort_on_error=1,symbolize=1,replace_str=0 \
"$PG841/bin/initdb" \
  -D "$PGDATA" \
  -A trust \
  -E UTF8 \
  --locale=C
```

Append fuzzing-oriented server settings:

```bash
cat >> "$PGDATA/postgresql.conf" <<'EOF'
listen_addresses = '127.0.0.1'
port = 55432
fsync = off
full_page_writes = off
synchronous_commit = off
shared_buffers = 32MB
max_connections = 20
autovacuum = off
log_min_messages = fatal
client_min_messages = warning
EOF
```

Start the server:

```bash
AFL_NO_FORKSRV=1 \
AFL_IGNORE_PROBLEMS=1 \
AFL_MAP_SIZE=131072 \
ASAN_OPTIONS=detect_leaks=0,abort_on_error=1,symbolize=1,replace_str=0,intercept_strlen=0,intercept_strchr=0,intercept_strndup=0 \
UBSAN_OPTIONS=halt_on_error=1,exitcode=1,print_stacktrace=1 \
LD_LIBRARY_PATH="$PG841/lib:${LD_LIBRARY_PATH:-}" \
"$PG841/bin/postgres" \
  -D "$PGDATA" \
  -p 55432 \
  > "$PGFUZZ_HOME/logs/postgres.stdout" \
  2> "$PGFUZZ_HOME/logs/postgres.stderr" &
```

## Build The libpq Harness

Use the system `libpq` for the harness. The PostgreSQL server is instrumented,
but the client library should remain uninstrumented to avoid AFL runtime
conflicts inside the fork server target.

```bash
sudo apt install -y libpq-dev postgresql-client-common

cd /home/duc/dbms-nautilus
make -C harness/src postgres-clean
make -C harness/src postgres-build postgres-test-build
```

## Smoke Tests

Generate sample SQL:

```bash
./target/release/generator \
  -g grammars/postgres/postgres_leftjoin_841.py \
  -t 900 \
  -n 3
```

Run one generated testcase through the harness:

```bash
./target/release/generator \
  -g grammars/postgres/postgres_leftjoin_841.py \
  -t 900 \
  -n 1 > /tmp/pg_cve_grammar_smoke.sql

ASAN_OPTIONS=detect_leaks=0,abort_on_error=1,symbolize=1,replace_str=0,intercept_strlen=0,intercept_strchr=0,intercept_strndup=0 \
AFL_MAP_SIZE=2097152 \
LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-} \
./harness/postgres/postgres_harness_test /tmp/pg_cve_grammar_smoke.sql \
  --host 127.0.0.1 \
  --port 55432 \
  --user duc \
  --password '' \
  --dbname postgres \
  --statement-timeout-ms 3000
```

Exit code `0` means the input completed normally or hit an ordinary SQL error.
The harness returns non-zero when the server connection is lost.

## Run A Campaign

```bash
cd /home/duc/dbms-nautilus

DURATION=10800 \
THREADS=4 \
GENERATE_INPUTS=1 \
MAX_TREE_SIZE=900 \
TIMEOUT_MS=40000 \
PG_STATEMENT_TIMEOUT_MS=30000 \
PG_USER=duc \
PG_DB=postgres \
PG_PORT=55432 \
PG_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu \
./scripts/run_postgres_eval.sh postgres-8.4.1 poc_leftjoin_deep_3h_t4
```

Useful knobs:

- `MAX_TREE_SIZE=900`: allows long PoC-shaped join trees.
- `THREADS=4`: uses multiple harness workers against the persistent server.
- `PG_STATEMENT_TIMEOUT_MS=30000`: lets heavy join queries run longer.
- `TIMEOUT_MS=40000`: outer Nautilus timeout around the harness.

## Triage

Watch campaign outputs and server sanitizer logs:

```bash
watch -n 30 '
echo crashes:
find /home/duc/dbms-nautilus/workdirs/postgres-8.4.1_poc_leftjoin_deep_3h_t4/outputs/signaled -type f 2>/dev/null | wc -l

echo timeouts:
find /home/duc/dbms-nautilus/workdirs/postgres-8.4.1_poc_leftjoin_deep_3h_t4/outputs/timeout -type f 2>/dev/null | wc -l

echo postgres asan:
grep -Ei "AddressSanitizer|UndefinedBehaviorSanitizer|ERROR:|SIGSEGV|integer|overflow|nodeHash|SUMMARY|server process" /home/duc/pg-fuzz/pg841/logs/postgres.stderr | tail -40
'
```

Timeouts are heavy queries, not confirmed crashes. A confirmed candidate should
show a connection loss, an entry in `outputs/signaled/`, or server-side
ASAN/UBSAN/SIGSEGV output in `postgres.stderr`.
