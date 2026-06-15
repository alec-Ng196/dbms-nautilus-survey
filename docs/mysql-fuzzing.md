# MySQL Fuzzing With Nautilus

This repo now has a MySQL-specific grammar and a MySQL client harness:

- Grammar: `grammars/mysql/mysql_optimizer.py`
- Harness: `harness/src/mysql_harness.c`
- Runner: `scripts/run_mysql_eval.sh`

The grammar targets optimizer-heavy MySQL SQL shapes: derived tables, scalar
subqueries, `ORDER BY`, `LIMIT`, `GROUP BY`, `HAVING`, semijoin-style
`EXISTS`, generated columns, JSON functions, and MySQL optimizer hints.

## Recommended Target Versions

Use one of these historical targets for the survey:

- MySQL 8.0.20: closer to the optimizer features in the prompt and supports
  modern `EXPLAIN FORMAT=JSON`.
- MySQL 5.7.31: useful comparison target and still supports generated columns,
  JSON functions, optimizer hints, and derived-table optimization.

The current grammar avoids 8.0-only features such as CTEs and window functions
so the same file remains mostly usable against both versions.

## Important Coverage Limitation

SQLite fuzzing in this repo links the SQLite engine into the harness process, so
Nautilus sees target coverage directly through AFL instrumentation.

MySQL is client-server. `mysql_harness.c` links only the client library and sends
queries to a separate `mysqld` process. This is enough for black-box crash
detection: if `mysqld` dies or drops the connection, the harness returns exit
code `1`, which this Nautilus fork stores under `outputs/signaled/`.
Internally the current Rust pipeline labels exit code `1` as `UBSAN`; for this
MySQL harness, read that label as "server disconnect/crash observed by client"
unless you also have a server-side sanitizer log.

It is not equivalent to true optimizer coverage-guided fuzzing unless the MySQL
server itself is instrumented and its coverage is exported to the fuzzer. For a
course survey, this harness is a practical bridge. For research-grade coverage,
build `mysqld` with AFL/ASan and add a server-side coverage transport.

For grey-box fuzzing, use:

- Supervisor harness: `harness/src/mysql_supervisor_harness.c`
- Runner: `scripts/run_mysql_greybox.sh`

The supervisor starts the AFL-instrumented `mysqld` before `__AFL_INIT()`, so
the server inherits Nautilus' `__AFL_SHM_ID`. Keep `THREADS=1`; one datadir and
socket cannot be shared by multiple independent Nautilus fork servers.
The supervisor disables MySQL X Plugin and binary logging to reduce noise and
avoid port 33060 conflicts during fuzzing.

## Build The Harness

Install prerequisites:

```bash
sudo apt install afl++ default-libmysqlclient-dev
```

Build:

```bash
make -C harness/src mysql-build mysql-test-build
```

Build the grey-box supervisor harness:

```bash
make -C harness/src mysql-supervisor-build mysql-supervisor-test-build
```

If your package provides MariaDB's compatible helper instead:

```bash
make -C harness/src MYSQL_CONFIG=mariadb_config mysql-build mysql-test-build
```

## Start MySQL

Start a disposable local MySQL server. Use an isolated datadir/container because
the harness creates and drops databases named `nautilus_fuzz_<pid>`.

The MySQL account needs privileges to create and drop databases:

```sql
CREATE USER 'fuzz'@'127.0.0.1' IDENTIFIED BY 'fuzz';
GRANT ALL PRIVILEGES ON *.* TO 'fuzz'@'127.0.0.1';
FLUSH PRIVILEGES;
```

## Smoke Test Grammar Generation

```bash
./target/release/generator -g grammars/mysql/mysql_optimizer.py -t 320 -n 5
```

## Smoke Test Harness

```bash
printf "CREATE TABLE p(id INT); SELECT 1;" > /tmp/mysql-smoke.sql
./harness/mysql/mysql_harness /tmp/mysql-smoke.sql \
  --host 127.0.0.1 --port 3306 --user fuzz --password fuzz
```

Exit code `0` means normal SQL success or normal SQL error. Exit code `1` is
reserved for server disconnect/crash signals.

## Run A Campaign

```bash
MYSQL_USER=fuzz \
MYSQL_PASSWORD=fuzz \
DURATION=300 \
THREADS=1 \
./scripts/run_mysql_eval.sh mysql-8.0.20 pilot
```

Useful knobs:

- `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_SOCKET`, `MYSQL_USER`, `MYSQL_PASSWORD`
- `MYSQL_QUERY_TIMEOUT_MS`: passed to `SET SESSION max_execution_time`
- `TIMEOUT_MS`: Nautilus per-execution timeout around the harness
- `MAX_TREE_SIZE`: grammar derivation bound; start around `320`
- `THREADS`: keep `1` until the setup is stable

Outputs land in `workdirs/<target>_<run_id>/`.

If `mysqld` crashes, restart it before continuing the same campaign. The next
inputs will otherwise only see connection failures and will not add useful
optimizer signal.

## Run A Grey-box Campaign

Assuming you built MySQL 8.0.20 under `/home/duc/mysql-8.0.20/build_afl`:

```bash
make -C harness/src mysql-supervisor-build

export MYSQLD=/home/duc/mysql-8.0.20/build_afl/runtime_output_directory/mysqld
export MYSQL_BASEDIR=/home/duc/mysql-8.0.20/build_afl
export MYSQL_FUZZ_HOME=/home/duc/mysql-fuzz/mysql8020-greybox
export MYSQL_LIBRARY_PATH=/home/duc/openssl_1.1_local/lib:/home/duc/mysql-8.0.20/build_afl/library_output_directory

mkdir -p "$MYSQL_FUZZ_HOME"/{data,run,logs,tmp}
LD_LIBRARY_PATH="$MYSQL_LIBRARY_PATH" "$MYSQLD" \
  --no-defaults \
  --initialize-insecure \
  --basedir="$MYSQL_BASEDIR" \
  --datadir="$MYSQL_FUZZ_HOME/data" \
  --user="$USER"

DURATION=300 THREADS=1 ./scripts/run_mysql_greybox.sh mysql-8.0.20-greybox pilot
```

The first fork-server startup includes `mysqld` startup. If Nautilus fails before
the UI appears, check `logs/error.log` and reduce server startup time by using an
already initialized datadir on a local disk.

## Suggested Survey Workflow

1. Run SQLite as your baseline using the existing `scripts/run_eval.sh`.
2. Build and smoke-test the MySQL harness.
3. Run short MySQL pilots, inspect generated queue entries, and tune grammar
   weights if most inputs are syntax errors.
4. Run longer campaigns on MySQL 8.0.20 and optionally 5.7.31.
5. Compare practical differences: embedded SQLite gives direct coverage, while
   MySQL needs client-server orchestration and has weaker coverage unless the
   server is instrumented.
