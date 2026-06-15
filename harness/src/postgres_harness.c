/*
 * postgres_harness.c - Nautilus/AFL fork-server harness for PostgreSQL fuzzing.
 *
 * This is a libpq client harness. It sends one generated SQL program to a
 * running PostgreSQL server, ignores ordinary SQL errors, and reports a crash
 * only when the backend connection is lost.
 *
 * Build:
 *   make -C harness/src postgres-build PG_CONFIG=/home/duc/pgsql841_afl/bin/pg_config
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include <libpq-fe.h>

#ifndef __AFL_HAVE_MANUAL_CONTROL
#  define __AFL_INIT() do {} while (0)
#endif

struct options {
    const char *input_path;
    const char *host;
    const char *port;
    const char *user;
    const char *password;
    const char *dbname;
    const char *schema_prefix;
    unsigned int statement_timeout_ms;
    size_t max_input_size;
};

static void init_options(struct options *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->host = getenv("PG_FUZZ_HOST");
    opts->port = getenv("PG_FUZZ_PORT");
    opts->user = getenv("PG_FUZZ_USER");
    opts->password = getenv("PG_FUZZ_PASSWORD");
    opts->dbname = getenv("PG_FUZZ_DB");
    opts->schema_prefix = getenv("PG_FUZZ_SCHEMA_PREFIX");
    opts->statement_timeout_ms = 1000;
    opts->max_input_size = 1024 * 1024;

    if (!opts->host) opts->host = "127.0.0.1";
    if (!opts->port) opts->port = "55432";
    if (!opts->user) opts->user = getenv("USER") ? getenv("USER") : "postgres";
    if (!opts->password) opts->password = "";
    if (!opts->dbname) opts->dbname = "postgres";
    if (!opts->schema_prefix) opts->schema_prefix = "nautilus_pg";

    const char *timeout_env = getenv("PG_FUZZ_STATEMENT_TIMEOUT_MS");
    if (timeout_env && *timeout_env) {
        opts->statement_timeout_ms = (unsigned int)strtoul(timeout_env, NULL, 10);
    }
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s <input.sql> [--host HOST] [--port PORT] [--user USER]\n"
            "       [--password PASSWORD] [--dbname DB] [--schema-prefix NAME]\n"
            "       [--statement-timeout-ms MS]\n",
            argv0);
}

static int parse_uint(const char *value, unsigned int *out) {
    char *end = NULL;
    errno = 0;
    unsigned long parsed = strtoul(value, &end, 10);
    if (errno || !end || *end || parsed > UINT_MAX) return -1;
    *out = (unsigned int)parsed;
    return 0;
}

static int parse_args(int argc, char **argv, struct options *opts) {
    if (argc < 2) return -1;
    opts->input_path = argv[1];

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            opts->host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            opts->port = argv[++i];
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            opts->user = argv[++i];
        } else if (strcmp(argv[i], "--password") == 0 && i + 1 < argc) {
            opts->password = argv[++i];
        } else if (strcmp(argv[i], "--dbname") == 0 && i + 1 < argc) {
            opts->dbname = argv[++i];
        } else if (strcmp(argv[i], "--schema-prefix") == 0 && i + 1 < argc) {
            opts->schema_prefix = argv[++i];
        } else if (strcmp(argv[i], "--statement-timeout-ms") == 0 && i + 1 < argc) {
            if (parse_uint(argv[++i], &opts->statement_timeout_ms) != 0) return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

static char *read_input(const char *path, size_t max_size, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }

    long sz = ftell(f);
    if (sz <= 0 || (size_t)sz > max_size) {
        fclose(f);
        return NULL;
    }

    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }

    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = '\0';
    *out_len = n;
    return buf;
}

static int exec_sql(PGconn *conn, const char *sql) {
    PGresult *res = PQexec(conn, sql);
    if (!res) return 1;

    ExecStatusType status = PQresultStatus(res);
    PQclear(res);

    if (PQstatus(conn) == CONNECTION_BAD) return 1;

    switch (status) {
        case PGRES_COMMAND_OK:
        case PGRES_TUPLES_OK:
        case PGRES_EMPTY_QUERY:
            return 0;
        default:
            return PQstatus(conn) == CONNECTION_BAD ? 1 : 0;
    }
}

static PGconn *connect_postgres(const struct options *opts) {
    PGconn *conn = PQsetdbLogin(opts->host,
                                opts->port,
                                NULL,
                                NULL,
                                opts->dbname,
                                opts->user,
                                opts->password);
    if (!conn) return NULL;
    if (PQstatus(conn) != CONNECTION_OK) {
        PQfinish(conn);
        return NULL;
    }
    return conn;
}

static void quote_identifier(char *dst, size_t dst_len, const char *prefix, long pid) {
    snprintf(dst, dst_len, "\"%.48s_%ld\"", prefix, pid);
}

static int prepare_schema(PGconn *conn, const struct options *opts, char *schema_name, size_t schema_len) {
    quote_identifier(schema_name, schema_len, opts->schema_prefix, (long)getpid());

    char sql[512];
    snprintf(sql, sizeof(sql), "DROP SCHEMA IF EXISTS %s CASCADE", schema_name);
    if (exec_sql(conn, sql)) return 1;

    snprintf(sql, sizeof(sql), "CREATE SCHEMA %s", schema_name);
    if (exec_sql(conn, sql)) return 1;

    snprintf(sql, sizeof(sql), "SET search_path TO %s", schema_name);
    if (exec_sql(conn, sql)) return 1;

    exec_sql(conn, "SET client_min_messages TO warning");
    exec_sql(conn, "SET enable_hashjoin TO on");
    exec_sql(conn, "SET enable_mergejoin TO off");
    exec_sql(conn, "SET enable_nestloop TO off");

    snprintf(sql, sizeof(sql), "SET statement_timeout TO %u", opts->statement_timeout_ms);
    exec_sql(conn, sql);

    return 0;
}

static void cleanup_schema(PGconn *conn, const char *schema_name) {
    if (!conn || !schema_name || !*schema_name) return;
    char sql[512];
    snprintf(sql, sizeof(sql), "DROP SCHEMA IF EXISTS %s CASCADE", schema_name);
    exec_sql(conn, sql);
}

int main(int argc, char **argv) {
    struct options opts;
    init_options(&opts);

    if (parse_args(argc, argv, &opts) != 0) {
        usage(argv[0]);
        return 0;
    }

    __AFL_INIT();

    size_t sql_len = 0;
    char *sql = read_input(opts.input_path, opts.max_input_size, &sql_len);
    if (!sql) return 0;

    PGconn *conn = connect_postgres(&opts);
    if (!conn) {
        free(sql);
        return 1;
    }

    char schema_name[128] = {0};
    int crash = prepare_schema(conn, &opts, schema_name, sizeof(schema_name));
    if (!crash) crash = exec_sql(conn, sql);
    if (!crash) cleanup_schema(conn, schema_name);

    PQfinish(conn);
    free(sql);

    return crash ? 1 : 0;
}
