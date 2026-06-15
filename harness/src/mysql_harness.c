/*
 * mysql_harness.c - Nautilus/AFL fork-server harness for MySQL fuzzing.
 *
 * This harness is intentionally a MySQL client harness. It sends one generated
 * SQL program to a running mysqld instance, treats ordinary SQL errors as
 * non-crashes, and returns exit code 1 only when the server connection is lost.
 *
 * Build:
 *   make -C harness/src mysql-build
 *
 * Run standalone:
 *   ./harness/mysql/mysql_harness input.sql --host 127.0.0.1 --port 3306 \
 *       --user root --password ''
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__has_include)
#  if __has_include(<mysql/mysql.h>)
#    include <mysql/mysql.h>
#  elif __has_include(<mysql.h>)
#    include <mysql.h>
#  else
#    error "mysql.h not found. Install libmysqlclient-dev or libmariadb-dev."
#  endif
#else
#  include <mysql/mysql.h>
#endif

#ifndef CR_SERVER_GONE_ERROR
#  define CR_SERVER_GONE_ERROR 2006
#endif
#ifndef CR_SERVER_LOST
#  define CR_SERVER_LOST 2013
#endif
#ifndef CR_CONNECTION_ERROR
#  define CR_CONNECTION_ERROR 2002
#endif
#ifndef CR_CONN_HOST_ERROR
#  define CR_CONN_HOST_ERROR 2003
#endif

#ifndef CLIENT_MULTI_STATEMENTS
#  define CLIENT_MULTI_STATEMENTS 65536UL
#endif

#ifndef __AFL_HAVE_MANUAL_CONTROL
#  define __AFL_INIT() do {} while (0)
#endif

struct options {
    const char *input_path;
    const char *host;
    const char *user;
    const char *password;
    const char *socket_path;
    const char *db_prefix;
    unsigned int port;
    unsigned int connect_timeout_sec;
    unsigned int query_timeout_ms;
    size_t max_input_size;
};

static void init_options(struct options *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->host = getenv("MYSQL_FUZZ_HOST");
    opts->user = getenv("MYSQL_FUZZ_USER");
    opts->password = getenv("MYSQL_FUZZ_PASSWORD");
    opts->socket_path = getenv("MYSQL_FUZZ_SOCKET");
    opts->db_prefix = getenv("MYSQL_FUZZ_DB_PREFIX");
    opts->port = 3306;
    opts->connect_timeout_sec = 2;
    opts->query_timeout_ms = 1000;
    opts->max_input_size = 1024 * 1024;

    if (!opts->host) opts->host = "127.0.0.1";
    if (!opts->user) opts->user = "root";
    if (!opts->password) opts->password = "";
    if (!opts->db_prefix) opts->db_prefix = "nautilus_fuzz";

    const char *port_env = getenv("MYSQL_FUZZ_PORT");
    if (port_env && *port_env) opts->port = (unsigned int)strtoul(port_env, NULL, 10);

    const char *timeout_env = getenv("MYSQL_FUZZ_QUERY_TIMEOUT_MS");
    if (timeout_env && *timeout_env) {
        opts->query_timeout_ms = (unsigned int)strtoul(timeout_env, NULL, 10);
    }
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s <input.sql> [--host HOST] [--port PORT] [--user USER]\n"
            "       [--password PASSWORD] [--socket PATH] [--database-prefix NAME]\n"
            "       [--connect-timeout SEC] [--query-timeout-ms MS]\n",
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
            if (parse_uint(argv[++i], &opts->port) != 0) return -1;
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            opts->user = argv[++i];
        } else if (strcmp(argv[i], "--password") == 0 && i + 1 < argc) {
            opts->password = argv[++i];
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            opts->socket_path = argv[++i];
        } else if (strcmp(argv[i], "--database-prefix") == 0 && i + 1 < argc) {
            opts->db_prefix = argv[++i];
        } else if (strcmp(argv[i], "--connect-timeout") == 0 && i + 1 < argc) {
            if (parse_uint(argv[++i], &opts->connect_timeout_sec) != 0) return -1;
        } else if (strcmp(argv[i], "--query-timeout-ms") == 0 && i + 1 < argc) {
            if (parse_uint(argv[++i], &opts->query_timeout_ms) != 0) return -1;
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

static int is_disconnect_error(unsigned int err) {
    return err == CR_SERVER_GONE_ERROR ||
           err == CR_SERVER_LOST ||
           err == CR_CONNECTION_ERROR ||
           err == CR_CONN_HOST_ERROR;
}

static int consume_all_results(MYSQL *conn) {
    for (;;) {
        MYSQL_RES *res = mysql_store_result(conn);
        if (res) {
            mysql_free_result(res);
        } else {
            unsigned int err = mysql_errno(conn);
            if (err && is_disconnect_error(err)) return 1;
        }

        int next = mysql_next_result(conn);
        if (next == 0) continue;
        if (next > 0 && is_disconnect_error(mysql_errno(conn))) return 1;
        break;
    }
    return 0;
}

static int exec_sql(MYSQL *conn, const char *sql) {
    if (mysql_query(conn, sql) != 0) {
        unsigned int err = mysql_errno(conn);
        return is_disconnect_error(err) ? 1 : 0;
    }
    return consume_all_results(conn);
}

static void quote_identifier(char *dst, size_t dst_len, const char *prefix, long pid) {
    snprintf(dst, dst_len, "`%.48s_%ld`", prefix, pid);
}

static int prepare_database(MYSQL *conn, const struct options *opts, char *db_name, size_t db_len) {
    quote_identifier(db_name, db_len, opts->db_prefix, (long)getpid());

    char sql[512];
    snprintf(sql, sizeof(sql), "DROP DATABASE IF EXISTS %s", db_name);
    if (exec_sql(conn, sql)) return 1;

    snprintf(sql, sizeof(sql), "CREATE DATABASE %s", db_name);
    if (exec_sql(conn, sql)) return 1;

    snprintf(sql, sizeof(sql), "USE %s", db_name);
    if (exec_sql(conn, sql)) return 1;

    exec_sql(conn, "SET SESSION sql_log_bin = 0");
    exec_sql(conn, "SET SESSION sql_mode = ''");
    exec_sql(conn, "SET SESSION optimizer_prune_level = 1");

    snprintf(sql, sizeof(sql), "SET SESSION max_execution_time = %u", opts->query_timeout_ms);
    exec_sql(conn, sql);

    return 0;
}

static void cleanup_database(MYSQL *conn, const char *db_name) {
    if (!conn || !db_name || !*db_name) return;

    char sql[512];
    snprintf(sql, sizeof(sql), "DROP DATABASE IF EXISTS %s", db_name);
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

    MYSQL *conn = mysql_init(NULL);
    if (!conn) {
        free(sql);
        return 0;
    }

    bool reconnect = false;
    mysql_options(conn, MYSQL_OPT_RECONNECT, &reconnect);
    mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &opts.connect_timeout_sec);
    mysql_options(conn, MYSQL_OPT_READ_TIMEOUT, &opts.connect_timeout_sec);
    mysql_options(conn, MYSQL_OPT_WRITE_TIMEOUT, &opts.connect_timeout_sec);

    unsigned long flags = CLIENT_MULTI_STATEMENTS;
    MYSQL *ok = mysql_real_connect(conn,
                                   opts.host,
                                   opts.user,
                                   opts.password,
                                   NULL,
                                   opts.port,
                                   opts.socket_path,
                                   flags);
    if (!ok) {
        mysql_close(conn);
        free(sql);
        return 0;
    }

    char db_name[128] = {0};
    int crash = prepare_database(conn, &opts, db_name, sizeof(db_name));
    if (!crash) crash = exec_sql(conn, sql);
    if (!crash) cleanup_database(conn, db_name);

    mysql_close(conn);
    free(sql);

    return crash ? 1 : 0;
}
