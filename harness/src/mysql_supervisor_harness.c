/*
 * mysql_supervisor_harness.c - grey-box MySQL harness for Nautilus.
 *
 * The Nautilus target must speak AFL fork-server. This binary does that, then
 * supervises an AFL-instrumented mysqld child that inherits __AFL_SHM_ID. The
 * server is started once before __AFL_INIT(), and every forked testcase child
 * sends one SQL program to that persistent server.
 *
 * Coverage model:
 *   Nautilus shared bitmap <- mysql_supervisor_harness + instrumented mysqld
 *
 * Run with THREADS=1. A single mysqld/datadir/socket is not safe for multiple
 * independent Nautilus fork servers.
 */

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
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
    const char *mysqld_path;
    const char *basedir;
    const char *datadir;
    const char *socket_path;
    const char *log_error;
    const char *tmpdir;
    const char *library_path;
    const char *host;
    const char *user;
    const char *password;
    const char *db_prefix;
    unsigned int port;
    unsigned int connect_timeout_sec;
    unsigned int query_timeout_ms;
    unsigned int server_start_timeout_sec;
    size_t max_input_size;
};

static pid_t mysqld_pid = -1;
static pid_t supervisor_pid = -1;

static void init_options(struct options *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->host = "127.0.0.1";
    opts->user = "root";
    opts->password = "";
    opts->db_prefix = "nautilus_fuzz";
    opts->port = 3307;
    opts->connect_timeout_sec = 2;
    opts->query_timeout_ms = 1000;
    opts->server_start_timeout_sec = 25;
    opts->max_input_size = 1024 * 1024;
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s <input.sql> --mysqld PATH --basedir DIR --datadir DIR\n"
            "       --socket PATH --log-error PATH --tmpdir DIR [--port PORT]\n"
            "       [--host HOST] [--user USER] [--password PASSWORD]\n"
            "       [--library-path PATH] [--database-prefix NAME]\n"
            "       [--connect-timeout SEC] [--query-timeout-ms MS]\n"
            "       [--server-start-timeout SEC]\n",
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
        if (strcmp(argv[i], "--mysqld") == 0 && i + 1 < argc) {
            opts->mysqld_path = argv[++i];
        } else if (strcmp(argv[i], "--basedir") == 0 && i + 1 < argc) {
            opts->basedir = argv[++i];
        } else if (strcmp(argv[i], "--datadir") == 0 && i + 1 < argc) {
            opts->datadir = argv[++i];
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            opts->socket_path = argv[++i];
        } else if (strcmp(argv[i], "--log-error") == 0 && i + 1 < argc) {
            opts->log_error = argv[++i];
        } else if (strcmp(argv[i], "--tmpdir") == 0 && i + 1 < argc) {
            opts->tmpdir = argv[++i];
        } else if (strcmp(argv[i], "--library-path") == 0 && i + 1 < argc) {
            opts->library_path = argv[++i];
        } else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            opts->host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            if (parse_uint(argv[++i], &opts->port) != 0) return -1;
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            opts->user = argv[++i];
        } else if (strcmp(argv[i], "--password") == 0 && i + 1 < argc) {
            opts->password = argv[++i];
        } else if (strcmp(argv[i], "--database-prefix") == 0 && i + 1 < argc) {
            opts->db_prefix = argv[++i];
        } else if (strcmp(argv[i], "--connect-timeout") == 0 && i + 1 < argc) {
            if (parse_uint(argv[++i], &opts->connect_timeout_sec) != 0) return -1;
        } else if (strcmp(argv[i], "--query-timeout-ms") == 0 && i + 1 < argc) {
            if (parse_uint(argv[++i], &opts->query_timeout_ms) != 0) return -1;
        } else if (strcmp(argv[i], "--server-start-timeout") == 0 && i + 1 < argc) {
            if (parse_uint(argv[++i], &opts->server_start_timeout_sec) != 0) return -1;
        } else {
            return -1;
        }
    }

    if (!opts->mysqld_path || !opts->basedir || !opts->datadir ||
        !opts->socket_path || !opts->log_error || !opts->tmpdir) {
        return -1;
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

static MYSQL *connect_mysql(const struct options *opts) {
    MYSQL *conn = mysql_init(NULL);
    if (!conn) return NULL;

    bool reconnect = false;
    mysql_options(conn, MYSQL_OPT_RECONNECT, &reconnect);
    mysql_options(conn, MYSQL_OPT_CONNECT_TIMEOUT, &opts->connect_timeout_sec);
    mysql_options(conn, MYSQL_OPT_READ_TIMEOUT, &opts->connect_timeout_sec);
    mysql_options(conn, MYSQL_OPT_WRITE_TIMEOUT, &opts->connect_timeout_sec);

    MYSQL *ok = mysql_real_connect(conn,
                                   opts->host,
                                   opts->user,
                                   opts->password,
                                   NULL,
                                   opts->port,
                                   opts->socket_path,
                                   CLIENT_MULTI_STATEMENTS);
    if (!ok) {
        mysql_close(conn);
        return NULL;
    }
    return conn;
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

static int ensure_dir(const char *path) {
    if (mkdir(path, 0755) == 0) return 0;
    return errno == EEXIST ? 0 : -1;
}

static void stop_mysqld(void) {
    if (getpid() != supervisor_pid) return;
    if (mysqld_pid <= 0) return;

    kill(mysqld_pid, SIGTERM);
    for (int i = 0; i < 50; i++) {
        int status = 0;
        pid_t rc = waitpid(mysqld_pid, &status, WNOHANG);
        if (rc == mysqld_pid) {
            mysqld_pid = -1;
            return;
        }
        usleep(100000);
    }

    kill(mysqld_pid, SIGKILL);
    waitpid(mysqld_pid, NULL, 0);
    mysqld_pid = -1;
}

static void signal_stop(int sig) {
    (void)sig;
    stop_mysqld();
    _exit(128 + sig);
}

static int wait_for_mysqld(const struct options *opts) {
    time_t deadline = time(NULL) + opts->server_start_timeout_sec;
    while (time(NULL) < deadline) {
        int status = 0;
        pid_t rc = waitpid(mysqld_pid, &status, WNOHANG);
        if (rc == mysqld_pid) return -1;

        MYSQL *conn = connect_mysql(opts);
        if (conn) {
            mysql_close(conn);
            return 0;
        }
        usleep(200000);
    }
    return -1;
}

static int start_mysqld(const struct options *opts) {
    if (ensure_dir(opts->tmpdir) != 0) return -1;
    unlink(opts->socket_path);

    mysqld_pid = fork();
    if (mysqld_pid < 0) return -1;

    if (mysqld_pid == 0) {
        setenv("AFL_NO_FORKSRV", "1", 1);
        setenv("AFL_QUIET", "1", 1);
        setenv("ASAN_OPTIONS", "detect_leaks=0,abort_on_error=1,symbolize=1", 1);
        setenv("UBSAN_OPTIONS", "halt_on_error=1,exitcode=1", 1);
        if (opts->library_path && *opts->library_path) {
            setenv("LD_LIBRARY_PATH", opts->library_path, 1);
        }

        char basedir[PATH_MAX], datadir[PATH_MAX], socket_arg[PATH_MAX];
        char port[64], pid_file[PATH_MAX], log_error[PATH_MAX], tmpdir[PATH_MAX];
        snprintf(basedir, sizeof(basedir), "--basedir=%s", opts->basedir);
        snprintf(datadir, sizeof(datadir), "--datadir=%s", opts->datadir);
        snprintf(socket_arg, sizeof(socket_arg), "--socket=%s", opts->socket_path);
        snprintf(port, sizeof(port), "--port=%u", opts->port);
        snprintf(pid_file, sizeof(pid_file), "--pid-file=%s.pid", opts->socket_path);
        snprintf(log_error, sizeof(log_error), "--log-error=%s", opts->log_error);
        snprintf(tmpdir, sizeof(tmpdir), "--tmpdir=%s", opts->tmpdir);

        char *const args[] = {
            (char *)opts->mysqld_path,
            (char *)"--no-defaults",
            basedir,
            datadir,
            socket_arg,
            port,
            pid_file,
            log_error,
            tmpdir,
            (char *)"--skip-networking=0",
            (char *)"--bind-address=127.0.0.1",
            (char *)"--default-authentication-plugin=mysql_native_password",
            (char *)"--mysqlx=0",
            (char *)"--skip-log-bin",
            (char *)"--innodb-flush-log-at-trx-commit=0",
            (char *)"--sync-binlog=0",
            NULL,
        };
        execv(opts->mysqld_path, args);
        _exit(127);
    }

    return wait_for_mysqld(opts);
}

int main(int argc, char **argv) {
    struct options opts;
    init_options(&opts);

    if (parse_args(argc, argv, &opts) != 0) {
        usage(argv[0]);
        return 0;
    }

    supervisor_pid = getpid();
    atexit(stop_mysqld);
    signal(SIGINT, signal_stop);
    signal(SIGTERM, signal_stop);

    if (start_mysqld(&opts) != 0) {
        fprintf(stderr, "mysql_supervisor_harness: failed to start mysqld; see %s\n",
                opts.log_error ? opts.log_error : "(no log path)");
        stop_mysqld();
        return 1;
    }

    __AFL_INIT();

    size_t sql_len = 0;
    char *sql = read_input(opts.input_path, opts.max_input_size, &sql_len);
    if (!sql) return 0;

    MYSQL *conn = connect_mysql(&opts);
    if (!conn) {
        free(sql);
        return 1;
    }

    char db_name[128] = {0};
    int crash = prepare_database(conn, &opts, db_name, sizeof(db_name));
    if (!crash) crash = exec_sql(conn, sql);
    if (!crash) cleanup_database(conn, db_name);

    mysql_close(conn);
    free(sql);

    return crash ? 1 : 0;
}
