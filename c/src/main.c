/* libfusebox, the C port: "exec" runs a command in the sandbox.  The
 * options and their meaning follow cli.py (main_package, exec_parser and
 * run_exec_opts); the fuse (R1, user namespace only) and seccomp rungs
 * are ported. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fusebox.h"
#include "sc.h"

static const char PKG_USAGE[] =
    "usage: libfusebox {exec,run,probe,prompter,rules} ...\n"
    "  exec [options] [--] CMD [ARG...]   run CMD in the sandbox\n"
    "(C port " FBX_VERSION ": exec with the fuse and seccomp rungs)\n";

static const char EXEC_HELP[] =
    "usage: libfusebox exec [options] [--] CMD [ARG...]\n"
    "policy:\n"
    "  --config FILE  --save-config  --write DIR  --protect-write PATH\n"
    "  --secret PATH  --protect-read PATH  --read-ok PATH  --connect ADDR\n"
    "  --gate DIR  --policy FILE  --rules-b64 B64  --ask MODE\n"
    "  --timeout SEC  --log FILE  --no-handoff  --sockets {deny,ask}\n"
    "exec:\n"
    "  --rung {auto,fuse,landlock,seccomp}  --mode {emulate,check,allow,none}\n"
    "  --trap-read  --no-guard  --read-via {auto,fuse,seccomp,landlock}\n"
    "  --no-trap-exec  --threads N  --fresh-since T  -v/--verbose\n"
    "  --stats FILE\n";

static const char *prog = "libfusebox exec";

static void usage_error(const char *fmt, ...)
{
    va_list ap;
    fprintf(stderr, "usage: %s [options] [--] CMD [ARG...]\n%s: error: ",
            prog, prog);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(2);
}

/* "--name VALUE" or "--name=VALUE" at argv[*i]. */
static int opt_val(int argc, char **argv, int *i, const char *name,
                   const char **val)
{
    const char *a = argv[*i];
    size_t n = strlen(name);
    if (strncmp(a, name, n) != 0)
        return 0;
    if (a[n] == '=') {
        *val = a + n + 1;
        return 1;
    }
    if (a[n])
        return 0;
    if (*i + 1 >= argc)
        usage_error("argument %s: expected one argument", name);
    *val = argv[++*i];
    return 1;
}

static const char *choice(const char *name, const char *v,
                          const char *const *ok)
{
    for (int k = 0; ok[k]; k++)
        if (strcmp(v, ok[k]) == 0)
            return v;
    usage_error("argument %s: invalid choice: '%s'", name, v);
    return NULL;
}

static double num(const char *name, const char *v, int integer)
{
    char *end;
    double d = integer ? (double)strtol(v, &end, 10) : strtod(v, &end);
    if (!*v || *end)
        usage_error("argument %s: invalid %s value: '%s'", name,
                    integer ? "int" : "float", v);
    return d;
}

static const char *const SOCKETS[] = {"deny", "ask", NULL};
static const char *const RUNGS[] = {"auto", "fuse", "landlock", "seccomp",
                                    NULL};
static const char *const MODES[] = {"emulate", "check", "allow", "none",
                                    NULL};
static const char *const VIAS[] = {"auto", "fuse", "seccomp", "landlock",
                                   NULL};

/* Options up to the first word that is not one (or "--"); the rest is
 * the command, as argparse's REMAINDER takes it. */
static void parse_exec(fbx_opts *o, int argc, char **argv)
{
    int i;
    for (i = 0; i < argc; i++) {
        const char *a = argv[i], *v;
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (a[0] != '-' || !a[1])
            break;
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            fputs(EXEC_HELP, stdout);
            exit(0);
        }
        if (opt_val(argc, argv, &i, "--config", &v))
            o->config = v;
        else if (!strcmp(a, "--save-config"))
            o->save_config = 1;
        else if (opt_val(argc, argv, &i, "--write", &v))
            sv_push(&o->write, v);
        else if (opt_val(argc, argv, &i, "--protect-write", &v))
            sv_push(&o->protect_write, v);
        else if (opt_val(argc, argv, &i, "--secret", &v))
            sv_push(&o->secret, v);
        else if (opt_val(argc, argv, &i, "--protect-read", &v))
            sv_push(&o->protect_read, v);
        else if (opt_val(argc, argv, &i, "--read-ok", &v))
            sv_push(&o->read_ok, v);
        else if (opt_val(argc, argv, &i, "--connect", &v))
            sv_push(&o->connect, v);
        else if (opt_val(argc, argv, &i, "--gate", &v))
            sv_push(&o->gate, v);
        else if (opt_val(argc, argv, &i, "--policy", &v))
            o->policy = v;
        else if (opt_val(argc, argv, &i, "--rules-b64", &v))
            o->rules_b64 = v;
        else if (opt_val(argc, argv, &i, "--ask", &v)) {
            o->ask = v;
            o->explicit_ |= EX_ASK;
        } else if (opt_val(argc, argv, &i, "--timeout", &v)) {
            o->timeout = num("--timeout", v, 0);
            o->explicit_ |= EX_TIMEOUT;
        } else if (opt_val(argc, argv, &i, "--log", &v))
            o->log = v;
        else if (!strcmp(a, "--no-handoff")) {
            o->no_handoff = 1;
            o->explicit_ |= EX_NO_HANDOFF;
        } else if (opt_val(argc, argv, &i, "--sockets", &v)) {
            o->sockets = choice("--sockets", v, SOCKETS);
            o->explicit_ |= EX_SOCKETS;
        } else if (opt_val(argc, argv, &i, "--rung", &v)) {
            o->rung = choice("--rung", v, RUNGS);
            o->explicit_ |= EX_RUNG;
        } else if (opt_val(argc, argv, &i, "--mode", &v))
            o->mode = choice("--mode", v, MODES);
        else if (!strcmp(a, "--trap-read")) {
            o->trap_read = 1;
            o->explicit_ |= EX_TRAP_READ;
        } else if (!strcmp(a, "--no-guard")) {
            o->guard = 0;
            o->explicit_ |= EX_GUARD;
        } else if (opt_val(argc, argv, &i, "--read-via", &v)) {
            o->read_via = choice("--read-via", v, VIAS);
            o->explicit_ |= EX_READ_VIA;
        } else if (!strcmp(a, "--no-trap-exec")) {
            o->trap_exec = 0;
            o->explicit_ |= EX_TRAP_EXEC;
        } else if (opt_val(argc, argv, &i, "--threads", &v))
            o->threads = (int)num("--threads", v, 1);
        else if (opt_val(argc, argv, &i, "--fresh-since", &v))
            o->fresh_since = num("--fresh-since", v, 0);
        else if (!strcmp(a, "-v") || !strcmp(a, "--verbose"))
            o->verbose = 1;
        else if (opt_val(argc, argv, &i, "--stats", &v)) {
            o->stats = 1;
            o->stats_file = v;
        } else
            usage_error("unrecognized arguments: %s", a);
    }
    o->cmd = argv + i;
    o->ncmd = argc - i;
    if (o->ncmd <= 0)
        usage_error("no command given (put it after --)");
}

static int run_exec_opts(fbx_opts *o)
{
    const char *rung = o->rung;
    if (strcmp(rung, "auto") == 0) {
        /* The probe is not ported: fuse when its user namespace view can
         * be built here, else seccomp, which runs on every host the C
         * port builds for. */
        rung = fuse_unusable() ? "seccomp" : "fuse";
    }
    broker *b = make_broker(o);
    if (!o->trap_read && o->protect_read.n)
        o->trap_read = 1;
    o->gate_reads = o->trap_read;
    if (o->guard && strcmp(rung, "seccomp") == 0
        && strcmp(o->mode, "emulate") == 0)
        o->trap_read = 1;
    int rc;
    if (strcmp(rung, "seccomp") == 0) {
        rc = sc_run(o, b);
    } else if (strcmp(rung, "fuse") == 0) {
        rc = fuse_run(o, b);
    } else {
        fbx_warn("the %s rung is not in the C port yet; nothing ran", rung);
        rc = 126;
    }
    broker_close(b);
    return rc;
}

static int cmd_exec(int argc, char **argv)
{
    fbx_opts o;
    opts_init(&o);
    o.rung = "seccomp";
    parse_exec(&o, argc, argv);
    if (o.config) {
        jval *doc = NULL;
        char *err = NULL;
        if (config_load(o.config, 0, &doc, &err)) {
            fbx_warn("%s; nothing ran", err ? err : o.config);
            return 126;
        }
        o.config_doc = doc;
        config_apply(&o, doc);
    }
    return run_exec_opts(&o);
}

int main(int argc, char **argv)
{
    /* As in Python: a closed pipe or an oversized write is an error the
     * supervisor handles, not a signal that kills it. */
    signal(SIGPIPE, SIG_IGN);
    signal(SIGXFSZ, SIG_IGN);
    if (argc < 2) {
        fputs(PKG_USAGE, stderr);
        return 2;
    }
    if (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
        fputs(PKG_USAGE, stdout);
        return 0;
    }
    if (!strcmp(argv[1], "--version")) {
        puts(FBX_VERSION);
        return 0;
    }
    if (!strcmp(argv[1], "exec"))
        return cmd_exec(argc - 2, argv + 2);
    if (!strcmp(argv[1], "run") || !strcmp(argv[1], "probe")
        || !strcmp(argv[1], "prompter") || !strcmp(argv[1], "rules")) {
        fbx_warn("'%s' is not in the C port yet", argv[1]);
        return 2;
    }
    fputs(PKG_USAGE, stderr);
    return 2;
}
