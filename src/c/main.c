/* libfusebox, the C port: one command line for both of Python's entry
 * points, cli.main_package ("libfusebox exec|run|probe|prompter|rules")
 * and, when called as fusebox-cli, cli.main (R1 by default, and the
 * direct form "fusebox-cli [options] -- CMD").  Options and their
 * meaning follow cli.py (exec_parser, run_exec_opts, _run_interactive). */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fusebox.h"
#include "sc.h"

static const char PKG_USAGE[] =
    "libfusebox: run one command with file writes and fresh execs gated.\n"
    "\n"
    "  libfusebox exec  [options] -- CMD ...   questions go to --ask (deny, "
    "allow,\n"
    "                                          log, or fd:R[,W] JSON lines)\n"
    "  libfusebox run   [options] -- CMD ...   same, asking on this "
    "terminal\n"
    "  libfusebox prompter SOCK                answer questions sent by\n"
    "                                          exec --ask unix:SOCK on this "
    "tty\n"
    "  libfusebox probe [--json]               what this host supports\n"
    "  libfusebox rules --config FILE          validate and print a JSON "
    "config\n"
    "  libfusebox session start|exec|stop|list one sandbox kept for many "
    "commands\n"
    "                                          (C only; session -h for "
    "more)\n"
    "\n"
    "Exit status is the command's, 126 when the sandbox could not be set "
    "up and\n"
    "nothing ran, 2 for a usage error.\n";

static const char CLI_USAGE[] =
    "Usage:\n"
    "  fusebox-cli [--config FILE] [options] -- CMD ...\n"
    "                                    run CMD in the R1 FUSEbox sandbox\n"
    "                                    (prompts on the terminal when "
    "interactive,\n"
    "                                    else fails closed unless --ask is "
    "set)\n"
    "  fusebox-cli run  [options] -- CMD ...\n"
    "                                    run CMD with interactive terminal "
    "prompts\n"
    "  fusebox-cli exec [options] -- CMD ...\n"
    "                                    run the supervisor directly (--ask "
    "controls\n"
    "                                    answers: deny, allow, log, fd:N, "
    "unix:SOCK)\n"
    "  fusebox-cli probe [--json]        show what this host supports\n"
    "  fusebox-cli prompter SOCK         answer questions sent by --ask "
    "unix:SOCK\n"
    "  fusebox-cli rules --config FILE   validate and print a JSON config "
    "file\n"
    "\n"
    "Pass -h / --help with any form to list all options.\n"
    "Exit status is CMD's, 126 when setup fails (nothing ran), 2 for usage "
    "errors.\n";

static const char EXEC_OPTS[] =
    "policy:\n"
    "  --config FILE  --save-config  --write DIR  --protect-write PATH\n"
    "  --secret PATH  --protect-read PATH  --read-ok PATH  --connect ADDR\n"
    "  --gate DIR  --policy FILE  --rules-b64 B64  --ask MODE\n"
    "  --write-native DIR (fuse rung: DIR writable natively, no gate, even "
    "inside a\n  gated tree; fresh programs there still ask)\n"
    "  --deny-exec PROG  --ask-exec PROG (the fuse rung also keeps PROG "
    "from being\n"
    "  read or copied)\n"
    "  --timeout SEC  --log FILE  --no-handoff  --sockets {deny,ask}\n"
    "exec:\n"
    "  --rung {auto,fuse,landlock,seccomp}  --mode {emulate,check,allow,none}\n"
    "  --trap-read  --no-guard  --read-via {auto,fuse,seccomp,landlock}\n"
    "  --no-trap-exec  --threads N  --fuse-threads N  --fresh-since T\n"
    "  -v/--verbose  --stats FILE\n";

const char *fbx_argv0 = "libfusebox";
static const char *prog = "libfusebox exec";

static void exec_help(FILE *f, const char *dflt)
{
    fprintf(f, "usage: %s [options] [--] CMD [ARG...]\n(default rung: %s)\n",
            prog, dflt);
    fputs(EXEC_OPTS, f);
}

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
void fbx_parse_exec(fbx_opts *o, int argc, char **argv, const char *p,
                    int need_cmd)
{
    int i;
    if (p)
        prog = p;
    for (i = 0; i < argc; i++) {
        const char *a = argv[i], *v;
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (a[0] != '-' || !a[1])
            break;
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            exec_help(stdout, o->rung);
            exit(0);
        }
        if (opt_val(argc, argv, &i, "--config", &v))
            o->config = v;
        else if (!strcmp(a, "--save-config"))
            o->save_config = 1;
        else if (opt_val(argc, argv, &i, "--write", &v))
            sv_push(&o->write, v);
        else if (opt_val(argc, argv, &i, "--write-native", &v))
            sv_push(&o->write_native, v);
        else if (opt_val(argc, argv, &i, "--protect-write", &v))
            sv_push(&o->protect_write, v);
        else if (opt_val(argc, argv, &i, "--secret", &v))
            sv_push(&o->secret, v);
        else if (opt_val(argc, argv, &i, "--protect-read", &v))
            sv_push(&o->protect_read, v);
        else if (opt_val(argc, argv, &i, "--read-ok", &v))
            sv_push(&o->read_ok, v);
        else if (opt_val(argc, argv, &i, "--deny-exec", &v))
            sv_push(&o->deny_exec, v);
        else if (opt_val(argc, argv, &i, "--ask-exec", &v))
            sv_push(&o->ask_exec, v);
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
        else if (opt_val(argc, argv, &i, "--fuse-threads", &v))
            o->fuse_threads = (int)num("--fuse-threads", v, 1);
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
    if (need_cmd && o->ncmd <= 0)
        usage_error("no command given (put it after --)");
}

/* Runs one parsed command line (config already applied): picks the rung
 * (auto: the probe's strongest), builds the broker, dispatches. */
int run_exec_opts(fbx_opts *o)
{
    sc_front();
    const char *rung = o->rung;
    if (strcmp(rung, "auto") == 0) {
        probe_info pi;
        probe_run(&pi);
        rung = probe_pick(&pi);
        if (!rung) {
            probe_free(&pi);
            fbx_warn("no usable rung on this host; nothing ran");
            return 126;
        }
        if (strcmp(rung, "fuse") == 0)
            o->r1_launcher = r1_launcher(&pi, NULL, 0);
        probe_free(&pi);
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
    } else if (strcmp(rung, "landlock") == 0) {
        rc = landlock_run(o, b);
    } else {
        fbx_warn("the %s rung is not in the C port yet; nothing ran", rung);
        rc = 126;
    }
    broker_close(b);
    return rc;
}

/* 0, or 1 after a warning: the config could not be loaded. */
int fbx_apply_config(fbx_opts *o)
{
    if (!o->config)
        return 0;
    jval *doc = NULL;
    char *err = NULL;
    if (config_load(o->config, 0, &doc, &err)) {
        fbx_warn("%s; nothing ran", err ? err : o->config);
        return 1;
    }
    o->config_doc = doc;
    config_apply(o, doc);
    return 0;
}

static int cmd_exec(int argc, char **argv, const char *dflt, const char *p)
{
    fbx_opts o;
    opts_init(&o);
    prog = p;
    o.rung = dflt;
    fbx_parse_exec(&o, argc, argv, NULL, 1);
    if (fbx_apply_config(&o))
        return 126;
    return run_exec_opts(&o);
}

/* run, and fusebox-cli's direct form (direct): prompts on the terminal
 * that is there, an inner pty when stdin and stdout are one, /dev/tty
 * otherwise; without any, run refuses and the direct form runs as exec
 * (deny unless --ask says otherwise). */
static int interactive(int argc, char **argv, const char *dflt,
                       const char *p, int direct)
{
    fbx_opts o;
    opts_init(&o);
    prog = p;
    o.rung = dflt;
    fbx_parse_exec(&o, argc, argv, NULL, 1);
    int asked = (o.explicit_ & EX_ASK) != 0;
    if (asked && !direct)
        usage_error("run answers on the terminal; --ask is for exec");
    if (fbx_apply_config(&o))
        return 126;
    if (asked)
        return run_exec_opts(&o);
    int nhead = (int)(o.cmd - argv);
    if (nhead > 0 && strcmp(argv[nhead - 1], "--") == 0)
        nhead--;
    if (isatty(0) && isatty(1))
        return run_inner_pty(&o, argv, nhead);
    if (isatty(0) || isatty(1) || isatty(2) || !direct) {
        int t = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (t >= 0)
            return run_dev_tty(&o, argv, nhead, t);
    }
    if (!direct) {
        fbx_warn("no controlling terminal for interactive prompts; "
                 "nothing ran");
        return 126;
    }
    return run_exec_opts(&o);
}

/* fusebox-cli (cli.main): R1 by default. */
static int cli_main(int argc, char **argv)
{
    if (argc < 1) {
        fputs(CLI_USAGE, stderr);
        return 2;
    }
    const char *sub = argv[0];
    if (!strcmp(sub, "-h") || !strcmp(sub, "--help")) {
        fputs(CLI_USAGE, stdout);
        fputs("\n", stdout);
        prog = "fusebox-cli";
        exec_help(stdout, "fuse");
        return 0;
    }
    if (!strcmp(sub, "exec"))
        return cmd_exec(argc - 1, argv + 1, "fuse", "fusebox-cli exec");
    if (!strcmp(sub, "run"))
        return interactive(argc - 1, argv + 1, "fuse", "fusebox-cli run", 0);
    if (!strcmp(sub, "probe"))
        return cmd_probe(argc - 1, argv + 1, "fusebox-cli probe");
    if (!strcmp(sub, "prompter"))
        return cmd_prompter(argc - 1, argv + 1);
    if (!strcmp(sub, "rules"))
        return cmd_rules(argc - 1, argv + 1, "fusebox-cli rules");
    if (!strcmp(sub, "session"))
        return cmd_session(argc - 1, argv + 1, "fusebox-cli session");
    return interactive(argc, argv, "fuse", "fusebox-cli", 1);
}

/* libfusebox (cli.main_package): seccomp by default. */
static int pkg_main(int argc, char **argv)
{
    const char *sub = argc > 0 ? argv[0] : "";
    if (!strcmp(sub, "-h") || !strcmp(sub, "--help")) {
        fputs(PKG_USAGE, stdout);
        return 0;
    }
    if (!strcmp(sub, "--version")) {
        puts(FBX_VERSION);
        return 0;
    }
    if (!strcmp(sub, "exec"))
        return cmd_exec(argc - 1, argv + 1, "seccomp", "libfusebox exec");
    if (!strcmp(sub, "run"))
        return interactive(argc - 1, argv + 1, "seccomp", "libfusebox run",
                           0);
    if (!strcmp(sub, "probe"))
        return cmd_probe(argc - 1, argv + 1, "libfusebox probe");
    if (!strcmp(sub, "prompter"))
        return cmd_prompter(argc - 1, argv + 1);
    if (!strcmp(sub, "rules"))
        return cmd_rules(argc - 1, argv + 1, "libfusebox rules");
    if (!strcmp(sub, "session"))
        return cmd_session(argc - 1, argv + 1, "libfusebox session");
    fputs(PKG_USAGE, stderr);
    return 2;
}

int main(int argc, char **argv)
{
    /* As in Python: a closed pipe or an oversized write is an error the
     * supervisor handles, not a signal that kills it. */
    signal(SIGPIPE, SIG_IGN);
    signal(SIGXFSZ, SIG_IGN);
    if (argc >= 2 && !strcmp(argv[1], "_stub"))
        return cmd_stub(argc - 2, argv + 2);
    if (argc >= 2 && !strcmp(argv[1], "_zygote"))
        return cmd_zygote(argc - 2, argv + 2);
    if (argc > 0 && argv[0])
        fbx_argv0 = argv[0];
    const char *base = strrchr(fbx_argv0, '/');
    base = base ? base + 1 : fbx_argv0;
    if (!strcmp(base, "fusebox-cli"))
        return cli_main(argc - 1, argv + 1);
    return pkg_main(argc - 1, argv + 1);
}

