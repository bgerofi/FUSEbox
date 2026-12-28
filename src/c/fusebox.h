/* fusebox.h -- options and entry points shared by the rungs. */
#ifndef FBX_FUSEBOX_H
#define FBX_FUSEBOX_H
#include "broker.h"

#define FBX_VERSION "0.1.2-c"

/* Bits of fbx_opts.explicit_: options given on the command line, which a
 * --config preset must not override (port of TrackStoreAction). */
enum {
    EX_ASK = 1 << 0, EX_TIMEOUT = 1 << 1, EX_NO_HANDOFF = 1 << 2,
    EX_SOCKETS = 1 << 3, EX_RUNG = 1 << 4, EX_TRAP_READ = 1 << 5,
    EX_READ_VIA = 1 << 6, EX_GUARD = 1 << 7, EX_TRAP_EXEC = 1 << 8,
};

typedef struct fbx_opts {
    /* policy (core.add_policy_args) */
    const char *config;
    int save_config;
    strvec write, protect_write, secret, protect_read, read_ok, connect;
    /* --write-native: writable natively, no gate, even inside a gated
     * tree; only the exec trap still sees fresh programs there */
    strvec write_native;
    strvec deny_exec, ask_exec;  /* exact exec rules: deny, ask */
    strvec gate;                 /* extra gated write roots (rules) */
    const char *policy, *rules_b64, *ask, *log, *sockets;
    double timeout;
    int no_handoff;
    unsigned explicit_;
    jval *config_doc;            /* parsed --config, owned */
    const jval *config_rules;
    /* exec */
    const char *rung;            /* auto|fuse|landlock|seccomp */
    const char *read_via;        /* auto|fuse|seccomp|landlock */
    int guard, trap_exec;        /* default on */
    int trap_read, stats, no_view;
    const char *stats_file;
    const char *mode;            /* emulate|check|allow|none */
    int threads, verbose, gate_reads;
    int fuse_threads;            /* readers per fuse gate */
    int host_paths;              /* set by the fuse rung */
    const char *r1_launcher;     /* userns|bwrap; NULL: probe it */
    /* R2 check mode: whether Landlock lets the command do a checked
     * write itself (entry: it makes, removes or renames t); NULL: yes */
    int (*kernel_ok)(const char *t, int entry);
    double fresh_since;          /* < 0: unset */
    /* R1: the programs served execute-only (policy_exec_only) and the
     * gated trees; FUSE decides their execs, so the trap skips them --
     * except under the native dirs, which FUSE never sees. */
    strvec exec_files, fuse_exec_dirs, native_exec_dirs;
    char **cmd;
    int ncmd;
} fbx_opts;

void opts_init(fbx_opts *o);
broker *make_broker(fbx_opts *o);
int prompt_connect(const char *path, fbx_opts *o);

/* proc_info: pid, exe and the first 16 argv words as reqinfo.extra. */
typedef struct procinfo {
    reqinfo ri;
    char exe[4096];
    char *extra;
} procinfo;
void proc_info(int pid, procinfo *pi);
void procinfo_free(procinfo *pi);

int config_load(const char *path, int missing_ok, jval **doc, char **err);
/* apply_config: presets from a config doc, unless given explicitly. */
void config_apply(fbx_opts *o, const jval *doc);

/* fuse.c: the fuse rung (R1). */
int fuse_run(fbx_opts *o, broker *b);
/* A session: one R1 view kept for many commands.  open starts o->cmd (the
 * zygote) in it with ctl as its fd 0 and mask hidden; gate adds a gated
 * (and, with write, writable) directory for the rest of the session;
 * close reaps once its processes are killed, reporting the session. */
typedef struct r1run r1run;
r1run *r1_session_open(fbx_opts *o, broker *b, int ctl, const char *mask);
pid_t r1_session_pid(const r1run *r);
int r1_session_gate(r1run *r, const char *dir, int write, char *err,
                    size_t n);
int r1_session_close(r1run *r);

/* sc_run.c: the supervisor's counters now, and the stats file's JSON line
 * for what they gained since base (NULL: since the start). */
typedef struct sc_snap sc_snap;
sc_snap *sc_snap_take(void);
void sc_stats_json(const sc_snap *base, double wall, const char *rung,
                   sbuf *out);

/* session.c: fusebox session start|exec|stop|list, and the zygote that
 * starts a session's commands inside its view (hidden _zygote). */
int cmd_session(int argc, char **argv, const char *prog);
int cmd_zygote(int argc, char **argv);

/* landlock.c: the landlock rung (R2). */
int landlock_run(fbx_opts *o, broker *b);

/* probe.c: what this host supports (caps.py). */
typedef struct probe_info {
    char kernel[128];
    int seccomp_user_notif, addfd_send, landlock_abi, mount_setattr;
    int dev_fuse;
    const char *userns, *userns_fuse;
    /* malloc'd; NULL where the file is missing */
    char *fusermount, *apparmor_restrict_userns, *max_user_namespaces;
    char *io_uring_disabled, *bwrap;
    strvec rungs;                /* supported, strongest first */
} probe_info;
extern const char *const FBX_IMPLEMENTED[];
int probe_seccomp_user_notif(void);
int probe_addfd_send(void);
int probe_landlock_abi(void);
const char *probe_userns(int want_fuse);
const char *r1_launcher(const probe_info *pi, char *why, size_t n);
void probe_run(probe_info *pi);
void probe_free(probe_info *pi);
const char *probe_pick(const probe_info *pi);
int cmd_probe(int argc, char **argv, const char *prog);

/* bwrap.c: R1 through the system's bubblewrap. */
char *bwrap_check(void);
int cmd_stub(int argc, char **argv);

/* The other subcommands: rules (config.c), prompter (prompt.c), and the
 * terminal side of run (run.c), which starts "exec --ask fd:N" with
 * head (the options as given) and prompts on the terminal. */
int cmd_rules(int argc, char **argv, const char *prog);
int cmd_prompter(int argc, char **argv);
char *format_request(const jval *q);
/* {decision, scope, what} for a prompt key (y f d s n x), else NULL */
const char *const *prompt_key(int ch);
/* "{"t": "answer", ...}\n" for question q answered with prompt key k */
char *prompt_answer(const jval *q, const char *const *k);
/* JSON values equal as written (ids of questions; NULL is null) */
int json_same(const jval *a, const jval *b);
/* Python repr() of a JSON value (config.c) */
void py_repr(sbuf *b, const jval *v);
int run_inner_pty(fbx_opts *o, char *const *head, int nhead);
int run_dev_tty(fbx_opts *o, char *const *head, int nhead, int tty_fd);
extern const char *fbx_argv0;
int run_exec_opts(fbx_opts *o);
/* main.c: exec's options into o (exits 2 on a bad one; without need_cmd
 * no command is required), and the --config file applied (1: failed). */
void fbx_parse_exec(fbx_opts *o, int argc, char **argv, const char *prog,
                    int need_cmd);
int fbx_apply_config(fbx_opts *o);

#endif
