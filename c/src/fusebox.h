/* fusebox.h -- options and entry points shared by the rungs. */
#ifndef FBX_FUSEBOX_H
#define FBX_FUSEBOX_H
#include "broker.h"

#define FBX_VERSION "0.1.0-c"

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
    int host_paths;              /* set by the fuse rung */
    double fresh_since;          /* < 0: unset */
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
/* NULL when R1 can start here, else why not. */
const char *fuse_unusable(void);

#endif
