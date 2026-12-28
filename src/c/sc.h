/* sc.h - internal interface of the seccomp user-notification rung (R3).
 *
 * The supervisor traps the sandboxed tree's file, exec, process and
 * network syscalls, decides them against the policy and either lets the
 * kernel continue them or performs them itself and injects the result.
 * x86_64 only, like the Python version.
 */
#ifndef FBX_SC_H
#define FBX_SC_H

#include <limits.h>
#include <linux/filter.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "broker.h"
#include "fusebox.h"
#include "policy.h"
#include "util.h"

/* Outcomes of one notification, as counted in the report. */
enum { OC_CONT, OC_EMUL, OC_ERR, OC_DENY, OC_GONE, OC_BUG, OC_FIFO,
       OC_FALLBACK, OC_N };
extern const char *const sc_oc_name[OC_N];

/* Error kinds a helper leaves in sc_req when it returns -1; they stand in
 * for the Python version's Err, Denied and Gone exceptions. */
enum { EK_NONE, EK_ERR, EK_DENY, EK_GONE };

#define SC_NSYS 512
#define SC_INLINE_FDS 32

typedef struct sc_stat { long n; double t; } sc_stat;

typedef struct sc_worker {
    pthread_t th;
    int own_fs;
    sc_stat stats[SC_NSYS][OC_N];
} sc_worker;

typedef struct sc_req {
    sc_worker *w;
    uint64_t id;
    int tid, nr;
    uint64_t a[6];
    int *fds, nfds, capfds;
    int fdbuf[SC_INLINE_FDS];
    const char *argv;            /* JSON array of a new argv, or NULL */
    int native;
    int ek, eno;
} sc_req;

/* Hash set of (dev, ino) pairs, locked. */
typedef struct diset {
    uint64_t *k;                 /* pairs: dev, ino */
    unsigned char *u;            /* slot in use */
    size_t n, cap;
    pthread_mutex_t lock;
} diset;
void dis_init(diset *s);
void dis_add(diset *s, dev_t dev, ino_t ino);
int dis_has(diset *s, dev_t dev, ino_t ino);

typedef struct sc_sup {
    const char *mode;
    int check, cont_mode, trap_read, gate_reads, guard, trap_exec;
    int host_paths;              /* R1: resolve cwd/fd links on the host */
    dev_t proc_dev;
    pid_t pid, root;
    char selfdir[32];
    broker *b;
    int rootfd, lfd;
    long ndenied;
    uid_t uid;
    diset written, fuse_inos;
    int has_since;
    double since;
    /* R1: what FUSE serves, it decides to run on the kernel's own open
     * of the file (fuse_exec: each gated tree with a trailing "/") */
    strvec fuse_exec, exec_files;
    strvec native_exec;   /* native dirs (with "/"), even inside a gate */
    dev_t ttys[64];
    int nttys;
    int (*kernel_ok)(const char *t, int entry);
    diset bound;                 /* socket files bound inside the tree */
    strvec abstract;             /* "<ino> <hex name>" bound inside the tree */
    strvec bugs;
    sc_worker **workers;
    int nworkers, blocked;
    pthread_mutex_t lock;
} sc_sup;
extern sc_sup SUP;

typedef int (*sc_handler)(sc_req *rq);
extern sc_handler sc_handlers[SC_NSYS];
const char *sc_sysname(int nr);
int sc_sysnr(const char *name);

/* sc_filter.c */
typedef struct sc_prog { struct sock_filter *insns; int n; } sc_prog;
int sc_build_filter(sc_prog *out, uint32_t action, int trap_exec,
                    int trap_read, int trap_files);

/* sc_core.c: error state */
int sc_err(sc_req *rq, int e);
int sc_deny(sc_req *rq, int e);
int sc_gone(sc_req *rq);
int sc_oserr(sc_req *rq);        /* sc_err(rq, errno ? errno : EIO) */

/* replies; each returns an outcome */
int sc_send(sc_req *rq, int64_t val, int err, uint32_t flags);
int sc_cont(sc_req *rq);
int sc_cont_valid(sc_req *rq);
int sc_ok(sc_req *rq, int64_t val);
int sc_fail(sc_req *rq, int code, int oc);
int sc_addfd(sc_req *rq, int fd, int cloexec, int tmp);
int sc_valid(sc_req *rq);        /* 0, or -1 with EK_GONE */
int sc_refuse(const char *what);
int sc_guard(sc_req *rq, int fd, int tmp);
int sc_handle(sc_req *rq);

/* tracee memory */
int sc_mem(sc_req *rq, uint64_t addr, void *buf, size_t n);
int sc_cstr(sc_req *rq, uint64_t addr, char out[PATH_MAX]);
int sc_umask(sc_req *rq);

/* paths and pinned descriptors; fds are closed with the request */
int sc_keep(sc_req *rq, int fd);
int sc_pinned(sc_req *rq, int dirfd, const char *path, int flags);
int sc_resolve(sc_req *rq, const char *p, int flags, int base);
int sc_realpath(sc_req *rq, int fd, char out[PATH_MAX]);
int sc_fd_dir(sc_req *rq, const char *rp);
int sc_base(sc_req *rq, int dirfd, const char *p);
int sc_host_path(sc_req *rq, const char *link, char out[PATH_MAX]);
int sc_at(sc_req *rq, int dirfd, uint64_t addr, char name[PATH_MAX]);
int sc_at_path(sc_req *rq, int dirfd, const char *p, char name[PATH_MAX]);
int sc_relink(sc_req *rq, int pfd, const char *link, char name[PATH_MAX]);
int sc_entry(sc_req *rq, int pfd, const char *name, char out[PATH_MAX]);
int sc_check(sc_req *rq, const char *t);
int sc_check_read(sc_req *rq, const char *t);
int sc_check_obj(sc_req *rq, int o);
void sc_kernel(sc_req *rq, const char *t, int entry);
int sc_entry_op(sc_req *rq, int dirfd, uint64_t addr, int isnew,
                char name[PATH_MAX]);
int sc_pin(sc_req *rq, int pfd, const char *name, int follow);
int sc_pin_path(sc_req *rq, int dirfd, uint64_t addr, int follow,
                int empty_ok);
int sc_pin_fd(sc_req *rq, int fd);
int sc_in_dir(sc_req *rq, int dfd, int um);
void sc_out_dir(sc_req *rq, int old);

/* path strings */
void sc_split(const char *p, char *dir, char *name);
void sc_join(const char *rp, const char *name, char out[PATH_MAX]);
void sc_rewrite(const char *p, int tid, char out[PATH_MAX]);
int sc_in_tree(pid_t pid);
int sc_foreign_proc(const char *t);
int sc_stat_fields(const char *path, char **fields, int max, char *buf,
                   size_t bufsz);

/* supervisor */
int sc_gate(sc_req *rq, int kind, const char *path, int fresh);
int sc_fresh(const struct stat *st);
void sc_wrote(int fd);
void sc_bug(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));
void sc_spawn(void);
void sc_park(void);
void sc_unpark(void);
int sc_parent(sc_req *rq, int base, const char *p, char name[PATH_MAX]);
void sc_register_files(void);
void sc_register_proc(void);
extern const char *const SC_PROC_SELF0[];

/* sc_run.c */
pid_t sc_start(fbx_opts *o, broker *b, void (*prep)(void *), void *arg,
               int trap_files, double *t0,
               pid_t (*launch)(void *, int, const sc_prog *), void *larg,
               void (*ready)(void *), void *rarg);
int sc_addfd_send(int lfd);
int sc_own_ttys(dev_t *out, int max);
int sc_finish(fbx_opts *o, pid_t pid, double t0, const char *rung);
void sc_front(void);
int sc_run(fbx_opts *o, broker *b);

static inline int s32(uint64_t v) { return (int)(int32_t)(uint32_t)v; }

#endif
