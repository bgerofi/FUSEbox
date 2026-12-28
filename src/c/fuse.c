/* The fuse rung (R1), a port of fuse.py.  The command runs in a user and
 * mount namespace whose view of the host is read-only except for the
 * gated trees (home, the working directory, --write and --gate), each
 * covered by a FUSE pass-through that a thread of this process serves on
 * the host.  A write there, or a read of a --secret or --protect-read tree
 * when the view gates reads, goes through the policy and may park until a
 * question is answered; the seccomp supervisor runs alongside for exec,
 * the network and, when the view cannot gate them, reads. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <linux/fuse.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fusebox.h"
#include "sc.h"
#include "bwrap.h"

#define LINGER 10                /* s a gate may outlive the command */
#define MAX_WRITE (1 << 20)
#define MAX_PAGES_N 256
#define BUFSZ (MAX_WRITE + 8192)
#define TTL_S FOPT.ttl           /* entry and attribute cache, s */
#define TTL_NS 0

/* Experimental kernel-cache options for measuring (FUSEBOX_FUSE, a comma
 * list: wb, rdplus, rdplus_always, cachedir, ttl=S, spin=US, spincap=N,
 * pin=CPUS, noasync, bg=N), read once per run; none is on unless asked.
 * pin=0-3+8 puts the readers of the gates (not the execute-only one) one
 * per CPU of the list, round robin; the command keeps the launcher's
 * affinity.  noasync drops FUSE_ASYNC_READ (readahead then needs no
 * background request); bg=N sets max_background (default 64).  noopen
 * (experiment) answers OPEN with ENOSYS so the kernel sends no OPEN or
 * RELEASE for files: READ and WRITE then open by path, with the policy
 * check there instead of at open.  rootrw, for running tasks that
 * create entries in / (not a policy: those writes are not gated), leaves
 * the root mount writable in the view. */
static struct {
    int wb, rdplus, rdplus_always, cachedir, rootrw;
    uint64_t ttl;
    long spin_us;
    int spin_cap;
    int npin;
    int pin[1024];
    int noasync, bg, noopen;
} FOPT = { 0, 0, 0, 0, 0, 1, 0, 2, 0, { 0 }, 0, 0, 0 };

/* "0-3+8" -> 0 1 2 3 8 */
static void pin_parse(const char *s)
{
    while (*s && FOPT.npin < 1024) {
        char *e;
        long a = strtol(s, &e, 10), b = a;
        if (e == s)
            return;
        if (*e == '-')
            b = strtol(e + 1, &e, 10);
        for (long c = a; c <= b && FOPT.npin < 1024; c++)
            FOPT.pin[FOPT.npin++] = (int)c;
        s = *e == '+' ? e + 1 : e;
        if (*e != '+')
            return;
    }
}

static void fopt_parse(void)
{
    const char *e = getenv("FUSEBOX_FUSE");
    if (!e || !*e)
        return;
    char *dup = strdup(e), *save = NULL;
    for (char *t = strtok_r(dup, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        if (!strcmp(t, "wb"))
            FOPT.wb = 1;
        else if (!strcmp(t, "rdplus"))
            FOPT.rdplus = 1;
        else if (!strcmp(t, "rdplus_always"))
            FOPT.rdplus = FOPT.rdplus_always = 1;
        else if (!strcmp(t, "cachedir"))
            FOPT.cachedir = 1;
        else if (!strcmp(t, "rootrw"))
            FOPT.rootrw = 1;
        else if (!strncmp(t, "ttl=", 4))
            FOPT.ttl = strtoull(t + 4, NULL, 10);
        else if (!strncmp(t, "spin=", 5))
            FOPT.spin_us = strtol(t + 5, NULL, 10);
        else if (!strncmp(t, "spincap=", 8))
            FOPT.spin_cap = (int)strtol(t + 8, NULL, 10);
        else if (!strncmp(t, "pin=", 4))
            pin_parse(t + 4);
        else if (!strcmp(t, "noasync"))
            FOPT.noasync = 1;
        else if (!strcmp(t, "noopen"))
            FOPT.noopen = 1;
        else if (!strncmp(t, "bg=", 3))
            FOPT.bg = (int)strtol(t + 3, NULL, 10);
    }
    free(dup);
}
#define PARK (-1)                /* an op's "wait for the answer" */
/* FLUSH would only be acknowledged, yet costs a round trip and an inode
 * lock in the kernel on every close: FOPEN_NOFLUSH (7.35) spares both, and
 * an older kernel turns FLUSH off for the connection on ENOSYS. */
#ifndef FOPEN_NOFLUSH
#define FOPEN_NOFLUSH (1 << 5)
#endif
#define OPEN_FLAGS (FOPEN_KEEP_CACHE | FOPEN_NOFLUSH)
#define FUSE_DIRENTPLUS_SIZE_N(nl) \
    FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS + (nl))
/* The kernel's open of a file it is about to run (__FMODE_EXEC). */
#define FMODE_EXEC 040
/* Synthetic inode used once at startup to verify FMODE_EXEC in FUSE_OPEN. */
#define PROBE_NID ((uint64_t)1 << 62)
/* After an allowed exec of an execute-only program, its process may open
 * it once more for this long: an interpreter reading its script. */
#define GRANT_S 5.0

#define SSH_CONFIG "/etc/ssh/ssh_config"
#define SSH_CONFIG_D "/etc/ssh/ssh_config.d"
#define SSH_MAX_FILES 64
#define SSH_MAX_FILE (1 << 20)
#define SSH_MAX_TOTAL (2 << 20)
#define SSH_MAX_DEPTH 8

#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x4
#endif
#ifndef MOUNT_ATTR_RDONLY
#define MOUNT_ATTR_RDONLY 0x1
#endif
#ifndef MS_NOSYMFOLLOW
#define MS_NOSYMFOLLOW 256
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

#define OSERR (errno ? errno : EIO)

static void flog(const char *fmt, ...) FBX_ATTR_FMT(1, 2);
static void flog(const char *fmt, ...)
{
    char buf[4096];
    int n = snprintf(buf, sizeof buf, "[fusegate] ");
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(buf + n, sizeof buf - (size_t)n - 1, fmt, ap);
    va_end(ap);
    if (m < 0)
        m = 0;
    n += m;
    if (n > (int)sizeof buf - 2)
        n = (int)sizeof buf - 2;
    buf[n++] = '\n';
    write_all(2, buf, (size_t)n);
}

/* p is root or below it (Python's under(): "/" covers only itself). */
static int under(const char *p, const char *root)
{
    size_t n = strlen(root);
    return strncmp(p, root, n) == 0 && (p[n] == 0 || p[n] == '/');
}

static int under_any(const char *p, const strvec *v)
{
    for (size_t i = 0; i < v->n; i++)
        if (under(p, v->v[i]))
            return 1;
    return 0;
}

/* Some member of v is d or below it. */
static int any_under(const strvec *v, const char *d)
{
    for (size_t i = 0; i < v->n; i++)
        if (under(v->v[i], d))
            return 1;
    return 0;
}

static int is_dir(const char *p)
{
    struct stat st;
    return stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

static char *pdirname(const char *p)
{
    const char *s = strrchr(p, '/');
    if (!s || s == p)
        return xstrdup("/");
    return xstrndup(p, (size_t)(s - p));
}

/* ---- a small chained hash map, (u64, u64) -> pointer ---- */

typedef struct ment { uint64_t a, b; void *v; struct ment *next; } ment;
typedef struct umap { ment **t; size_t n, cap; } umap;

static size_t um_hash(uint64_t a, uint64_t b, size_t cap)
{
    uint64_t h = (a ^ (b * 0x9e3779b97f4a7c15ULL)) * 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 31;
    return (size_t)(h & (cap - 1));
}

static ment **um_slot(umap *m, uint64_t a, uint64_t b)
{
    if (!m->cap)
        return NULL;
    ment **pp = &m->t[um_hash(a, b, m->cap)];
    while (*pp && ((*pp)->a != a || (*pp)->b != b))
        pp = &(*pp)->next;
    return pp;
}

static void *um_get(umap *m, uint64_t a, uint64_t b)
{
    ment **pp = um_slot(m, a, b);
    return pp && *pp ? (*pp)->v : NULL;
}

static void um_grow(umap *m)
{
    size_t cap = m->cap ? m->cap * 2 : 64;
    ment **t = xcalloc(cap, sizeof *t);
    for (size_t i = 0; i < m->cap; i++) {
        ment *e = m->t[i];
        while (e) {
            ment *nx = e->next;
            size_t h = um_hash(e->a, e->b, cap);
            e->next = t[h];
            t[h] = e;
            e = nx;
        }
    }
    free(m->t);
    m->t = t;
    m->cap = cap;
}

static void um_put(umap *m, uint64_t a, uint64_t b, void *v)
{
    ment **pp = um_slot(m, a, b);
    if (pp && *pp) {
        (*pp)->v = v;
        return;
    }
    if (m->n + 1 > m->cap)
        um_grow(m);
    pp = um_slot(m, a, b);
    ment *e = xcalloc(1, sizeof *e);
    e->a = a;
    e->b = b;
    e->v = v;
    *pp = e;
    m->n++;
}

static void *um_del(umap *m, uint64_t a, uint64_t b)
{
    ment **pp = um_slot(m, a, b);
    if (!pp || !*pp)
        return NULL;
    ment *e = *pp;
    void *v = e->v;
    *pp = e->next;
    free(e);
    m->n--;
    return v;
}

/* ---- state ---- */

typedef struct sshf { char *dst, *data; size_t n; } sshf;

/* What the child builds (port of fuse.View for R1). */
typedef struct view {
    strvec fuse, ro_fuse, natives;
    int quiet, ro, ask_read, private_pts;
    int fuse_threads;            /* readers per gate, <= MAX_READERS */
    const char *argv0;
    sshf *ssh;
    int nssh;
    strvec exec_files;           /* served execute-only (policy_exec_only) */
    char *exec_probe;            /* startup sentinel name on fuse[0] */
    double fresh_since;          /* < 0: unset */
    int trap_exec;
    const char *mask;            /* a session's dir, hidden in the view */
} view;

/* Readers per gate at most: the fds of one gate go in one message. */
#define MAX_READERS 64

typedef struct node { char *path; int64_t nlookup; uint64_t dev, ino; } node;
typedef struct ofile { int fd, wr; } ofile;
typedef struct dent { char *name; uint64_t ino; uint32_t type; } dent;
typedef struct dlist { dent *v; size_t n, cap; } dlist;

typedef struct grant { uint32_t pid; uint64_t nid; double until; } grant;

struct server;
struct worker;
typedef struct gate {
    struct server *srv;
    int fd, open;
    const char *root;
    pthread_mutex_t lock;        /* the four maps and next_* */
    umap nodes, bykey, files, dirs;
    uint64_t next_nid, next_fh;
    struct worker *w;            /* its readers */
    int nw, stop, exited;        /* stop, exited: atomic */
    int *spare, nspare;          /* clones of fd the child made */
    /* The execute-only gate: its programs, named "0".."n-1" at its root,
     * and the opens an allowed exec grants (under lock). */
    int exec;
    const strvec *xfiles;
    grant *grants;
    size_t ngrants, capgrants;
    const char *probe_name;      /* startup FMODE_EXEC probe on gate 0 */
} gate;

/* The call a thread serves.  Its reply goes to the fd it was read from:
 * the kernel looks a reply up among that fd's calls only. */
typedef struct ctx {
    int fd;
    const struct fuse_in_header *h;
    const unsigned char *b;
    size_t n;
    strvec cur;                  /* approved while replaying a call */
    unsigned char *buf, *obuf;
} ctx;

static __thread ctx *T;
static __thread int AS_CALLER;  /* the request runs as its caller (as_caller) */

typedef struct worker {
    pthread_t th;
    gate *g;
    int fd, started, done;       /* done: atomic */
    long spin_win;               /* adaptive spin window, ns */
    ctx c;
} worker;

/* A call waiting for the answer to its question; cur is what was already
 * approved while it was replayed. */
typedef struct waiter {
    struct waiter *next;
    gate *g;
    int fd;
    struct fuse_in_header h;
    unsigned char *body;
    size_t blen;
    strvec cur;
} waiter;

typedef struct pend {
    struct pend *next;
    char *key;                   /* kind digit, then the path */
    waiter *w;
    double at;
} pend;

typedef struct answer { struct answer *next; char *key; int yes; } answer;
typedef struct intr { gate *g; uint64_t unique; int tid, fd; char *key; } intr;
/* An INTERRUPT read before its call was parked by another reader. */
typedef struct early { gate *g; uint64_t unique; double at; } early;

typedef struct server {
    view *o;
    broker *b;
    gate *gates;
    int ngates, started, nthreads;   /* ngates, started: atomic */
    int extra, capgates;         /* gate slots kept for a session's adds */
    pthread_mutex_t plock;       /* pending, intr, early, questions, eintr */
    pend *pending;
    long ops, questions, lost, eintr;   /* ops, lost: atomic */
    int spinners;                /* atomic: workers spinning now */
    long spin_hit, spin_miss, spin_ns;  /* atomic */
    intr *intr;
    int nintr, capintr;
    early *early;
    int nearly;
    int ans_r, ans_w;            /* answers; a reader ending */
    pthread_mutex_t alock;       /* answers, dead */
    answer *ahead, **atail;
    int dead, status_set;
    bw_launch *bw;               /* gates mounted from the host (bwrap) */
    int outsiders;               /* atomic */
    int no_fmode_exec;           /* test hook: LVSB_NO_FMODE_EXEC */
    int probe_active;            /* atomic: gate 0 accepts probe lookup */
    int fmode_exec;              /* atomic: 1 if probe saw FMODE_EXEC */
    int exec_fallback;           /* atomic: 1 when seccomp handles exec */
    ctx cc;                      /* the control thread's, for replays */
} server;

static const char *const OPN[] = {
    [1] = "LOOKUP", [2] = "FORGET", [3] = "GETATTR", [4] = "SETATTR",
    [5] = "READLINK", [6] = "SYMLINK", [8] = "MKNOD", [9] = "MKDIR",
    [10] = "UNLINK", [11] = "RMDIR", [12] = "RENAME", [13] = "LINK",
    [14] = "OPEN", [15] = "READ", [16] = "WRITE", [17] = "STATFS",
    [18] = "RELEASE", [20] = "FSYNC", [21] = "SETXATTR", [22] = "GETXATTR",
    [23] = "LISTXATTR", [24] = "REMOVEXATTR", [25] = "FLUSH", [26] = "INIT",
    [27] = "OPENDIR", [28] = "READDIR", [29] = "RELEASEDIR",
    [30] = "FSYNCDIR", [31] = "GETLK", [32] = "SETLK", [33] = "SETLKW",
    [34] = "ACCESS", [35] = "CREATE", [36] = "INTERRUPT", [37] = "BMAP",
    [38] = "DESTROY", [39] = "IOCTL", [40] = "POLL", [42] = "BATCH_FORGET",
    [43] = "FALLOCATE", [44] = "READDIRPLUS", [45] = "RENAME2",
    [46] = "LSEEK", [47] = "COPY_FILE_RANGE", [52] = "STATX",
};

static const char *opname(uint32_t op)
{
    static __thread char num[16];
    if (op < sizeof OPN / sizeof *OPN && OPN[op])
        return OPN[op];
    snprintf(num, sizeof num, "%u", op);
    return num;
}

/* ---- replies ---- */

static void reply_iov(gate *g, uint64_t unique, const struct iovec *iov,
                      int n)
{
    struct fuse_out_header oh;
    struct iovec v[4];
    size_t len = sizeof oh;
    for (int i = 0; i < n; i++) {
        v[i + 1] = iov[i];
        len += iov[i].iov_len;
    }
    oh.len = (uint32_t)len;
    oh.error = 0;
    oh.unique = unique;
    v[0].iov_base = &oh;
    v[0].iov_len = sizeof oh;
    if (!g->open || writev(T->fd, v, n + 1) < 0)
        __atomic_fetch_add(&g->srv->lost, 1, __ATOMIC_RELAXED);
}

static void reply(gate *g, uint64_t unique, const void *p, size_t n)
{
    struct iovec v;
    v.iov_base = (void *)p;
    v.iov_len = n;
    reply_iov(g, unique, &v, n ? 1 : 0);
}

static void send_err(gate *g, int fd, uint64_t unique, int code)
{
    struct fuse_out_header oh;
    oh.len = sizeof oh;
    oh.error = -code;
    oh.unique = unique;
    if (!g->open || write(fd, &oh, sizeof oh) < 0)
        __atomic_fetch_add(&g->srv->lost, 1, __ATOMIC_RELAXED);
}

static void gate_err(gate *g, uint64_t unique, int code)
{
    send_err(g, T->fd, unique, code);
}

/* ---- nodes ---- */

static void free_strp(char **p)
{
    free(*p);
}

/* A copy: another reader may rename or forget the node meanwhile. */
static char *gpath(gate *g, uint64_t nid)
{
    pthread_mutex_lock(&g->lock);
    node *n = um_get(&g->nodes, nid, 0);
    char *p = n ? xstrdup(n->path) : NULL;
    pthread_mutex_unlock(&g->lock);
    return p;
}

static uint64_t remember(gate *g, const char *p, const struct stat *st)
{
    char *c = xstrdup(p);
    pthread_mutex_lock(&g->lock);
    uint64_t nid = (uint64_t)(uintptr_t)um_get(&g->bykey, st->st_dev,
                                               st->st_ino);
    node *n = nid ? um_get(&g->nodes, nid, 0) : NULL;
    if (!n) {
        nid = g->next_nid++;
        n = xcalloc(1, sizeof *n);
        n->dev = st->st_dev;
        n->ino = st->st_ino;
        um_put(&g->nodes, nid, 0, n);
        um_put(&g->bykey, st->st_dev, st->st_ino, (void *)(uintptr_t)nid);
    }
    free(n->path);
    n->path = c;
    n->nlookup++;
    pthread_mutex_unlock(&g->lock);
    return nid;
}

static void forget(gate *g, uint64_t nid, uint64_t k)
{
    if (nid == 1)
        return;
    pthread_mutex_lock(&g->lock);
    node *n = um_get(&g->nodes, nid, 0);
    if (n)
        n->nlookup -= (int64_t)k;
    if (!n || n->nlookup > 0) {
        pthread_mutex_unlock(&g->lock);
        return;
    }
    um_del(&g->nodes, nid, 0);
    if ((uint64_t)(uintptr_t)um_get(&g->bykey, n->dev, n->ino) == nid)
        um_del(&g->bykey, n->dev, n->ino);
    pthread_mutex_unlock(&g->lock);
    free(n->path);
    free(n);
}

/* After p was removed or replaced: a new file may reuse the inode number,
 * and must not inherit the old node's path.  Hard links keep theirs. */
static void drop_key(gate *g, const struct stat *st, const char *p)
{
    if (!st || (st->st_nlink > 1 && !S_ISDIR(st->st_mode)))
        return;
    pthread_mutex_lock(&g->lock);
    uint64_t nid = (uint64_t)(uintptr_t)um_get(&g->bykey, st->st_dev,
                                               st->st_ino);
    node *n = nid ? um_get(&g->nodes, nid, 0) : NULL;
    if (n && strcmp(n->path, p) == 0)
        um_del(&g->bykey, st->st_dev, st->st_ino);
    pthread_mutex_unlock(&g->lock);
}

static void moved(gate *g, const char *a, const char *b, int exchange)
{
    size_t la = strlen(a), lb = strlen(b);
    pthread_mutex_lock(&g->lock);
    for (size_t i = 0; i < g->nodes.cap; i++)
        for (ment *e = g->nodes.t[i]; e; e = e->next) {
            node *n = e->v;
            const char *q = n->path;
            char *x = NULL;
            if (under(q, a))
                x = xasprintf("%s%s", b, q + la);
            else if (exchange && under(q, b))
                x = xasprintf("%s%s", a, q + lb);
            if (x) {
                free(n->path);
                n->path = x;
            }
        }
    pthread_mutex_unlock(&g->lock);
}

static void fill_attr(struct fuse_attr *a, const struct stat *st)
{
    memset(a, 0, sizeof *a);
    a->ino = st->st_ino;
    a->size = (uint64_t)st->st_size;
    a->blocks = (uint64_t)st->st_blocks;
    a->atime = (uint64_t)st->st_atim.tv_sec;
    a->mtime = (uint64_t)st->st_mtim.tv_sec;
    a->ctime = (uint64_t)st->st_ctim.tv_sec;
    a->atimensec = (uint32_t)st->st_atim.tv_nsec;
    a->mtimensec = (uint32_t)st->st_mtim.tv_nsec;
    a->ctimensec = (uint32_t)st->st_ctim.tv_nsec;
    a->mode = st->st_mode;
    a->nlink = (uint32_t)st->st_nlink;
    a->uid = st->st_uid;
    a->gid = st->st_gid;
    a->rdev = (uint32_t)(st->st_rdev & 0xffffffffu);
    a->blksize = (uint32_t)st->st_blksize;
}

static void entry_of(gate *g, const char *p, const struct stat *st,
                     struct fuse_entry_out *e)
{
    memset(e, 0, sizeof *e);
    e->nodeid = remember(g, p, st);
    e->entry_valid = e->attr_valid = TTL_S;
    e->entry_valid_nsec = e->attr_valid_nsec = TTL_NS;
    fill_attr(&e->attr, st);
}

static int reply_entry(gate *g, uint64_t unique, const char *p)
{
    struct stat st;
    if (lstat(p, &st) != 0)
        return OSERR;
    struct fuse_entry_out e;
    entry_of(g, p, &st, &e);
    reply(g, unique, &e, sizeof e);
    return 0;
}

static void reply_attr(gate *g, uint64_t unique, const struct stat *st)
{
    struct fuse_attr_out a;
    memset(&a, 0, sizeof a);
    a.attr_valid = TTL_S;
    a.attr_valid_nsec = TTL_NS;
    fill_attr(&a.attr, st);
    reply(g, unique, &a, sizeof a);
}

static uint64_t add_file(gate *g, int fd, int wr)
{
    ofile *f = xcalloc(1, sizeof *f);
    f->fd = fd;
    f->wr = wr;
    pthread_mutex_lock(&g->lock);
    uint64_t fh = g->next_fh++;
    um_put(&g->files, fh, 0, f);
    pthread_mutex_unlock(&g->lock);
    return fh;
}

/* The kernel sends no RELEASE while a call on the handle is in flight, so
 * the file stays valid after the lock. */
static ofile *file_of(gate *g, uint64_t fh)
{
    pthread_mutex_lock(&g->lock);
    ofile *f = um_get(&g->files, fh, 0);
    pthread_mutex_unlock(&g->lock);
    return f;
}

/* A file the command wrote through the view: exec of it always asks
 * (the seccomp side's sc_fresh). */
static void wrote_fd(int fd)
{
    struct stat st;
    if (fstat(fd, &st) == 0)
        dis_add(&SUP.fuse_inos, st.st_dev, st.st_ino);
}

/* ---- the gatekeeper: policy for the calls the view sees ---- */

typedef struct ansarg { server *s; char *key; } ansarg;

static pend *pend_find(server *s, const char *key)
{
    for (pend *pd = s->pending; pd; pd = pd->next)
        if (strcmp(pd->key, key) == 0)
            return pd;
    return NULL;
}

/* The broker settled a question, on its own thread: queue the answer for
 * the server loop. */
static void answered(void *arg, int allowed)
{
    ansarg *a = arg;
    server *s = a->s;
    answer *x = xcalloc(1, sizeof *x);
    x->key = a->key;
    x->yes = allowed;
    free(a);
    pthread_mutex_lock(&s->alock);
    if (s->dead) {
        pthread_mutex_unlock(&s->alock);
        free(x->key);
        free(x);
        return;
    }
    *s->atail = x;
    s->atail = &x->next;
    pthread_mutex_unlock(&s->alock);
    if (write(s->ans_w, "x", 1) < 0) {
        /* full: a wakeup is pending anyway */
    }
}

static void park(server *s, gate *g, char *key);

/* 0: go on; an errno; or PARK: the call T serves waits under the question
 * (on_answers replies to it).  Parking happens under plock together with
 * the question, so an answer, however fast, finds its waiters.  fresh: p
 * was written in this session (an exec of it always asks). */
static int need(gate *g, int kind, const char *p, int fresh)
{
    server *s = g->srv;
    char *key = xasprintf("%d%s", kind, p);
    if (sv_has(&T->cur, key)) {
        free(key);
        return 0;
    }
    int d = policy_decide(s->b->pol, kind, p, fresh);
    if (d == D_ALLOW) {
        free(key);
        return 0;
    }
    procinfo pi;
    int have = 0;
    if (d != D_DENY && T->h) {
        proc_info((int)T->h->pid, &pi);
        pi.ri.op = opname(T->h->opcode);
        have = 1;
    }
    int r = R_PENDING;
    pthread_mutex_lock(&s->plock);
    if (!pend_find(s, key)) {
        ansarg *a = xcalloc(1, sizeof *a);
        a->s = s;
        a->key = xstrdup(key);
        r = broker_request(s->b, kind, p, have ? &pi.ri : NULL, answered,
                           a, fresh);
        if (r != R_PENDING) {
            free(a->key);
            free(a);
        }
    }
    if (r == R_PENDING)
        park(s, g, key);
    pthread_mutex_unlock(&s->plock);
    if (have)
        procinfo_free(&pi);
    if (r == R_PENDING)
        return PARK;
    free(key);
    return r == R_ALLOW ? 0 : EACCES;
}

static int need_write(gate *g, const char *p)
{
    if (under_any(p, &g->srv->o->ro_fuse))
        return EROFS;
    return need(g, K_WRITE, p, 0);
}

static int need_read(gate *g, const char *p)
{
    return g->srv->o->ask_read ? need(g, K_READ, p, 0) : 0;
}

/* The kernel opens p to run it: decided on the very file it will run, so
 * no symlink swap or other path trick gets past it.  A file written in
 * this session asks: by inode when a gate wrote it, else by ctime, which
 * cannot be set back. */
static int need_exec(gate *g, const char *p, const struct stat *st)
{
    const view *o = g->srv->o;
    double ct = (double)st->st_ctim.tv_sec + st->st_ctim.tv_nsec / 1e9;
    int fresh = o->trap_exec &&
        (dis_has(&SUP.fuse_inos, st->st_dev, st->st_ino) ||
         (o->fresh_since >= 0 && ct >= o->fresh_since));
    return need(g, K_EXEC, p, fresh);
}

static char *name_at(const unsigned char *b, size_t n, size_t off)
{
    if (off >= n)
        return xstrdup("");
    const char *s = (const char *)b + off;
    return xstrndup(s, strnlen(s, n - off));
}

static char *child_path(const char *d, const char *name)
{
    return xasprintf("%s/%s", d, name);
}

/* ---- the ops: each returns 0 (replied, or no reply), an errno, or
 * PARK ---- */

typedef int (*opfn)(gate *g, const struct fuse_in_header *h,
                    const unsigned char *b, size_t n);

#define NEED(sz) do { if (n < (sz)) return EIO; } while (0)
#define PATH(var, nid) \
    char *var __attribute__((cleanup(free_strp))) = gpath(g, nid); \
    if (!var) \
        return ESTALE

static int op_init(gate *g, const struct fuse_in_header *h,
                   const unsigned char *b, size_t n)
{
    uint32_t v[4];
    NEED(sizeof v);
    memcpy(v, b, sizeof v);
    if (v[0] != 7)
        return EPROTO;
    struct fuse_init_out o;
    memset(&o, 0, sizeof o);
    o.major = 7;
    o.minor = v[1] < 31 ? v[1] : 31;
    o.max_readahead = v[2];
    uint32_t want = FUSE_ASYNC_READ | FUSE_ATOMIC_O_TRUNC | FUSE_BIG_WRITES |
                    FUSE_AUTO_INVAL_DATA | FUSE_PARALLEL_DIROPS |
                    FUSE_MAX_PAGES | FUSE_CACHE_SYMLINKS;
    if (!g->exec) {
        if (FOPT.wb)
            want |= FUSE_WRITEBACK_CACHE;
        if (FOPT.rdplus)
            want |= FUSE_DO_READDIRPLUS;
        if (FOPT.rdplus && !FOPT.rdplus_always)
            want |= FUSE_READDIRPLUS_AUTO;
    }
    if (FOPT.noasync)
        want &= ~(uint32_t)FUSE_ASYNC_READ;
    if (FOPT.noopen && !g->exec)
        want &= ~(uint32_t)FUSE_ATOMIC_O_TRUNC;
    o.flags = want & v[3];
    o.max_background = FOPT.bg > 0 ? (uint16_t)FOPT.bg : 64;
    o.congestion_threshold = FOPT.bg > 0 ? (uint16_t)(FOPT.bg * 3 / 4) : 48;
    o.max_write = MAX_WRITE;
    o.time_gran = 1;
    o.max_pages = MAX_PAGES_N;
    reply(g, h->unique, &o, sizeof o);
    return 0;
}

static int op_destroy(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    reply(g, h->unique, NULL, 0);
    return 0;
}

static void probe_fill_attr(struct fuse_attr *a)
{
    memset(a, 0, sizeof *a);
    a->ino = PROBE_NID;
    a->mode = S_IFREG | 0555;
    a->nlink = 1;
    a->uid = getuid();
    a->gid = getgid();
    a->blksize = 4096;
}

static int op_lookup(gate *g, const struct fuse_in_header *h,
                     const unsigned char *b, size_t n)
{
    PATH(d, h->nodeid);
    char *name = name_at(b, n, 0);
    if (h->nodeid == 1 && g->probe_name &&
        __atomic_load_n(&g->srv->probe_active, __ATOMIC_ACQUIRE) &&
        strcmp(name, g->probe_name) == 0) {
        free(name);
        struct fuse_entry_out e;
        memset(&e, 0, sizeof e);
        e.nodeid = PROBE_NID;
        e.attr_valid = TTL_S;
        e.attr_valid_nsec = TTL_NS;
        probe_fill_attr(&e.attr);
        reply(g, h->unique, &e, sizeof e);
        return 0;
    }
    char *p = child_path(d, name);
    free(name);
    struct stat st;
    if (lstat(p, &st) != 0) {
        int e = OSERR;
        free(p);
        if (e != ENOENT)
            return e;
        struct fuse_entry_out neg;
        memset(&neg, 0, sizeof neg);
        neg.entry_valid = TTL_S;
        neg.entry_valid_nsec = TTL_NS;
        reply(g, h->unique, &neg, sizeof neg);
        return 0;
    }
    struct fuse_entry_out e;
    entry_of(g, p, &st, &e);
    free(p);
    reply(g, h->unique, &e, sizeof e);
    return 0;
}

static int op_forget(gate *g, const struct fuse_in_header *h,
                     const unsigned char *b, size_t n)
{
    uint64_t k;
    NEED(sizeof k);
    memcpy(&k, b, sizeof k);
    forget(g, h->nodeid, k);
    return 0;
}

static int op_batch_forget(gate *g, const struct fuse_in_header *h,
                           const unsigned char *b, size_t n)
{
    uint32_t count;
    NEED(8);
    memcpy(&count, b, sizeof count);
    for (uint32_t i = 0; i < count && 8 + 16 * (size_t)(i + 1) <= n; i++) {
        uint64_t one[2];
        memcpy(one, b + 8 + 16 * (size_t)i, sizeof one);
        forget(g, one[0], one[1]);
    }
    return 0;
}

static int op_getattr(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    struct fuse_getattr_in in;
    NEED(sizeof in);
    memcpy(&in, b, sizeof in);
    if (h->nodeid == PROBE_NID) {
        struct fuse_attr_out a;
        memset(&a, 0, sizeof a);
        a.attr_valid = TTL_S;
        a.attr_valid_nsec = TTL_NS;
        probe_fill_attr(&a.attr);
        reply(g, h->unique, &a, sizeof a);
        return 0;
    }
    ofile *f = (in.getattr_flags & FUSE_GETATTR_FH)
                   ? file_of(g, in.fh) : NULL;
    struct stat st;
    if (f) {
        if (fstat(f->fd, &st) != 0)
            return OSERR;
    } else {
        PATH(p, h->nodeid);
        if (lstat(p, &st) != 0)
            return OSERR;
    }
    reply_attr(g, h->unique, &st);
    return 0;
}

static void set_ts(struct timespec *t, uint32_t valid, uint32_t bit,
                   uint32_t now, uint64_t sec, uint32_t nsec)
{
    t->tv_sec = 0;
    if (!(valid & bit))
        t->tv_nsec = UTIME_OMIT;
    else if (valid & now)
        t->tv_nsec = UTIME_NOW;
    else {
        t->tv_sec = (time_t)sec;
        t->tv_nsec = (long)nsec;
    }
}

static int op_setattr(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    struct fuse_setattr_in in;
    NEED(sizeof in);
    memcpy(&in, b, sizeof in);
    PATH(p, h->nodeid);
    ofile *f = (in.valid & FATTR_FH) ? file_of(g, in.fh) : NULL;
    if (!(f && f->wr)) {
        int r = need_write(g, p);
        if (r)
            return r;
    }
    int fd = f ? f->fd : -1;
    if (in.valid & FATTR_MODE) {
        mode_t m = in.mode & 07777;
        if ((fd >= 0 ? fchmod(fd, m) : chmod(p, m)) != 0)
            return OSERR;
    }
    if (in.valid & (FATTR_UID | FATTR_GID)) {
        if (lchown(p, (in.valid & FATTR_UID) ? in.uid : (uid_t)-1,
                   (in.valid & FATTR_GID) ? in.gid : (gid_t)-1) != 0)
            return OSERR;
    }
    if (in.valid & FATTR_SIZE) {
        off_t sz = (off_t)in.size;
        if ((fd >= 0 ? ftruncate(fd, sz) : truncate(p, sz)) != 0)
            return OSERR;
    }
    if (in.valid & (FATTR_ATIME | FATTR_MTIME)) {
        struct timespec ts[2];
        set_ts(&ts[0], in.valid, FATTR_ATIME, FATTR_ATIME_NOW, in.atime,
               in.atimensec);
        set_ts(&ts[1], in.valid, FATTR_MTIME, FATTR_MTIME_NOW, in.mtime,
               in.mtimensec);
        if ((fd >= 0 ? futimens(fd, ts)
                     : utimensat(AT_FDCWD, p, ts, AT_SYMLINK_NOFOLLOW)) != 0)
            return OSERR;
    }
    struct stat st;
    if ((fd >= 0 ? fstat(fd, &st) : lstat(p, &st)) != 0)
        return OSERR;
    reply_attr(g, h->unique, &st);
    return 0;
}

static int op_readlink(gate *g, const struct fuse_in_header *h,
                       const unsigned char *b, size_t n)
{
    PATH(p, h->nodeid);
    ssize_t r = readlink(p, (char *)T->obuf, MAX_WRITE);
    if (r < 0)
        return OSERR;
    reply(g, h->unique, T->obuf, (size_t)r);
    return 0;
}

static int op_access(gate *g, const struct fuse_in_header *h,
                     const unsigned char *b, size_t n)
{
    uint32_t mask;
    NEED(sizeof mask);
    memcpy(&mask, b, sizeof mask);
    if (h->nodeid == PROBE_NID) {
        if (mask & W_OK)
            return EACCES;
        reply(g, h->unique, NULL, 0);
        return 0;
    }
    PATH(p, h->nodeid);
    if ((AS_CALLER ? faccessat(AT_FDCWD, p, (int)(mask & 7), AT_EACCESS)
                   : access(p, (int)(mask & 7))) != 0)
        return EACCES;
    reply(g, h->unique, NULL, 0);
    return 0;
}

static int op_symlink(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    PATH(d, h->nodeid);
    char *name = name_at(b, n, 0);
    char *target = name_at(b, n, strnlen((const char *)b, n) + 1);
    char *p = child_path(d, name);
    int r = need_write(g, p);
    if (!r && symlink(target, p) != 0)
        r = OSERR;
    if (!r)
        r = reply_entry(g, h->unique, p);
    free(name);
    free(target);
    free(p);
    return r;
}

/* mknod, mkdir: the name follows a fixed-size header. */
static int make_node(gate *g, const struct fuse_in_header *h,
                     const unsigned char *b, size_t n, size_t off, int dir)
{
    uint32_t v[2];
    NEED(off);
    memcpy(v, b, sizeof v);
    PATH(d, h->nodeid);
    char *name = name_at(b, n, off);
    char *p = child_path(d, name);
    free(name);
    int r = need_write(g, p);
    if (!r && (dir ? mkdir(p, v[0] & 07777)
                   : mknod(p, v[0], (dev_t)v[1])) != 0)
        r = OSERR;
    if (!r)
        r = reply_entry(g, h->unique, p);
    free(p);
    return r;
}

static int op_mknod(gate *g, const struct fuse_in_header *h,
                    const unsigned char *b, size_t n)
{
    return make_node(g, h, b, n, 16, 0);
}

static int op_mkdir(gate *g, const struct fuse_in_header *h,
                    const unsigned char *b, size_t n)
{
    return make_node(g, h, b, n, 8, 1);
}

static int remove_node(gate *g, const struct fuse_in_header *h,
                       const unsigned char *b, size_t n, int dir)
{
    PATH(d, h->nodeid);
    char *name = name_at(b, n, 0);
    char *p = child_path(d, name);
    free(name);
    int r = need_write(g, p);
    if (!r) {
        struct stat st;
        int have = lstat(p, &st) == 0;
        if ((dir ? rmdir(p) : unlink(p)) != 0)
            r = OSERR;
        else {
            drop_key(g, have ? &st : NULL, p);
            reply(g, h->unique, NULL, 0);
        }
    }
    free(p);
    return r;
}

static int op_unlink(gate *g, const struct fuse_in_header *h,
                     const unsigned char *b, size_t n)
{
    return remove_node(g, h, b, n, 0);
}

static int op_rmdir(gate *g, const struct fuse_in_header *h,
                    const unsigned char *b, size_t n)
{
    return remove_node(g, h, b, n, 1);
}

static int do_rename(gate *g, const struct fuse_in_header *h,
                     uint64_t newdir, uint32_t flags,
                     const unsigned char *raw, size_t rn)
{
    PATH(od, h->nodeid);
    PATH(nd, newdir);
    char *oldn = name_at(raw, rn, 0);
    char *newn = name_at(raw, rn, strnlen((const char *)raw, rn) + 1);
    char *op = child_path(od, oldn), *np = child_path(nd, newn);
    free(oldn);
    free(newn);
    int r = need_write(g, op);
    if (!r)
        r = need_write(g, np);
    if (!r) {
        struct stat tst;
        int have = lstat(np, &tst) == 0;
        int rc = flags ? (int)syscall(SYS_renameat2, AT_FDCWD, op, AT_FDCWD,
                                      np, flags)
                       : rename(op, np);
        if (rc != 0)
            r = OSERR;
        else {
            int exch = (flags & RENAME_EXCHANGE) != 0;
            if (!exch)
                drop_key(g, have ? &tst : NULL, np);
            moved(g, op, np, exch);
            reply(g, h->unique, NULL, 0);
        }
    }
    free(op);
    free(np);
    return r;
}

static int op_rename(gate *g, const struct fuse_in_header *h,
                     const unsigned char *b, size_t n)
{
    uint64_t newdir;
    NEED(8);
    memcpy(&newdir, b, sizeof newdir);
    return do_rename(g, h, newdir, 0, b + 8, n - 8);
}

static int op_rename2(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    struct fuse_rename2_in in;
    NEED(sizeof in);
    memcpy(&in, b, sizeof in);
    return do_rename(g, h, in.newdir, in.flags, b + sizeof in,
                     n - sizeof in);
}

static int op_link(gate *g, const struct fuse_in_header *h,
                   const unsigned char *b, size_t n)
{
    uint64_t oldnid;
    NEED(8);
    memcpy(&oldnid, b, sizeof oldnid);
    PATH(old, oldnid);
    PATH(d, h->nodeid);
    char *name = name_at(b, n, 8);
    char *p = child_path(d, name);
    free(name);
    int r = need_write(g, p);
    if (!r && linkat(AT_FDCWD, old, AT_FDCWD, p, 0) != 0)
        r = OSERR;
    if (!r)
        r = reply_entry(g, h->unique, p);
    free(p);
    return r;
}

/* With the writeback cache the kernel reads pages back to fill them and
 * keeps appends itself: write-only opens become read-write (as asked when
 * that is refused) and O_APPEND goes (libfuse's passthrough does both). */
static int wb_open(const char *p, int fl, mode_t mode)
{
    if (!FOPT.wb)
        return open(p, fl, mode);
    int w = fl & ~O_APPEND;
    if ((w & O_ACCMODE) == O_WRONLY) {
        int fd = open(p, (w & ~O_ACCMODE) | O_RDWR, mode);
        if (fd >= 0 || errno != EACCES)
            return fd;
    }
    return open(p, w, mode);
}

static int op_open(gate *g, const struct fuse_in_header *h,
                   const unsigned char *b, size_t n)
{
    uint32_t flags;
    NEED(sizeof flags);
    memcpy(&flags, b, sizeof flags);
    if (g->srv->no_fmode_exec)
        flags &= ~(uint32_t)FMODE_EXEC;
    if (h->nodeid == PROBE_NID) {
        __atomic_store_n(&g->srv->fmode_exec, (flags & FMODE_EXEC) != 0,
                         __ATOMIC_RELEASE);
        __atomic_store_n(&g->srv->probe_active, 0, __ATOMIC_RELEASE);
        return EACCES;
    }
    if (FOPT.noopen && !g->exec)
        return ENOSYS;  /* the kernel stops sending OPEN and RELEASE */
    PATH(p, h->nodeid);
    int wr = (flags & 3) != O_RDONLY || (flags & O_TRUNC);
    int r = wr ? need_write(g, p) : need_read(g, p);
    if (r)
        return r;
    int ofl = (int)(flags & ~(uint32_t)(O_CREAT | O_EXCL | O_NOCTTY |
                                       O_DIRECT | FMODE_EXEC)) | O_CLOEXEC;
    int fd = wb_open(p, ofl, 0);
    if (fd < 0)
        return OSERR;
    if ((flags & FMODE_EXEC) &&
        !__atomic_load_n(&g->srv->exec_fallback, __ATOMIC_ACQUIRE)) {
        struct stat st;
        r = fstat(fd, &st) != 0 ? OSERR : need_exec(g, p, &st);
        if (r) {
            close(fd);
            return r;
        }
    }
    if (wr)
        wrote_fd(fd);
    struct fuse_open_out o;
    memset(&o, 0, sizeof o);
    o.fh = add_file(g, fd, wr);
    o.open_flags = OPEN_FLAGS;
    reply(g, h->unique, &o, sizeof o);
    return 0;
}

static int op_create(gate *g, const struct fuse_in_header *h,
                     const unsigned char *b, size_t n)
{
    struct fuse_create_in in;
    NEED(16);
    memcpy(&in, b, 16);
    PATH(d, h->nodeid);
    char *name = name_at(b, n, 16);
    char *p = child_path(d, name);
    free(name);
    int r = need_write(g, p);
    if (r) {
        free(p);
        return r;
    }
    int fd = wb_open(p, (int)(in.flags & ~(uint32_t)(O_NOCTTY | O_DIRECT)) |
                     O_CREAT | O_CLOEXEC, in.mode & 07777);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) {
        r = OSERR;
        if (fd >= 0)
            close(fd);
        free(p);
        return r;
    }
    dis_add(&SUP.fuse_inos, st.st_dev, st.st_ino);
    struct fuse_entry_out e;
    entry_of(g, p, &st, &e);
    free(p);
    struct fuse_open_out o;
    memset(&o, 0, sizeof o);
    if (FOPT.noopen) {
        close(fd);
        o.fh = 0;
    } else {
        o.fh = add_file(g, fd, 1);
    }
    o.open_flags = OPEN_FLAGS;
    struct iovec v[2];
    v[0].iov_base = &e;
    v[0].iov_len = sizeof e;
    v[1].iov_base = &o;
    v[1].iov_len = sizeof o;
    reply_iov(g, h->unique, v, 2);
    return 0;
}

/* fh, offset, size: the head of fuse_read_in and fuse_write_in. */
static int io_in(const unsigned char *b, size_t n, uint64_t *fh,
                 uint64_t *off, uint32_t *size)
{
    if (n < 20)
        return -1;
    memcpy(fh, b, 8);
    memcpy(off, b + 8, 8);
    memcpy(size, b + 16, 4);
    return 0;
}

static int op_read(gate *g, const struct fuse_in_header *h,
                   const unsigned char *b, size_t n)
{
    uint64_t fh, off;
    uint32_t size;
    if (io_in(b, n, &fh, &off, &size))
        return EIO;
    size_t want = size > MAX_WRITE ? MAX_WRITE : size;
    ssize_t r;
    if (fh == 0 && FOPT.noopen) {
        PATH(p, h->nodeid);
        int e = need_read(g, p);
        if (e)
            return e;
        int fd = wb_open(p, O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0)
            return OSERR;
        r = pread(fd, T->obuf, want, (off_t)off);
        e = errno;
        close(fd);
        errno = e;
    } else {
        ofile *f = file_of(g, fh);
        if (!f)
            return EBADF;
        r = pread(f->fd, T->obuf, want, (off_t)off);
    }
    if (r < 0)
        return OSERR;
    reply(g, h->unique, T->obuf, (size_t)r);
    return 0;
}

static int op_write(gate *g, const struct fuse_in_header *h,
                    const unsigned char *b, size_t n)
{
    uint64_t fh, off;
    uint32_t size;
    if (io_in(b, n, &fh, &off, &size) || n < sizeof(struct fuse_write_in))
        return EIO;
    size_t have = n - sizeof(struct fuse_write_in);
    const unsigned char *data = b + sizeof(struct fuse_write_in);
    size_t len = size < have ? size : have;
    ssize_t r;
    if (fh == 0 && FOPT.noopen) {
        PATH(p, h->nodeid);
        int e = need_write(g, p);
        if (e)
            return e;
        int fd = wb_open(p, O_WRONLY | O_CLOEXEC, 0);
        if (fd < 0)
            return OSERR;
        wrote_fd(fd);
        r = pwrite(fd, data, len, (off_t)off);
        e = errno;
        close(fd);
        errno = e;
    } else {
        ofile *f = file_of(g, fh);
        if (!f)
            return EBADF;
        r = pwrite(f->fd, data, len, (off_t)off);
    }
    if (r < 0)
        return OSERR;
    struct fuse_write_out o;
    memset(&o, 0, sizeof o);
    o.size = (uint32_t)r;
    reply(g, h->unique, &o, sizeof o);
    return 0;
}

static int op_statfs(gate *g, const struct fuse_in_header *h,
                     const unsigned char *b, size_t n)
{
    struct statvfs s;
    if (statvfs(g->root, &s) != 0)
        return OSERR;
    struct fuse_statfs_out o;
    memset(&o, 0, sizeof o);
    o.st.blocks = s.f_blocks;
    o.st.bfree = s.f_bfree;
    o.st.bavail = s.f_bavail;
    o.st.files = s.f_files;
    o.st.ffree = s.f_ffree;
    o.st.bsize = (uint32_t)s.f_bsize;
    o.st.namelen = (uint32_t)s.f_namemax;
    o.st.frsize = (uint32_t)s.f_frsize;
    reply(g, h->unique, &o, sizeof o);
    return 0;
}

static int op_release(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    uint64_t fh;
    NEED(8);
    memcpy(&fh, b, 8);
    pthread_mutex_lock(&g->lock);
    ofile *f = um_del(&g->files, fh, 0);
    pthread_mutex_unlock(&g->lock);
    if (f) {
        close(f->fd);
        free(f);
    }
    reply(g, h->unique, NULL, 0);
    return 0;
}

static int op_ok(gate *g, const struct fuse_in_header *h,
                 const unsigned char *b, size_t n)
{
    reply(g, h->unique, NULL, 0);
    return 0;
}

static int op_fsync(gate *g, const struct fuse_in_header *h,
                    const unsigned char *b, size_t n)
{
    struct fuse_fsync_in in;
    NEED(sizeof in);
    memcpy(&in, b, sizeof in);
    ofile *f = file_of(g, in.fh);
    if (!f)
        return EBADF;
    if (((in.fsync_flags & 1) ? fdatasync(f->fd) : fsync(f->fd)) != 0)
        return OSERR;
    reply(g, h->unique, NULL, 0);
    return 0;
}

static void dl_push(dlist *dl, const char *name, uint64_t ino, uint32_t t)
{
    if (dl->n == dl->cap) {
        dl->cap = dl->cap ? dl->cap * 2 : 32;
        dl->v = xrealloc(dl->v, dl->cap * sizeof *dl->v);
    }
    dl->v[dl->n].name = xstrdup(name);
    dl->v[dl->n].ino = ino;
    dl->v[dl->n++].type = t;
}

static void dl_free(dlist *dl)
{
    for (size_t i = 0; i < dl->n; i++)
        free(dl->v[i].name);
    free(dl->v);
    free(dl);
}

/* The listing is read whole at opendir and served from memory. */
static int op_opendir(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    PATH(p, h->nodeid);
    int r = need_read(g, p);
    if (r)
        return r;
    struct stat st, up;
    char *pp = xasprintf("%s/..", p);
    if (lstat(p, &st) != 0 || lstat(pp, &up) != 0) {
        r = OSERR;
        free(pp);
        return r;
    }
    free(pp);
    DIR *dh = opendir(p);
    if (!dh)
        return OSERR;
    dlist *dl = xcalloc(1, sizeof *dl);
    dl_push(dl, ".", st.st_ino, DT_DIR);
    dl_push(dl, "..", up.st_ino, DT_DIR);
    struct dirent *de;
    while ((de = readdir(dh))) {
        const char *nm = de->d_name;
        if (!strcmp(nm, ".") || !strcmp(nm, ".."))
            continue;
        unsigned t = de->d_type;
        if (t == DT_UNKNOWN) {
            struct stat s3;
            char *q = child_path(p, nm);
            if (lstat(q, &s3) == 0)
                t = IFTODT(s3.st_mode);
            free(q);
        }
        dl_push(dl, nm, de->d_ino,
                t == DT_DIR || t == DT_LNK || t == DT_REG ? t : 0);
    }
    closedir(dh);
    pthread_mutex_lock(&g->lock);
    uint64_t fh = g->next_fh++;
    um_put(&g->dirs, fh, 0, dl);
    pthread_mutex_unlock(&g->lock);
    struct fuse_open_out o;
    memset(&o, 0, sizeof o);
    o.fh = fh;
    if (FOPT.cachedir)
        o.open_flags = FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE;
    reply(g, h->unique, &o, sizeof o);
    return 0;
}

/* READDIRPLUS: each entry with its attributes, counted as a lookup the
 * way op_lookup's are (the kernel links every entry it gets, even past a
 * full user buffer); dot entries go without (nodeid 0). */
static int op_readdirplus(gate *g, const struct fuse_in_header *h,
                          const unsigned char *b, size_t n)
{
    uint64_t fh, off;
    uint32_t size;
    if (io_in(b, n, &fh, &off, &size))
        return EIO;
    pthread_mutex_lock(&g->lock);
    dlist *dl = um_get(&g->dirs, fh, 0);
    pthread_mutex_unlock(&g->lock);
    if (!dl)
        return EBADF;
    PATH(d, h->nodeid);
    size_t cap = size > MAX_WRITE ? MAX_WRITE : size, used = 0;
    for (uint64_t i = off; i < dl->n; i++) {
        const dent *e = &dl->v[i];
        size_t nl = strlen(e->name);
        size_t rl = FUSE_DIRENTPLUS_SIZE_N(nl);
        if (used + rl > cap)
            break;
        struct fuse_direntplus *dp =
            (struct fuse_direntplus *)(void *)(T->obuf + used);
        memset(&dp->entry_out, 0, sizeof dp->entry_out);
        uint64_t ino = e->ino;
        uint32_t type = e->type;
        if (strcmp(e->name, ".") && strcmp(e->name, "..")) {
            char *p = child_path(d, e->name);
            struct stat st;
            if (lstat(p, &st) == 0) {
                entry_of(g, p, &st, &dp->entry_out);
                ino = st.st_ino;
                type = IFTODT(st.st_mode);
            }
            free(p);
        }
        dp->dirent.ino = ino;
        dp->dirent.off = i + 1;
        dp->dirent.namelen = (uint32_t)nl;
        dp->dirent.type = type;
        memcpy(dp->dirent.name, e->name, nl);
        memset(dp->dirent.name + nl, 0, rl - FUSE_NAME_OFFSET_DIRENTPLUS - nl);
        used += rl;
    }
    reply(g, h->unique, T->obuf, used);
    return 0;
}

static int op_readdir(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    uint64_t fh, off;
    uint32_t size;
    if (io_in(b, n, &fh, &off, &size))
        return EIO;
    pthread_mutex_lock(&g->lock);
    dlist *dl = um_get(&g->dirs, fh, 0);
    pthread_mutex_unlock(&g->lock);
    if (!dl)
        return EBADF;
    size_t cap = size > MAX_WRITE ? MAX_WRITE : size, used = 0;
    for (uint64_t i = off; i < dl->n; i++) {
        const dent *e = &dl->v[i];
        size_t nl = strlen(e->name);
        size_t rl = (FUSE_NAME_OFFSET + nl + 7) & ~(size_t)7;
        if (used + rl > cap)
            break;
        struct fuse_dirent *d = (struct fuse_dirent *)(void *)(T->obuf + used);
        d->ino = e->ino;
        d->off = i + 1;
        d->namelen = (uint32_t)nl;
        d->type = e->type;
        memcpy(d->name, e->name, nl);
        memset(d->name + nl, 0, rl - FUSE_NAME_OFFSET - nl);
        used += rl;
    }
    reply(g, h->unique, T->obuf, used);
    return 0;
}

static int op_releasedir(gate *g, const struct fuse_in_header *h,
                         const unsigned char *b, size_t n)
{
    uint64_t fh;
    NEED(8);
    memcpy(&fh, b, 8);
    pthread_mutex_lock(&g->lock);
    dlist *dl = um_del(&g->dirs, fh, 0);
    pthread_mutex_unlock(&g->lock);
    if (dl)
        dl_free(dl);
    reply(g, h->unique, NULL, 0);
    return 0;
}

static void srv_interrupt(server *s, gate *g, uint64_t unique);

static int op_interrupt(gate *g, const struct fuse_in_header *h,
                        const unsigned char *b, size_t n)
{
    uint64_t unique;
    NEED(8);
    memcpy(&unique, b, 8);
    srv_interrupt(g->srv, g, unique);
    return 0;
}

static opfn op_of(uint32_t op)
{
    switch (op) {
    case FUSE_INIT: return op_init;
    case FUSE_DESTROY: return op_destroy;
    case FUSE_LOOKUP: return op_lookup;
    case FUSE_FORGET: return op_forget;
    case FUSE_BATCH_FORGET: return op_batch_forget;
    case FUSE_GETATTR: return op_getattr;
    case FUSE_SETATTR: return op_setattr;
    case FUSE_READLINK: return op_readlink;
    case FUSE_ACCESS: return op_access;
    case FUSE_SYMLINK: return op_symlink;
    case FUSE_MKNOD: return op_mknod;
    case FUSE_MKDIR: return op_mkdir;
    case FUSE_UNLINK: return op_unlink;
    case FUSE_RMDIR: return op_rmdir;
    case FUSE_RENAME: return op_rename;
    case FUSE_RENAME2: return op_rename2;
    case FUSE_LINK: return op_link;
    case FUSE_OPEN: return op_open;
    case FUSE_CREATE: return op_create;
    case FUSE_READ: return op_read;
    case FUSE_WRITE: return op_write;
    case FUSE_STATFS: return op_statfs;
    case FUSE_RELEASE: return op_release;
    case FUSE_FSYNC: return op_fsync;
    case FUSE_OPENDIR: return op_opendir;
    case FUSE_READDIR: return op_readdir;
    case FUSE_READDIRPLUS: return op_readdirplus;
    case FUSE_RELEASEDIR: return op_releasedir;
    case FUSE_FSYNCDIR: return op_ok;
    case FUSE_INTERRUPT: return op_interrupt;
    }
    return NULL;
}

/* ---- the execute-only gate ----
 * The programs a rule keeps from running unasked (policy_exec_only),
 * served execute-only and bound over their own paths.  The kernel's open
 * to run one carries FMODE_EXEC and is decided here, on the very file;
 * any other open is refused, so the program can neither be copied out nor
 * run by a loader that reads it (ld.so /usr/bin/ssh).  A process allowed
 * to run one may open it once more within GRANT_S: an interpreter reading
 * the script it was started for. */

/* "0".."n-1" as an index below n, else -1. */
static long xindex(const char *s, size_t n)
{
    size_t len = strlen(s);
    if (!len || len > 9 || (s[0] == '0' && len > 1))
        return -1;
    long v = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return -1;
        v = v * 10 + (*s - '0');
    }
    return (size_t)v < n ? v : -1;
}

/* With g->lock held: pid may open nid once more until now + GRANT_S. */
static void grant_put(gate *g, uint32_t pid, uint64_t nid, double now)
{
    size_t i, k = 0;
    if (g->ngrants > 1024) {
        for (i = 0; i < g->ngrants; i++)
            if (g->grants[i].until > now)
                g->grants[k++] = g->grants[i];
        g->ngrants = k;
    }
    for (i = 0; i < g->ngrants && g->grants[i].pid != pid; i++)
        ;
    if (i == g->ngrants) {
        if (g->ngrants == g->capgrants) {
            g->capgrants = g->capgrants ? 2 * g->capgrants : 16;
            g->grants = xrealloc(g->grants,
                                 g->capgrants * sizeof *g->grants);
        }
        g->ngrants++;
    }
    g->grants[i].pid = pid;
    g->grants[i].nid = nid;
    g->grants[i].until = now + GRANT_S;
}

/* With g->lock held: takes pid's grant; whether it covers nid now. */
static int grant_take(gate *g, uint32_t pid, uint64_t nid, double now)
{
    for (size_t i = 0; i < g->ngrants; i++)
        if (g->grants[i].pid == pid) {
            grant x = g->grants[i];
            g->grants[i] = g->grants[--g->ngrants];
            return x.nid == nid && x.until >= now;
        }
    return 0;
}

static int xop_lookup(gate *g, const struct fuse_in_header *h,
                      const unsigned char *b, size_t n)
{
    char *name = name_at(b, n, 0);
    long i = h->nodeid == 1 ? xindex(name, g->xfiles->n) : -1;
    free(name);
    if (i < 0)
        return ENOENT;
    const char *p = g->xfiles->v[i];
    struct stat st;
    if (stat(p, &st) != 0)
        return OSERR;
    struct fuse_entry_out e;
    entry_of(g, p, &st, &e);
    reply(g, h->unique, &e, sizeof e);
    return 0;
}

static int xop_open(gate *g, const struct fuse_in_header *h,
                    const unsigned char *b, size_t n)
{
    uint32_t flags;
    NEED(sizeof flags);
    memcpy(&flags, b, sizeof flags);
    if (g->srv->no_fmode_exec)
        flags &= ~(uint32_t)FMODE_EXEC;
    PATH(p, h->nodeid);
    if (h->nodeid == 1 || (flags & 3) != O_RDONLY || (flags & O_TRUNC))
        return EACCES;
    if (__atomic_load_n(&g->srv->exec_fallback, __ATOMIC_ACQUIRE)) {
        int r = need_read(g, p);
        if (r)
            return r;
    } else {
        double now = now_wall();
        if (flags & FMODE_EXEC) {
            int r = need(g, K_EXEC, p, 0);
            if (r)
                return r;
            pthread_mutex_lock(&g->lock);
            grant_put(g, h->pid, h->nodeid, now);
            pthread_mutex_unlock(&g->lock);
        } else {
            pthread_mutex_lock(&g->lock);
            int ok = grant_take(g, h->pid, h->nodeid, now);
            pthread_mutex_unlock(&g->lock);
            if (!ok)
                return EACCES;
        }
    }
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return OSERR;
    struct fuse_open_out o;
    memset(&o, 0, sizeof o);
    o.fh = add_file(g, fd, 0);
    o.open_flags = OPEN_FLAGS;
    reply(g, h->unique, &o, sizeof o);
    return 0;
}

static opfn xop_of(uint32_t op)
{
    switch (op) {
    case FUSE_LOOKUP: return xop_lookup;
    case FUSE_OPEN: return xop_open;
    case FUSE_INIT: case FUSE_DESTROY: case FUSE_FORGET:
    case FUSE_BATCH_FORGET: case FUSE_GETATTR: case FUSE_READ:
    case FUSE_RELEASE: case FUSE_INTERRUPT:
        return op_of(op);
    }
    return NULL;
}

/* ---- the server ---- */

/* Ops on a file already open, and the ones the kernel sends of its own:
 * the caller check covers how a file is reached, not every use of it
 * (fuse.py NO_CALLER_CHECK). */
static int no_caller_check(uint32_t op)
{
    switch (op) {
    case FUSE_FORGET: case FUSE_BATCH_FORGET: case FUSE_INTERRUPT:
    case FUSE_INIT: case FUSE_DESTROY: case FUSE_READ: case FUSE_WRITE:
    case FUSE_RELEASE: case FUSE_RELEASEDIR: case FUSE_FLUSH:
    case FUSE_FSYNC: case FUSE_FSYNCDIR: case FUSE_READDIR:
    case FUSE_READDIRPLUS: case FUSE_GETLK: case FUSE_SETLK:
    case FUSE_SETLKW: case FUSE_LSEEK: case FUSE_POLL: case FUSE_IOCTL:
    case FUSE_FALLOCATE: case FUSE_COPY_FILE_RANGE:
        return 1;
    }
    return 0;
}

/* Whether pid runs in the sandbox's mount namespace.  A gate mounted
 * from the host admits any process of this user (one could reach it
 * under /proc/PID/root); the caller waits in this request, so its pid
 * cannot be reused meanwhile. */
static int insider(server *s, uint32_t pid)
{
    dev_t dev;
    ino_t ino;
    if (!bw_ns(s->bw, &dev, &ino) || (int32_t)pid <= 0)
        return 0;
    char p[48];
    struct stat st;
    snprintf(p, sizeof p, "/proc/%u/ns/mnt", pid);
    if (stat(p, &st) != 0)
        return 0;
    return st.st_dev == dev && st.st_ino == ino;
}

/* The server's own file identity and groups, which a request from another
 * user leaves while it is served (as_caller). */
static struct {
    uid_t uid;
    gid_t gid;
    int root, ng;
    gid_t *groups;
} CRED;

static void cred_init(void)
{
    CRED.uid = geteuid();
    CRED.gid = getegid();
    CRED.root = CRED.uid == 0;
    int n = getgroups(0, NULL);
    if (n > 0) {
        CRED.groups = xcalloc((size_t)n, sizeof *CRED.groups);
        n = getgroups(n, CRED.groups);
    }
    CRED.ng = n > 0 ? n : 0;
}

/* The supplementary groups of thread pid, from its status: none when that
 * cannot be read. */
static int caller_groups(uint32_t pid, gid_t *gs, int max)
{
    char p[48], buf[8192];
    snprintf(p, sizeof p, "/proc/%u/status", pid);
    int fd = (int32_t)pid > 0 ? open(p, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;
    char *g = strstr(buf, "\nGroups:");
    int k = 0;
    for (g = g ? g + 8 : NULL; g && k < max; k++) {
        char *e;
        unsigned long v = strtoul(g, &e, 10);
        if (e == g)
            break;
        gs[k] = (gid_t)v;
        g = e;
    }
    return k;
}

static void as_server(void)
{
    setfsuid(CRED.uid);
    setfsgid(CRED.gid);
    syscall(SYS_setgroups, (size_t)CRED.ng, CRED.groups);
}

/* A request from another user than the server's is served with that
 * user's file identity and groups, on this thread only (setfsuid and the
 * raw setgroups call are per thread): the kernel then checks permissions
 * and owns new files as it does for the caller.  Requests from the
 * server's own user, all of them unless the view maps other users
 * (view_ids), cost a compare.  Ops on an open file keep the identity it
 * was opened with, and the exec-only gate reads programs its caller may
 * only run.  1: switched, 0: not needed, -1: failed. */
static int as_caller(const gate *g, const struct fuse_in_header *h)
{
    if ((h->uid == CRED.uid && h->gid == CRED.gid) || !CRED.root ||
        g->exec || (no_caller_check(h->opcode) &&
                    h->opcode != FUSE_READDIRPLUS))
        return 0;
    gid_t gs[256];
    int ng = caller_groups(h->pid, gs, 256);
    if (syscall(SYS_setgroups, (size_t)ng, gs) != 0)
        return -1;
    setfsgid(h->gid);
    setfsuid(h->uid);
    if ((uid_t)setfsuid((uid_t)-1) != h->uid ||
        (gid_t)setfsgid((gid_t)-1) != h->gid) {
        as_server();
        return -1;
    }
    return 1;
}

static void handle(gate *g, const struct fuse_in_header *h,
                   const unsigned char *b, size_t n)
{
    server *s = g->srv;
    if (s->bw && !no_caller_check(h->opcode) && !insider(s, h->pid)) {
        __atomic_fetch_add(&s->outsiders, 1, __ATOMIC_RELAXED);
        if (!s->o->quiet)
            flog("REFUSE %s by pid %u: not in the sandbox",
                 opname(h->opcode), h->pid);
        gate_err(g, h->unique, EACCES);
        return;
    }
    opfn fn = g->exec ? xop_of(h->opcode) : op_of(h->opcode);
    if (!fn) {
        gate_err(g, h->unique, ENOSYS);
        return;
    }
    int as = as_caller(g, h);
    if (as < 0) {
        gate_err(g, h->unique, EACCES);
        return;
    }
    T->h = h;
    T->b = b;
    T->n = n;
    AS_CALLER = as;
    errno = 0;
    int r = fn(g, h, b, n);
    if (as) {
        AS_CALLER = 0;
        as_server();
    }
    if (r > 0)
        gate_err(g, h->unique, r);
}

static void gate_init(gate *g, server *s, int fd, const char *root)
{
    memset(g, 0, sizeof *g);
    g->srv = s;
    g->fd = fd;
    g->open = 1;
    g->root = root;
    struct stat st;
    memset(&st, 0, sizeof st);
    if (lstat(root, &st) != 0)
        fbx_dbg("gate %s: %s", root, strerror(errno));
    node *r = xcalloc(1, sizeof *r);
    r->path = xstrdup(root);
    r->nlookup = (int64_t)1 << 60;
    r->dev = st.st_dev;
    r->ino = st.st_ino;
    um_put(&g->nodes, 1, 0, r);
    um_put(&g->bykey, st.st_dev, st.st_ino, (void *)(uintptr_t)1);
    g->next_nid = 2;
    g->next_fh = 1;
    pthread_mutex_init(&g->lock, NULL);
    /* Readers block in read(), where the kernel wakes one per call. */
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK))
        fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
}

/* Once its readers are out (shut_gate). */
static void gate_close(gate *g)
{
    if (!g->open)
        return;
    g->open = 0;
    for (int i = 0; i < g->nw; i++) {
        worker *w = &g->w[i];
        if (w->fd >= 0 && w->fd != g->fd)
            close(w->fd);
        free(w->c.buf);
        free(w->c.obuf);
    }
    for (int i = 0; i < g->nspare; i++)
        close(g->spare[i]);
    free(g->spare);
    g->spare = NULL;
    g->nspare = 0;
    free(g->grants);
    g->grants = NULL;
    g->ngrants = g->capgrants = 0;
    close(g->fd);
    pthread_mutex_lock(&g->lock);
    for (size_t i = 0; i < g->files.cap; i++)
        for (ment *e = g->files.t[i]; e; e = e->next) {
            ofile *f = e->v;
            close(f->fd);
        }
    pthread_mutex_unlock(&g->lock);
}

#define WAKE_SIG (SIGRTMIN + 4)

static void on_wake(int sig)
{
    (void)sig;
}

static long ns_since(const struct timespec *t0)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - t0->tv_sec) * 1000000000L + (t.tv_nsec - t0->tv_nsec);
}

/* Right after a call, poll for the next one before blocking: a reader
 * asleep in read() lets its core drop into a deep idle state, and waking
 * it costs every call of a burst that state's exit latency (~170 us per
 * call with C6 against ~9 us awake).  Only a burst turns spinning on, and
 * it ends by itself: the window (at most FOPT.spin_us) goes back to the
 * full length when the next call came within it and halves, down to 1/16,
 * when it came later, and at most FOPT.spin_cap readers spin at once. */
static void spin_wait(worker *w)
{
    server *s = w->g->srv;
    long max = FOPT.spin_us * 1000L;
    if (w->spin_win <= 0)
        w->spin_win = max;
    if (__atomic_add_fetch(&s->spinners, 1, __ATOMIC_ACQ_REL) >
        FOPT.spin_cap) {
        __atomic_sub_fetch(&s->spinners, 1, __ATOMIC_ACQ_REL);
        return;
    }
    struct pollfd pf = { .fd = w->fd, .events = POLLIN };
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    long spent;
    int hit;
    for (;;) {
        hit = poll(&pf, 1, 0) != 0;
        spent = ns_since(&t0);
        if (hit || spent >= w->spin_win)
            break;
    }
    __atomic_sub_fetch(&s->spinners, 1, __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&s->spin_ns, spent, __ATOMIC_RELAXED);
    __atomic_fetch_add(hit ? &s->spin_hit : &s->spin_miss, 1,
                       __ATOMIC_RELAXED);
}

/* The gap between a call's end and the next call's arrival sets the next
 * window (see spin_wait). */
static void spin_adapt(worker *w, const struct timespec *end)
{
    long max = FOPT.spin_us * 1000L;
    if (ns_since(end) <= max)
        w->spin_win = max;
    else if (w->spin_win / 2 >= max / 16)
        w->spin_win /= 2;
}

/* A reader: one call at a time from its fd, until the mount goes away
 * (ENODEV) or shut_gate stops it. */
static void *worker_main(void *arg)
{
    worker *w = arg;
    gate *g = w->g;
    T = &w->c;
    sigset_t ss;
    sigemptyset(&ss);
    sigaddset(&ss, WAKE_SIG);
    pthread_sigmask(SIG_UNBLOCK, &ss, NULL);
    int busy = 0;
    struct timespec end;
    while (!__atomic_load_n(&g->stop, __ATOMIC_ACQUIRE)) {
        if (busy && FOPT.spin_us > 0)
            spin_wait(w);
        ssize_t n = read(w->fd, T->buf, BUFSZ);
        if (busy && FOPT.spin_us > 0 && n > 0)
            spin_adapt(w, &end);
        busy = 0;
        if (n < 0) {
            int e = errno;
            if (e == EINTR || e == ENOENT || e == EAGAIN)
                continue;
            if (e != ENODEV && e != ECONNABORTED)
                flog("%s: read: %s", g->root, strerror(e));
            break;
        }
        if (n == 0)
            break;
        if ((size_t)n < sizeof(struct fuse_in_header))
            continue;
        struct fuse_in_header h;
        memcpy(&h, T->buf, sizeof h);
        __atomic_fetch_add(&g->srv->ops, 1, __ATOMIC_RELAXED);
        handle(g, &h, T->buf + sizeof h, (size_t)n - sizeof h);
        busy = 1;
        if (FOPT.spin_us > 0)
            clock_gettime(CLOCK_MONOTONIC, &end);
    }
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    __atomic_fetch_add(&g->exited, 1, __ATOMIC_ACQ_REL);
    if (write(g->srv->ans_w, "x", 1) < 0) {
        /* full: a wakeup is pending anyway */
    }
    return NULL;
}

/* Another fd on g's connection, with its own list of calls in flight: one
 * the child cloned (the kernel clones only for an opener in the same user
 * namespace as the original's), else a clone made here; failing both,
 * readers share the gate's fd. */
static int clone_dev(gate *g)
{
    if (g->nspare > 0)
        return g->spare[--g->nspare];
    uint32_t src = (uint32_t)g->fd;
    int fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (fd >= 0 && ioctl(fd, FUSE_DEV_IOC_CLONE, &src) == 0)
        return fd;
    int e = errno;
    if (fd >= 0)
        close(fd);
    if (!g->srv->o->quiet)
        flog("%s: no clone of /dev/fuse (%s); readers share its fd",
             g->root, strerror(e));
    return g->fd;
}

static void start_gate(server *s, gate *g)
{
    /* the child sends no clones of the execute-only gate */
    int m = g->exec ? 1 : s->nthreads > 1 ? s->nthreads : 1;
    g->w = xcalloc((size_t)m, sizeof *g->w);
    g->nw = m;
    int up = 0;
    for (int k = 0; k < m; k++) {
        worker *w = &g->w[k];
        w->g = g;
        w->fd = k ? clone_dev(g) : g->fd;
        w->c.fd = w->fd;
        w->c.buf = xmalloc(BUFSZ);
        w->c.obuf = xmalloc(MAX_WRITE);
        if (pthread_create(&w->th, NULL, worker_main, w) == 0) {
            w->started = 1;
            up++;
            if (FOPT.npin && !g->exec) {
                static int next;
                cpu_set_t cs;
                CPU_ZERO(&cs);
                CPU_SET(FOPT.pin[next++ % FOPT.npin], &cs);
                pthread_setaffinity_np(w->th, sizeof cs, &cs);
            }
        } else
            flog("%s: cannot start reader %d", g->root, k + 1);
    }
    if (!up)
        g->exited = 1;
}

static void start_workers(server *s)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_wake;     /* no SA_RESTART: read() returns EINTR */
    sigemptyset(&sa.sa_mask);
    sigaction(WAKE_SIG, &sa, NULL);
    for (int i = 0; i < s->ngates; i++)
        start_gate(s, &s->gates[i]);
}

/* Stops g's readers and closes it.  A reader blocks in read() until a call
 * or the unmount, so a signal wakes it, sent again until it is out (one
 * that came just before the read would be lost). */
static void shut_gate(gate *g)
{
    __atomic_store_n(&g->stop, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < g->nw; i++) {
        worker *w = &g->w[i];
        if (!w->started)
            continue;
        while (!__atomic_load_n(&w->done, __ATOMIC_ACQUIRE)) {
            pthread_kill(w->th, WAKE_SIG);
            poll(NULL, 0, 10);
        }
        pthread_join(w->th, NULL);
        w->started = 0;
    }
    gate_close(g);
}

static void add_intr(server *s, gate *g, uint64_t unique, int tid, int fd,
                     const char *key);
static void check_intr(server *s);

/* With plock held: the call T serves waits under key (taken over). */
static void park(server *s, gate *g, char *key)
{
    const struct fuse_in_header *h = T->h;
    waiter *w = xcalloc(1, sizeof *w);
    w->g = g;
    w->fd = T->fd;
    w->h = *h;
    w->body = xmalloc(T->n ? T->n : 1);
    memcpy(w->body, T->b, T->n);
    w->blen = T->n;
    for (size_t i = 0; i < T->cur.n; i++)
        sv_push(&w->cur, T->cur.v[i]);
    pend *pd = pend_find(s, key);
    if (!pd) {
        pd = xcalloc(1, sizeof *pd);
        pd->key = key;
        pd->at = now_wall();
        pend **pp = &s->pending;
        while (*pp)
            pp = &(*pp)->next;
        *pp = pd;
        s->questions++;
        if (!s->o->quiet)
            flog("ASK    %s %s  (%s by pid %d)", KIND_NAMES[key[0] - '0'],
                 key + 1, opname(h->opcode), (int)h->pid);
    } else
        free(key);
    waiter **wp = &pd->w;
    while (*wp)
        wp = &(*wp)->next;
    *wp = w;
    for (int i = 0; i < s->nearly; i++)
        if (s->early[i].g == g && s->early[i].unique == h->unique) {
            s->early[i] = s->early[--s->nearly];
            add_intr(s, g, h->unique, (int)h->pid, w->fd, pd->key);
            check_intr(s);
            break;
        }
}

static void waiter_free(waiter *w)
{
    free(w->body);
    sv_free(&w->cur);
    free(w);
}

static void intr_drop(server *s, gate *g, uint64_t unique)
{
    int k = 0;
    for (int i = 0; i < s->nintr; i++) {
        if (s->intr[i].g == g && s->intr[i].unique == unique)
            free(s->intr[i].key);
        else
            s->intr[k++] = s->intr[i];
    }
    s->nintr = k;
}

static void on_answers(server *s)
{
    char buf[512];
    while (read(s->ans_r, buf, sizeof buf) > 0)
        ;
    for (;;) {
        pthread_mutex_lock(&s->alock);
        answer *a = s->ahead;
        if (a) {
            s->ahead = a->next;
            if (!s->ahead)
                s->atail = &s->ahead;
        }
        pthread_mutex_unlock(&s->alock);
        if (!a)
            break;
        pthread_mutex_lock(&s->plock);
        pend *pd = NULL, **pp = &s->pending;
        while (*pp && strcmp((*pp)->key, a->key) != 0)
            pp = &(*pp)->next;
        if (*pp) {
            pd = *pp;
            *pp = pd->next;
        }
        int nw = 0;
        for (waiter *w = pd ? pd->w : NULL; w; w = w->next) {
            intr_drop(s, w->g, w->h.unique);
            nw++;
        }
        pthread_mutex_unlock(&s->plock);
        if (!s->o->quiet)
            flog("ANSWER %s %s -> %s after %.2f s; %d parked call(s) %s",
                 KIND_NAMES[a->key[0] - '0'], a->key + 1,
                 a->yes ? "yes" : "no", pd ? now_wall() - pd->at : 0.0, nw,
                 a->yes ? "continue" : "get EACCES");
        waiter *w = pd ? pd->w : NULL;
        while (w) {
            waiter *nx = w->next;
            if (w->g->open) {
                if (a->yes) {
                    T->fd = w->fd;
                    T->cur = w->cur;
                    memset(&w->cur, 0, sizeof w->cur);
                    sv_push(&T->cur, a->key);
                    handle(w->g, &w->h, w->body, w->blen);
                    sv_free(&T->cur);
                    memset(&T->cur, 0, sizeof T->cur);
                } else
                    send_err(w->g, w->fd, w->h.unique, EACCES);
            }
            waiter_free(w);
            w = nx;
        }
        if (pd) {
            free(pd->key);
            free(pd);
        }
        free(a->key);
        free(a);
    }
}

#define SIGBIT(s) (1ULL << ((s) - 1))

/* A fatal signal waits for the parked task: its call must end now (with
 * EINTR) or the task cannot die. */
static int fatal_pending(int tid)
{
    char path[64], buf[8192];
    snprintf(path, sizeof path, "/proc/%d/status", tid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 1;
    size_t got = 0;
    for (;;) {
        ssize_t r = read(fd, buf + got, sizeof buf - 1 - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        got += (size_t)r;
        if (got == sizeof buf - 1)
            break;
    }
    close(fd);
    buf[got] = 0;
    unsigned long long pnd = 0, shd = 0, ign = 0, cgt = 0;
    for (char *l = buf; l && *l;) {
        char *nl = strchr(l, '\n');
        if (nl)
            *nl = 0;
        if (!strncmp(l, "SigPnd:", 7))
            pnd = strtoull(l + 7, NULL, 16);
        else if (!strncmp(l, "ShdPnd:", 7))
            shd = strtoull(l + 7, NULL, 16);
        else if (!strncmp(l, "SigIgn:", 7))
            ign = strtoull(l + 7, NULL, 16);
        else if (!strncmp(l, "SigCgt:", 7))
            cgt = strtoull(l + 7, NULL, 16);
        l = nl ? nl + 1 : NULL;
    }
    unsigned long long nonfatal =
        SIGBIT(SIGCHLD) | SIGBIT(SIGCONT) | SIGBIT(SIGURG) |
        SIGBIT(SIGWINCH) | SIGBIT(SIGSTOP) | SIGBIT(SIGTSTP) |
        SIGBIT(SIGTTIN) | SIGBIT(SIGTTOU);
    unsigned long long all = pnd | shd;
    return (all & ~ign & ~cgt & ~nonfatal) || (all & SIGBIT(SIGKILL));
}

/* With plock held. */
static void check_intr(server *s)
{
    int k = 0;
    for (int i = 0; i < s->nintr; i++) {
        intr *x = &s->intr[i];
        if (!fatal_pending(x->tid)) {
            s->intr[k++] = *x;
            continue;
        }
        pend *pd = pend_find(s, x->key);
        if (pd) {
            waiter **wp = &pd->w;
            while (*wp) {
                waiter *w = *wp;
                if (w->g == x->g && w->h.unique == x->unique) {
                    *wp = w->next;
                    waiter_free(w);
                } else
                    wp = &w->next;
            }
        }
        send_err(x->g, x->fd, x->unique, EINTR);
        s->eintr++;
        if (!s->o->quiet)
            flog("EINTR  pid %d: fatal signal while parked; question stays "
                 "open", x->tid);
        free(x->key);
    }
    s->nintr = k;
}

static void add_intr(server *s, gate *g, uint64_t unique, int tid, int fd,
                     const char *key)
{
    if (s->nintr == s->capintr) {
        s->capintr = s->capintr ? s->capintr * 2 : 8;
        s->intr = xrealloc(s->intr, (size_t)s->capintr * sizeof *s->intr);
    }
    intr *x = &s->intr[s->nintr++];
    x->g = g;
    x->unique = unique;
    x->tid = tid;
    x->fd = fd;
    x->key = xstrdup(key);
}

#define EARLY_MAX 64
#define EARLY_S 5.0

static void srv_interrupt(server *s, gate *g, uint64_t unique)
{
    pthread_mutex_lock(&s->plock);
    for (pend *pd = s->pending; pd; pd = pd->next)
        for (waiter *w = pd->w; w; w = w->next)
            if (w->g == g && w->h.unique == unique) {
                add_intr(s, g, unique, (int)w->h.pid, w->fd, pd->key);
                check_intr(s);
                pthread_mutex_unlock(&s->plock);
                return;
            }
    /* Not parked: done, running, or about to park on another reader,
     * whose park() looks here. */
    double now = now_wall();
    int k = 0;
    for (int i = 0; i < s->nearly; i++)
        if (now - s->early[i].at < EARLY_S)
            s->early[k++] = s->early[i];
    s->nearly = k;
    if (!s->early)
        s->early = xcalloc(EARLY_MAX, sizeof *s->early);
    if (s->nearly == EARLY_MAX)
        s->early[0] = s->early[--s->nearly];
    s->early[s->nearly].g = g;
    s->early[s->nearly].unique = unique;
    s->early[s->nearly++].at = now;
    pthread_mutex_unlock(&s->plock);
}

/* The control thread: answers, interrupted waits, and the end.  The
 * readers serve the gates. */
static void srv_loop(server *s, int sig_r)
{
    double deadline = 0;
    int armed = 0;
    for (;;) {
        int nl = 0, ng = __atomic_load_n(&s->ngates, __ATOMIC_ACQUIRE);
        for (int i = 0; i < ng; i++) {
            gate *g = &s->gates[i];
            if (!g->open)
                continue;
            /* A reader ended: the mount is gone, or reading failed. */
            if (__atomic_load_n(&g->exited, __ATOMIC_ACQUIRE))
                shut_gate(g);
            else
                nl++;
        }
        int done = __atomic_load_n(&s->status_set, __ATOMIC_ACQUIRE);
        if (done) {
            if (!nl)
                break;
            double now = now_wall();
            if (!armed) {
                deadline = now + LINGER;
                armed = 1;
            } else if (now > deadline) {
                flog("%d gate(s) still in use %d s after the command "
                     "exited; closing them", nl, LINGER);
                break;
            }
        }
        struct pollfd pf[2];
        pf[0].fd = s->ans_r;
        pf[1].fd = sig_r;
        pf[0].events = pf[1].events = POLLIN;
        pf[0].revents = pf[1].revents = 0;
        pthread_mutex_lock(&s->plock);
        int waits = s->nintr;
        pthread_mutex_unlock(&s->plock);
        if (poll(pf, 2, (waits || done) ? 250 : -1) < 0) {
            if (errno == EINTR)
                continue;
            flog("poll: %s", strerror(errno));
            break;
        }
        if (pf[1].revents) {
            char b[512];
            while (read(sig_r, b, sizeof b) > 0)
                ;
        }
        if (pf[0].revents)
            on_answers(s);
        pthread_mutex_lock(&s->plock);
        if (s->nintr)
            check_intr(s);
        pthread_mutex_unlock(&s->plock);
    }
    for (int i = 0; i < __atomic_load_n(&s->ngates, __ATOMIC_ACQUIRE); i++)
        shut_gate(&s->gates[i]);
}


typedef struct srvarg { server *s; int src, sig_r; int *fds; } srvarg;

/* Takes the /dev/fuse fds of each gate from the child, one message per
 * gate: its fd, then clones of it for its other readers (or as mounted on
 * the host, fds), then serves them.  The execute-only gate, when there is
 * one, comes last. */
static void *serve_main(void *arg)
{
    srvarg *a = arg;
    server *s = a->s;
    int nf = (int)s->o->fuse.n, got = 0;
    int want = nf + (s->o->exec_files.n ? 1 : 0);
    int *fds = xcalloc((size_t)want, sizeof *fds);
    int **spare = xcalloc((size_t)want, sizeof *spare);
    int *nspare = xcalloc((size_t)want, sizeof *nspare);
    if (a->fds) {
        memcpy(fds, a->fds, (size_t)want * sizeof *fds);
        got = want;
    }
    while (!a->fds && got < want) {
        char c;
        struct iovec iov;
        union {
            struct cmsghdr h;
            char buf[CMSG_SPACE(MAX_READERS * sizeof(int))];
        } cm;
        struct msghdr mh;
        memset(&mh, 0, sizeof mh);
        iov.iov_base = &c;
        iov.iov_len = 1;
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = cm.buf;
        mh.msg_controllen = sizeof cm.buf;
        ssize_t r = recvmsg(a->src, &mh, MSG_CMSG_CLOEXEC);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
        if (!ch || ch->cmsg_level != SOL_SOCKET ||
            ch->cmsg_type != SCM_RIGHTS)
            continue;
        int n = (int)((ch->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        if (n < 1)
            continue;
        int v[MAX_READERS];
        memcpy(v, CMSG_DATA(ch), (size_t)n * sizeof(int));
        fds[got] = v[0];
        if (n > 1) {
            spare[got] = xmalloc((size_t)(n - 1) * sizeof(int));
            memcpy(spare[got], v + 1, (size_t)(n - 1) * sizeof(int));
            nspare[got] = n - 1;
        }
        got++;
    }
    if (!a->fds)
        close(a->src);
    if (got != want) {
        for (int i = 0; i < got; i++) {
            close(fds[i]);
            for (int k = 0; k < nspare[i]; k++)
                close(spare[i][k]);
            free(spare[i]);
        }
        free(fds);
        free(spare);
        free(nspare);
        return NULL;
    }
    s->capgates = want + s->extra;
    s->gates = xcalloc((size_t)s->capgates, sizeof *s->gates);
    s->ngates = want;
    for (int i = 0; i < want; i++) {
        gate *g = &s->gates[i];
        gate_init(g, s, fds[i], i < nf ? s->o->fuse.v[i] : "/");
        g->spare = spare[i];
        g->nspare = nspare[i];
        if (i == 0 && s->o->exec_probe)
            g->probe_name = s->o->exec_probe;
        if (i >= nf) {
            g->exec = 1;
            g->xfiles = &s->o->exec_files;
        }
    }
    free(fds);
    free(spare);
    free(nspare);

    T = &s->cc;
    s->cc.obuf = xmalloc(MAX_WRITE);
    start_workers(s);
    __atomic_store_n(&s->started, 1, __ATOMIC_RELEASE);
    srv_loop(s, a->sig_r);
    return NULL;
}

/* ---- the view ---- */

static int cmp_len(const void *x, const void *y)
{
    const char *a = *(char *const *)x, *b = *(char *const *)y;
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb)
        return la < lb ? -1 : 1;
    return strcmp(a, b);
}

static int cmp_str(const void *x, const void *y)
{
    return strcmp(*(char *const *)x, *(char *const *)y);
}

/* ~ and relative --secret paths, as fuse.py expands them. */
static char *expand_secret(const char *s)
{
    char *e;
    if (s[0] == '~' && (s[1] == 0 || s[1] == '/')) {
        const char *h = getenv("HOME");
        if (!h || !*h)
            h = home_dir();
        e = xasprintf("%s%s", h, s + 1);
    } else
        e = xstrdup(s);
    if (e[0] != '/') {
        char *f = xasprintf("%s/%s", HOME, e);
        free(e);
        e = f;
    }
    return e;
}

static const char *const PSEUDO_FS[] = {"/proc", "/sys", "/dev", NULL};

/* Extra read-only gates for protected paths outside the writable ones:
 * the nearest directory of each, unless it is covered already, holds a
 * gate or is not readable. */
static void read_gates(const strvec *paths, const strvec *fuse,
                       const strvec *scratch, strvec *out)
{
    for (size_t i = 0; i < paths->n; i++) {
        char *d = canon(paths->v[i]);
        while (strcmp(d, "/") != 0 && !is_dir(d)) {
            char *e = pdirname(d);
            free(d);
            d = e;
        }
        int skip = !strcmp(d, "/");
        for (int k = 0; PSEUDO_FS[k]; k++)
            skip |= under(d, PSEUDO_FS[k]);
        if (skip || under_any(d, scratch) || under_any(d, fuse) ||
            under_any(d, out) || any_under(fuse, d) ||
            any_under(scratch, d) || access(d, R_OK | X_OK) != 0) {
            free(d);
            continue;
        }
        size_t k = 0;
        for (size_t j = 0; j < out->n; j++) {
            if (under(out->v[j], d))
                free(out->v[j]);
            else
                out->v[k++] = out->v[j];
        }
        out->n = k;
        sv_pushn(out, d);
    }
}

/* The --write-native dirs, canonical, outermost only.  -1 when one cannot
 * be native: not a writable directory, holding HOME or a --gate root
 * (their rc-file and handoff checks need the gate), or in or around a
 * protected or secret path, which nothing could enforce there. */
static int write_natives(fbx_opts *opts, strvec *out)
{
    strvec all = {0}, keep = {0};
    int bad = 0;
    for (size_t i = 0; i < opts->write_native.n; i++) {
        char *d = canon(opts->write_native.v[i]);
        if (!bad && (!strcmp(d, "/") || !is_dir(d) || access(d, W_OK))) {
            fbx_warn("--write-native %s: not a writable directory",
                     opts->write_native.v[i]);
            bad = 1;
        }
        sv_pushn(&all, d);
    }
    if (all.n > 1)
        qsort(all.v, all.n, sizeof *all.v, cmp_len);
    for (size_t i = 0; i < all.n; i++)
        if (!under_any(all.v[i], out))
            sv_push(out, all.v[i]);
    sv_free(&all);
    sv_push(&keep, HOME);
    for (size_t i = 0; i < opts->gate.n; i++)
        sv_pushn(&keep, canon(opts->gate.v[i]));
    for (size_t i = 0; !bad && i < keep.n; i++)
        if (under_any(keep.v[i], out)) {
            fbx_warn("--write-native: %s would lose its gate", keep.v[i]);
            bad = 1;
        }
    sv_free(&keep);
    for (size_t i = 0; i < opts->protect_write.n; i++)
        sv_pushn(&keep, canon(opts->protect_write.v[i]));
    for (size_t i = 0; i < opts->protect_read.n; i++)
        sv_pushn(&keep, canon(opts->protect_read.v[i]));
    for (size_t i = 0; i < opts->secret.n; i++)
        sv_pushn(&keep, expand_secret(opts->secret.v[i]));
    for (size_t i = 0; !bad && i < keep.n; i++)
        for (size_t j = 0; !bad && j < out->n; j++)
            if (under(keep.v[i], out->v[j]) || under(out->v[j], keep.v[i])) {
                fbx_warn("--write-native %s: protected path %s %s it",
                         out->v[j], keep.v[i],
                         under(keep.v[i], out->v[j]) ? "lies in" : "holds");
                bad = 1;
            }
    sv_free(&keep);
    return bad ? -1 : 0;
}

static int r1_view(fbx_opts *opts, view *o)
{
    strvec want = {0}, uniq = {0}, scratch = {0}, fuse = {0}, ro = {0},
           wn = {0};
    char cwd[PATH_MAX];
    int ret = 0;
    memset(o, 0, sizeof *o);
    if (write_natives(opts, &wn) < 0) {
        sv_free(&wn);
        return -1;
    }
    sv_push(&want, HOME);
    if (getcwd(cwd, sizeof cwd))
        sv_pushn(&want, canon(cwd));
    for (size_t i = 0; i < opts->write.n; i++) {
        char *w = canon(opts->write.v[i]);
        sv_pushn(&want, w);
    }
    for (size_t i = 0; i < opts->gate.n; i++)
        sv_pushn(&want, canon(opts->gate.v[i]));
    for (int k = 0; SYSTEM_WRITE[k]; k++)
        if (strcmp(SYSTEM_WRITE[k], "/dev/pts") && is_dir(SYSTEM_WRITE[k]))
            sv_push(&scratch, SYSTEM_WRITE[k]);
    for (size_t i = 0; i < want.n; i++)
        if (!sv_has(&uniq, want.v[i]))
            sv_push(&uniq, want.v[i]);
    if (uniq.n > 1)
        qsort(uniq.v, uniq.n, sizeof *uniq.v, cmp_len);
    for (size_t i = 0; i < uniq.n; i++) {
        const char *p = uniq.v[i];
        if (!strcmp(p, "/") || !is_dir(p) || access(p, W_OK) != 0)
            continue;
        if (under_any(p, &fuse) || under_any(p, &scratch) ||
            under_any(p, &wn))
            continue;
        sv_push(&fuse, p);
    }
    const char *rv = opts->read_via;
    if (opts->trap_read &&
        (!rv || !strcmp(rv, "auto") || !strcmp(rv, "fuse"))) {
        strvec extra = {0};
        for (size_t i = 0; i < opts->protect_read.n; i++)
            sv_push(&extra, opts->protect_read.v[i]);
        for (size_t i = 0; i < opts->secret.n; i++)
            sv_pushn(&extra, expand_secret(opts->secret.v[i]));
        read_gates(&extra, &fuse, &scratch, &ro);
        sv_free(&extra);
    }
    for (size_t i = 0; i < fuse.n; i++)
        sv_push(&o->fuse, fuse.v[i]);
    for (size_t i = 0; i < ro.n; i++) {
        sv_push(&o->fuse, ro.v[i]);
        sv_push(&o->ro_fuse, ro.v[i]);
    }
    for (size_t i = 0; i < scratch.n; i++)
        if (!under_any(scratch.v[i], &fuse))
            sv_push(&o->natives, scratch.v[i]);
    /* Moved onto the view after the gates are up, so one inside a gate
     * covers that part of it with the host's own directory. */
    for (size_t i = 0; i < wn.n; i++)
        if (!under_any(wn.v[i], &scratch))
            sv_push(&o->natives, wn.v[i]);
    if (o->natives.n > 16) {
        fbx_warn("R1: at most 16 native directories");
        ret = -1;
    }
    o->quiet = !opts->verbose;
    o->ro = 1;
    sv_free(&want);
    sv_free(&uniq);
    sv_free(&scratch);
    sv_free(&fuse);
    sv_free(&ro);
    sv_free(&wn);
    return ret;
}

/* "fuse" when every protected path lies in the view's gates, so they can
 * ask on open; "seccomp" when some lie outside and the supervisor must
 * gate reads; "-" without read gating. */
static const char *r1_read_via(fbx_opts *opts, const strvec *fuse)
{
    if (!opts->trap_read)
        return "-";
    const char *want = opts->read_via ? opts->read_via : "auto";
    if (strcmp(want, "auto") != 0)
        return want;
    strvec pr = {0};
    for (size_t i = 0; i < opts->protect_read.n; i++)
        sv_pushn(&pr, canon(opts->protect_read.v[i]));
    for (int k = 0; SECRETS[k]; k++) {
        char *j = xasprintf("%s/%s", HOME, SECRETS[k]);
        sv_pushn(&pr, canon(j));
        free(j);
    }
    for (size_t i = 0; i < opts->secret.n; i++) {
        char *e = expand_secret(opts->secret.v[i]);
        sv_pushn(&pr, canon(e));
        free(e);
    }
    int all = 1;
    for (size_t i = 0; i < pr.n && all; i++)
        all = under_any(pr.v[i], fuse);
    sv_free(&pr);
    return all ? "fuse" : "seccomp";
}

/* ---- ssh client configs (port of ssh_config_files) ----
 * In the namespace root's files show as owned by nobody, and ssh refuses
 * a config it does not trust; the view shows copies owned by the user.
 * Collected before the fork, in the parent. */

typedef struct sshwalk {
    uid_t uid;
    strvec skip, seen;
    sshf *out;
    int nout;
    size_t total;
} sshwalk;

/* shlex.split(s): quotes and backslashes; -1 on an open quote. */
static int shsplit(const char *s, strvec *out)
{
    sbuf w = {0};
    int inword = 0;
    for (const char *p = s;; p++) {
        if (!*p || *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
            if (inword) {
                char *x = sb_take(&w);
                sv_pushn(out, x ? x : xstrdup(""));
                memset(&w, 0, sizeof w);
                inword = 0;
            }
            if (!*p)
                break;
            continue;
        }
        inword = 1;
        if (*p == '\\') {
            if (!p[1])
                goto bad;
            sb_putc(&w, *++p);
        } else if (*p == '\'') {
            const char *e = strchr(p + 1, '\'');
            if (!e)
                goto bad;
            sb_add(&w, p + 1, (size_t)(e - p - 1));
            p = e;
        } else if (*p == '"') {
            for (p++; *p && *p != '"'; p++) {
                if (*p == '\\' && (p[1] == '"' || p[1] == '\\'))
                    p++;
                sb_putc(&w, *p);
            }
            if (!*p)
                goto bad;
        } else
            sb_putc(&w, *p);
    }
    sb_free(&w);
    return 0;
bad:
    sb_free(&w);
    return -1;
}

static void ssh_visit(sshwalk *w, const char *path, int depth);

static void ssh_includes(sshwalk *w, const char *data, size_t n, int depth)
{
    char *text = xstrndup(data, n);
    for (char *l = text; l;) {
        char *nl = strchr(l, '\n');
        if (nl)
            *nl = 0;
        char *s = l;
        l = nl ? nl + 1 : NULL;
        while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\f' ||
               *s == '\v')
            s++;
        size_t len = strlen(s);
        while (len && strchr(" \t\r\f\v", s[len - 1]))
            s[--len] = 0;
        if (!*s || *s == '#' || strncasecmp(s, "include", 7) != 0)
            continue;
        char *r = s + 7;
        if (*r != ' ' && *r != '\t' && *r != '=')
            continue;
        while (*r == ' ' || *r == '\t' || *r == '=')
            r++;
        if (!*r)
            continue;
        strvec words = {0};
        if (shsplit(r, &words) != 0) {
            sv_free(&words);
            memset(&words, 0, sizeof words);
            char *c = xstrdup(r);
            for (char *t = strtok(c, " \t"); t; t = strtok(NULL, " \t"))
                sv_push(&words, t);
            free(c);
        }
        for (size_t i = 0; i < words.n; i++) {
            const char *pat = words.v[i];
            if (!*pat || pat[0] == '~')
                continue;
            char *full = pat[0] == '/' ? xstrdup(pat)
                                       : xasprintf("/etc/ssh/%s", pat);
            glob_t gl;
            memset(&gl, 0, sizeof gl);
            if (glob(full, 0, NULL, &gl) == 0)
                for (size_t k = 0; k < gl.gl_pathc; k++)
                    ssh_visit(w, gl.gl_pathv[k], depth + 1);
            globfree(&gl);
            free(full);
        }
        sv_free(&words);
    }
    free(text);
}

static void ssh_visit(sshwalk *w, const char *path, int depth)
{
    if (depth > SSH_MAX_DEPTH || w->nout >= SSH_MAX_FILES)
        return;
    char *real = canon(path);
    if (sv_has(&w->seen, real) || under_any(real, &w->skip)) {
        sv_push(&w->seen, real);
        free(real);
        return;
    }
    sv_push(&w->seen, real);
    struct stat st;
    int fd = -1;
    if (stat(real, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size > SSH_MAX_FILE ||
        (fd = open(real, O_RDONLY | O_CLOEXEC)) < 0) {
        free(real);
        return;
    }
    char *data = xmalloc(SSH_MAX_FILE + 1);
    size_t n = 0;
    for (;;) {
        ssize_t r = read(fd, data + n, SSH_MAX_FILE + 1 - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        n += (size_t)r;
        if (n > SSH_MAX_FILE)
            break;
    }
    close(fd);
    if (n > SSH_MAX_FILE) {
        free(data);
        free(real);
        return;
    }
    if (st.st_uid != w->uid && w->total + n <= SSH_MAX_TOTAL) {
        w->out = xrealloc(w->out, (size_t)(w->nout + 1) * sizeof *w->out);
        w->out[w->nout].dst = xstrdup(real);
        w->out[w->nout].data = xstrndup(data, n);
        w->out[w->nout++].n = n;
        w->total += n;
    }
    ssh_includes(w, data, n, depth);
    free(data);
    free(real);
}

static void ssh_collect(view *o, uid_t uid)
{
    sshwalk w;
    memset(&w, 0, sizeof w);
    w.uid = uid;
    for (size_t i = 0; i < o->fuse.n; i++)
        sv_push(&w.skip, o->fuse.v[i]);
    for (size_t i = 0; i < o->natives.n; i++)
        sv_push(&w.skip, o->natives.v[i]);
    static const char *const more[] = {"/tmp", "/var/tmp", "/proc", "/sys",
                                       "/dev", NULL};
    for (int k = 0; more[k]; k++)
        sv_push(&w.skip, more[k]);
    sv_push(&w.skip, HOME);
    ssh_visit(&w, SSH_CONFIG, 0);
    if (is_dir(SSH_CONFIG_D)) {
        strvec names = {0};
        DIR *dh = opendir(SSH_CONFIG_D);
        struct dirent *de;
        while (dh && (de = readdir(dh)))
            if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
                sv_push(&names, de->d_name);
        if (dh)
            closedir(dh);
        if (names.n > 1)
            qsort(names.v, names.n, sizeof *names.v, cmp_str);
        for (size_t i = 0; i < names.n; i++) {
            char *p = xasprintf("%s/%s", SSH_CONFIG_D, names.v[i]);
            ssh_visit(&w, p, 1);
            free(p);
        }
        sv_free(&names);
    }
    sv_free(&w.skip);
    sv_free(&w.seen);
    o->ssh = w.out;
    o->nssh = w.nout;
}

/* ---- in the child: build the view ---- */

static _Noreturn void vfail(const char *argv0, const char *what)
{
    int e = errno;
    dprintf(2, "libfusebox: cannot start %s: [Errno %d] %s: %s\n", argv0, e,
            what, strerror(e));
    _exit(127);
}

static void write_proc(const char *a0, const char *name, const char *text)
{
    char p[64], what[96];
    snprintf(p, sizeof p, "/proc/self/%s", name);
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    size_t n = strlen(text);
    if (fd < 0 || write(fd, text, n) != (ssize_t)n) {
        snprintf(what, sizeof what, "write %s", p);
        vfail(a0, what);
    }
    close(fd);
}

static long mount_id(int fd)
{
    char p[64], buf[1024];
    snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
    int f = open(p, O_RDONLY | O_CLOEXEC);
    if (f < 0)
        return -1;
    ssize_t n = read(f, buf, sizeof buf - 1);
    close(f);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    char *m = strstr(buf, "mnt_id:");
    return m ? strtol(m + 7, NULL, 10) : -1;
}

static void unescape(char *p)
{
    char *o = p;
    for (; *p; p++) {
        if (p[0] == '\\' && p[1] >= '0' && p[1] <= '7' && p[2] >= '0' &&
            p[2] <= '7' && p[3] >= '0' && p[3] <= '7') {
            *o++ = (char)(((p[1] - '0') << 6) | ((p[2] - '0') << 3) |
                          (p[3] - '0'));
            p += 3;
        } else
            *o++ = *p;
    }
    *o = 0;
}

/* Without mount_setattr: every writable mount read-only, one by one. */
static int remount_read_only(const char *a0)
{
    size_t len;
    char *text = read_text("/proc/self/mountinfo", &len);
    char what[PATH_MAX + 64];
    int n = 0;
    if (!text)
        vfail(a0, "read /proc/self/mountinfo");
    for (char *l = text; l && *l;) {
        char *nl = strchr(l, '\n');
        if (nl)
            *nl = 0;
        char *f[6];
        int k = 0;
        for (char *s = l; k < 6 && s;) {
            f[k++] = s;
            s = strchr(s, ' ');
            if (s)
                *s++ = 0;
        }
        l = nl ? nl + 1 : NULL;
        if (k < 6)
            continue;
        unsigned long flags = MS_REMOUNT | MS_BIND | MS_RDONLY;
        int ro = 0;
        char *save = NULL;
        for (char *t = strtok_r(f[5], ",", &save); t;
             t = strtok_r(NULL, ",", &save)) {
            if (!strcmp(t, "ro"))
                ro = 1;
            else if (!strcmp(t, "nosuid"))
                flags |= MS_NOSUID;
            else if (!strcmp(t, "nodev"))
                flags |= MS_NODEV;
            else if (!strcmp(t, "noexec"))
                flags |= MS_NOEXEC;
            else if (!strcmp(t, "nosymfollow"))
                flags |= MS_NOSYMFOLLOW;
        }
        if (ro)
            continue;
        unescape(f[4]);
        int fd = open(f[4], O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            if (errno == ENOENT || errno == EACCES || errno == ENOTDIR)
                continue;
            snprintf(what, sizeof what, "open %s", f[4]);
            vfail(a0, what);
        }
        long mid = mount_id(fd);
        if (mid >= 0 && mid != strtol(f[0], NULL, 10)) {
            close(fd);
            continue;
        }
        char pp[64];
        snprintf(pp, sizeof pp, "/proc/self/fd/%d", fd);
        if (mount(NULL, pp, NULL, flags, NULL) != 0) {
            snprintf(what, sizeof what, "remount read-only %s", f[4]);
            vfail(a0, what);
        }
        n++;
        close(fd);
    }
    free(text);
    return n;
}

struct fbx_mattr { uint64_t attr_set, attr_clr, propagation, userns_fd; };

static int read_only_view(const char *a0)
{
    if (!getenv("LVSB_VIEW_REMOUNT")) {
        struct fbx_mattr a = {MOUNT_ATTR_RDONLY, 0, 0, 0};
        if (syscall(SYS_mount_setattr, AT_FDCWD, "/", AT_RECURSIVE, &a,
                    sizeof a) == 0)
            return 0;
        if (errno != ENOSYS)
            vfail(a0, "mount_setattr /");
    }
    return remount_read_only(a0);
}

/* FUSEBOX_FUSE=rootrw: the root mount alone made writable again, every
 * other mount (gates, binds, /proc) left as the view made it. */
static void root_writable(view *o)
{
    struct fbx_mattr a = {0, MOUNT_ATTR_RDONLY, 0, 0};
    if (syscall(SYS_mount_setattr, AT_FDCWD, "/", 0, &a, sizeof a) != 0)
        flog("rootrw: cannot make / writable: %s", strerror(errno));
    else if (!o->quiet)
        flog("rootrw: / is writable, ungated");
}

static void shadow_ssh(view *o)
{
    const char *a0 = o->argv0;
    char p[64], what[PATH_MAX + 64];
    if (!o->nssh || !is_dir("/tmp"))
        return;
    if (mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
              "size=4m,mode=0755") != 0)
        vfail(a0, "mount ssh tmpfs");
    for (int i = 0; i < o->nssh; i++) {
        snprintf(p, sizeof p, "/tmp/f%d", i);
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0 || write_all(fd, o->ssh[i].data, o->ssh[i].n) != 0)
            vfail(a0, p);
        close(fd);
        if (chmod(p, 0644) != 0)
            vfail(a0, p);
    }
    if (mount(NULL, "/tmp", NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID |
              MS_NODEV, NULL) != 0)
        vfail(a0, "remount ssh tmpfs ro");
    for (int i = 0; i < o->nssh; i++) {
        snprintf(p, sizeof p, "/tmp/f%d", i);
        if (mount(p, o->ssh[i].dst, NULL, MS_BIND, NULL) != 0) {
            snprintf(what, sizeof what, "bind ssh %s", o->ssh[i].dst);
            vfail(a0, what);
        }
        if (mount(NULL, o->ssh[i].dst, NULL, MS_REMOUNT | MS_BIND |
                  MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0) {
            snprintf(what, sizeof what, "remount ssh ro %s", o->ssh[i].dst);
            vfail(a0, what);
        }
    }
    umount2("/tmp", MNT_DETACH);
}

/* One message with n fds: a gate's, then its clones. */
static int send_fds(int sock, const int *fds, int n)
{
    char c = 'F';
    struct iovec iov;
    union {
        struct cmsghdr h;
        char buf[CMSG_SPACE(MAX_READERS * sizeof(int))];
    } cm;
    struct msghdr mh;
    memset(&cm, 0, sizeof cm);
    memset(&mh, 0, sizeof mh);
    iov.iov_base = &c;
    iov.iov_len = 1;
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cm.buf;
    mh.msg_controllen = CMSG_SPACE((size_t)n * sizeof(int));
    struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
    ch->cmsg_level = SOL_SOCKET;
    ch->cmsg_type = SCM_RIGHTS;
    ch->cmsg_len = CMSG_LEN((size_t)n * sizeof(int));
    memcpy(CMSG_DATA(ch), fds, (size_t)n * sizeof(int));
    return sendmsg(sock, &mh, 0) == 1 ? 0 : -1;
}

/* Mounts the execute-only programs' gate on /tmp for a moment, hands its
 * fd to the server, and takes a detached bind of each program from it,
 * for build_view to move over the program's own path once nothing else
 * is mounted on top. */
static int *exec_gate(view *o, int sock, unsigned uid, unsigned gid)
{
    const char *a0 = o->argv0;
    char opts[160], p[64], what[PATH_MAX + 64];
    int fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        vfail(a0, "open /dev/fuse");
    snprintf(opts, sizeof opts, "fd=%d,rootmode=40000,user_id=%u,"
             "group_id=%u,allow_other", fd, uid, gid);
    if (mount("fusebox-exec", "/tmp", "fuse",
              MS_RDONLY | MS_NOSUID | MS_NODEV, opts) != 0)
        vfail(a0, "mount the execute-only gate");
    if (send_fds(sock, &fd, 1) != 0)
        vfail(a0, "send the fuse fd");
    close(fd);
    int *out = xcalloc(o->exec_files.n, sizeof *out);
    for (size_t i = 0; i < o->exec_files.n; i++) {
        snprintf(p, sizeof p, "/tmp/%zu", i);
        out[i] = (int)syscall(SYS_open_tree, AT_FDCWD, p,
                              OPEN_TREE_CLONE | O_CLOEXEC);
        if (out[i] < 0) {
            snprintf(what, sizeof what, "open_tree %s", o->exec_files.v[i]);
            vfail(a0, what);
        }
    }
    umount2("/tmp", MNT_DETACH);
    return out;
}

/* The new namespaces: the host read-only, the scratch dirs as they are,
 * a FUSE gate over each gated tree (its fd goes to the server), and a
 * private devpts under the descriptor guard. */
/* /proc/self/NAME (uid_map or gid_map) as an identity map, written for
 * pid: each id this namespace has stands for itself in pid's.  A copy of
 * the initial namespace's map ("0 0 4294967295") is one id short, the
 * unused 4294967294: software that tells a user namespace by its map
 * (pam_loginuid, which then ignores the read-only /proc/self/loginuid as
 * in any container; systemd) must still see one. */
static int copy_map(pid_t pid, const char *name)
{
    char p[64], in[4096], out[4096];
    snprintf(p, sizeof p, "/proc/self/%s", name);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd >= 0 ? read(fd, in, sizeof in - 1) : -1;
    if (fd >= 0)
        close(fd);
    if (n <= 0)
        return -1;
    in[n] = 0;
    size_t o = 0;
    char *save = NULL;
    for (char *l = strtok_r(in, "\n", &save); l;
         l = strtok_r(NULL, "\n", &save)) {
        unsigned long a, b, c;
        if (sscanf(l, "%lu %lu %lu", &a, &b, &c) != 3)
            return -1;
        if (a == 0 && b == 0 && c == 4294967295UL)
            c--;
        o += (size_t)snprintf(out + o, sizeof out - o, "%lu %lu %lu\n",
                              a, a, c);
        if (o >= sizeof out)
            return -1;
    }
    snprintf(p, sizeof p, "/proc/%d/%s", (int)pid, name);
    fd = open(p, O_WRONLY | O_CLOEXEC);
    int ok = fd >= 0 && write(fd, out, o) == (ssize_t)o;
    if (fd >= 0)
        close(fd);
    return ok ? 0 : -1;
}

/* Run by root, the view maps every id the outer namespace has, each as
 * itself, so root in it can give files to other users and become them
 * (useradd, chown, sshd, su) as in the container.  Only a process outside
 * the new namespace with CAP_SETUID there may write such a map, as
 * newuidmap does: a helper forked before unshare, which writes both maps
 * once poked and exits with how many it wrote.  FUSEBOX_IDMAP=one keeps
 * the single id. */
typedef struct { pid_t pid; int poke; } mapper;

static mapper view_ids_start(void)
{
    mapper m = {-1, -1};
    const char *e = getenv("FUSEBOX_IDMAP");
    int fds[2];
    if (getuid() != 0 || (e && !strcmp(e, "one")) || pipe2(fds, O_CLOEXEC))
        return m;
    pid_t target = getpid();
    m.pid = fork();
    if (m.pid == 0) {
        char c;
        close(fds[1]);
        if (read(fds[0], &c, 1) != 1)
            _exit(0);
        int k = copy_map(target, "uid_map") == 0;
        if (k)
            k += copy_map(target, "gid_map") == 0;
        _exit(k);
    }
    close(fds[0]);
    if (m.pid < 0)
        close(fds[1]);
    else
        m.poke = fds[1];
    return m;
}

/* After unshare: 0 maps written for us, 1 (uid only) or 2. */
static int view_ids_wait(mapper m)
{
    if (m.pid < 0)
        return 0;
    int st = 0;
    ssize_t w = write(m.poke, "x", 1);
    close(m.poke);
    while (waitpid(m.pid, &st, 0) < 0 && errno == EINTR)
        ;
    if (w != 1 || !WIFEXITED(st) || WEXITSTATUS(st) > 2)
        return 0;
    return WEXITSTATUS(st);
}

static void build_view(view *o, int sock)
{
    const char *a0 = o->argv0;
    char t[64], what[PATH_MAX + 64], cwd[PATH_MAX];
    unsigned uid = (unsigned)getuid(), gid = (unsigned)getgid();
    int clones[16];
    size_t nc = o->natives.n < 16 ? o->natives.n : 16;
    if (!getcwd(cwd, sizeof cwd))
        vfail(a0, "getcwd");
    mapper mp = view_ids_start();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0)
        vfail(a0, "unshare");
    int mapped = view_ids_wait(mp);
    if (mp.pid > 0 && mapped < 2)
        fbx_dbg("full id map: %d of 2 maps written; single id for the rest",
                mapped);
    if (mapped < 1) {
        snprintf(t, sizeof t, "%u %u 1", uid, uid);
        write_proc(a0, "uid_map", t);
    }
    if (mapped < 2) {
        write_proc(a0, "setgroups", "deny");
        snprintf(t, sizeof t, "%u %u 1", gid, gid);
        write_proc(a0, "gid_map", t);
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0)
        vfail(a0, "rslave");
    for (size_t i = 0; i < nc; i++) {
        clones[i] = (int)syscall(SYS_open_tree, AT_FDCWD, o->natives.v[i],
                                 OPEN_TREE_CLONE | AT_RECURSIVE | O_CLOEXEC);
        if (clones[i] < 0) {
            snprintf(what, sizeof what, "open_tree %s", o->natives.v[i]);
            vfail(a0, what);
        }
    }
    if (o->ro) {
        int n = read_only_view(a0);
        if (n && !o->quiet)
            flog("no mount_setattr: %d mounts made read-only one by one", n);
        fopt_parse();
        if (FOPT.rootrw)
            root_writable(o);
        shadow_ssh(o);
    }
    for (size_t i = 0; i < o->fuse.n; i++) {
        const char *d = o->fuse.v[i];
        int fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
        if (fd < 0)
            vfail(a0, "open /dev/fuse");
        char opts[160];
        snprintf(opts, sizeof opts, "fd=%d,rootmode=40000,user_id=%u,"
                 "group_id=%u,allow_other", fd, uid, gid);
        if (mount("fusegate", d, "fuse", MS_NOSUID | MS_NODEV, opts) != 0) {
            snprintf(what, sizeof what, "mount fuse %s", d);
            vfail(a0, what);
        }
        /* Clones for the other readers, made here: the kernel clones only
         * for an opener in the user namespace that opened fd. */
        int fds[MAX_READERS], n = 0;
        uint32_t src = (uint32_t)fd;
        fds[n++] = fd;
        while (n < o->fuse_threads && n < MAX_READERS) {
            int c = open("/dev/fuse", O_RDWR | O_CLOEXEC);
            if (c < 0)
                break;
            if (ioctl(c, FUSE_DEV_IOC_CLONE, &src) != 0) {
                close(c);
                break;
            }
            fds[n++] = c;
        }
        if (send_fds(sock, fds, n) != 0)
            vfail(a0, "send the fuse fd");
        for (int k = 0; k < n; k++)
            close(fds[k]);
    }
    int *xclones = o->exec_files.n ? exec_gate(o, sock, uid, gid) : NULL;
    /* A gate's root is owned by uid 0 until the server reports its owner;
     * 0 is unmapped here, so creating right in the root would fail.  The
     * server serves once it has every fd. */
    for (size_t i = 0; i < o->fuse.n; i++) {
        struct stat st;
        if (stat(o->fuse.v[i], &st) != 0)
            fbx_dbg("stat %s: %s", o->fuse.v[i], strerror(errno));
    }
    for (size_t i = 0; i < nc; i++) {
        if (syscall(SYS_move_mount, clones[i], "", AT_FDCWD, o->natives.v[i],
                    MOVE_MOUNT_F_EMPTY_PATH) != 0) {
            snprintf(what, sizeof what, "move_mount %s", o->natives.v[i]);
            vfail(a0, what);
        }
        close(clones[i]);
    }
    for (size_t i = 0; i < o->exec_files.n; i++) {  /* last: uncovered */
        if (syscall(SYS_move_mount, xclones[i], "", AT_FDCWD,
                    o->exec_files.v[i], MOVE_MOUNT_F_EMPTY_PATH) != 0) {
            snprintf(what, sizeof what, "execute-only %s",
                     o->exec_files.v[i]);
            vfail(a0, what);
        }
        close(xclones[i]);
    }
    free(xclones);
    if (o->private_pts) {
        if (mount("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC,
                  "newinstance,ptmxmode=0666,mode=0620") != 0)
            vfail(a0, "mount devpts");
        mount("/dev/pts/ptmx", "/dev/ptmx", NULL, MS_BIND, NULL);
    }
    /* A session's control socket stays out of reach of what runs in it. */
    if (o->mask && mount("fusebox", o->mask, "tmpfs", MS_RDONLY | MS_NOSUID
                         | MS_NODEV | MS_NOEXEC, "mode=000,size=4k") != 0)
        vfail(a0, "hide the session directory");
    if (chdir(cwd) != 0)
        vfail(a0, cwd);
    if (o->exec_probe && o->fuse.n) {
        char *p = xasprintf("%s/%s", o->fuse.v[0], o->exec_probe);
        char *pa[2] = {p, NULL};
        char *pe[1] = {NULL};
        if (execve(p, pa, pe) != 0) {
            /* always EACCES from the FUSE server */
        }
        free(p);
    }
}

static char *make_probe_name(void)
{
    unsigned char b[8];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    ssize_t r = fd >= 0 ? read(fd, b, sizeof b) : -1;
    if (fd >= 0)
        close(fd);
    if (r != (ssize_t)sizeof b) {
        uint64_t v = (uint64_t)getpid() ^ (uint64_t)(now_mono() * 1e9);
        memcpy(b, &v, sizeof b);
    }
    return xasprintf(".fusebox-exec-probe-%02x%02x%02x%02x%02x%02x%02x%02x",
                     b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
}

typedef struct ready_arg {
    bw_launch *bw;
    server *s;
    fbx_opts *opts;
    view *o;
} ready_arg;

static void on_ready(void *arg)
{
    ready_arg *ra = arg;
    if (ra->bw)
        bw_release(ra->bw);
    __atomic_store_n(&ra->s->probe_active, 0, __ATOMIC_RELEASE);
    if (!__atomic_load_n(&ra->s->fmode_exec, __ATOMIC_ACQUIRE)) {
        if (ra->opts->trap_exec &&
            (strcmp(ra->opts->mode, "emulate") == 0 ||
             strcmp(ra->opts->mode, "check") == 0)) {
            __atomic_store_n(&ra->s->exec_fallback, 1, __ATOMIC_RELEASE);
            sv_free(&SUP.fuse_exec);
            sv_free(&SUP.exec_files);
            fbx_warn("R1: kernel did not pass FMODE_EXEC to FUSE; "
                     "falling back to seccomp for exec checks");
        } else if (ra->o->exec_files.n) {
            fbx_warn("R1: kernel did not pass FMODE_EXEC to FUSE; "
                     "execute-only programs cannot run without "
                     "seccomp exec trapping");
        }
    }
}

typedef struct prep_arg { view *o; int src, fb, ctl; mode_t old; } prep_arg;

static void prep(void *arg)
{
    prep_arg *p = arg;
    umask(p->old);
    close(p->src);
    build_view(p->o, p->fb);
    if (p->ctl > 0) {            /* a session's zygote reads fd 0 */
        if (dup2(p->ctl, 0) < 0)
            vfail(p->o->argv0, "dup2");
        close(p->ctl);
    }
}

/* ---- entry points ---- */

/* A running R1 sandbox: its server, the server's thread, and the pid
 * reaped at the end (the command's, or a session's zygote). */
struct r1run {
    fbx_opts *opts;
    broker *b;
    view *o;
    server *s;
    bw_launch *bw;
    strvec ssh;                  /* bw keeps a pointer: lives to bw_close */
    int *gfds;
    int sig[2];
    pthread_t th;
    pid_t pid;                   /* < 0: the server is up, nothing runs */
    double t0;
    mode_t old;
};

/* Builds the view and starts opts->cmd in it.  For a session ctl >= 0
 * becomes the command's fd 0, mask is hidden in the view and extra gate
 * slots are kept for later.  NULL when nothing could start. */
static r1run *r1_start(fbx_opts *opts, broker *b, int ctl, const char *mask,
                       int extra)
{
    view *o = xcalloc(1, sizeof *o);
    if (r1_view(opts, o) < 0)
        return NULL;
    for (size_t i = 0; i < opts->write_native.n; i++) {
        char *d = canon(opts->write_native.v[i]);
        char *x = xasprintf("%s/x", d);
        int bad = policy_handoff(b->pol, d) || policy_handoff(b->pol, x) ||
                  policy_protected(b->pol, d) ||
                  policy_protected(b->pol, x);
        if (bad)
            fbx_warn("--write-native %s: protected or handed-off files "
                     "live there; it keeps its gate", d);
        free(x);
        free(d);
        if (bad)
            return NULL;
    }
    if (!o->fuse.n) {
        fbx_warn("R1: no writable directory to gate; nothing ran");
        return NULL;
    }
    const char *launcher = opts->r1_launcher;
    if (!launcher) {
        char why[1024];
        launcher = r1_launcher(NULL, why, sizeof why);
        if (!launcher) {
            fbx_warn("R1 cannot build its view here (%s); nothing ran", why);
            return NULL;
        }
    }
    if (ctl >= 0 && !strcmp(launcher, "bwrap")) {
        fbx_warn("R1 sessions need user namespaces, not bwrap; nothing ran");
        return NULL;
    }
    const char *via = r1_read_via(opts, &o->fuse);
    o->private_pts = opts->guard;
    o->fuse_threads = opts->fuse_threads < 1 ? 1 :
        opts->fuse_threads > MAX_READERS ? MAX_READERS : opts->fuse_threads;
    o->ask_read = !strcmp(via, "fuse");
    opts->trap_read = !strcmp(via, "seccomp");
    opts->gate_reads = opts->trap_read;
    opts->host_paths = 1;
    o->argv0 = opts->cmd[0];
    o->mask = mask;
    if (!o->quiet) {
        sbuf gs = {0}, ns = {0};
        flog("view built by %s; reads gated by: %s", launcher, via);
        for (size_t i = 0; i < o->fuse.n; i++) {
            if (i)
                sb_puts(&gs, ", ");
            sb_puts(&gs, o->fuse.v[i]);
            if (sv_has(&o->ro_fuse, o->fuse.v[i]))
                sb_puts(&gs, " (reads)");
        }
        for (size_t i = 0; i < o->natives.n; i++) {
            if (i)
                sb_puts(&ns, ", ");
            sb_puts(&ns, o->natives.v[i]);
        }
        flog("gated: %s; native: %s", sb_str(&gs), ns.n ? sb_str(&ns) : "-");
        sb_free(&gs);
        sb_free(&ns);
    }
    ssh_collect(o, getuid());
    if (opts->fresh_since < 0)
        opts->fresh_since = now_wall();
    o->fresh_since = opts->fresh_since;
    o->trap_exec = opts->trap_exec;
    policy_exec_only(b->pol, &o->exec_files);
    o->exec_probe = make_probe_name();
    for (size_t i = 0; i < o->fuse.n; i++)
        sv_push(&opts->fuse_exec_dirs, o->fuse.v[i]);
    for (size_t i = 0; i < o->natives.n; i++)
        sv_push(&opts->native_exec_dirs, o->natives.v[i]);
    for (size_t i = 0; i < o->exec_files.n; i++)
        sv_push(&opts->exec_files, o->exec_files.v[i]);
    if (o->exec_files.n && !o->quiet) {
        sbuf xs = {0};
        for (size_t i = 0; i < o->exec_files.n; i++) {
            if (i)
                sb_puts(&xs, ", ");
            sb_puts(&xs, o->exec_files.v[i]);
        }
        flog("execute-only: %s", sb_str(&xs));
        sb_free(&xs);
    }
    size_t ng = o->fuse.n + (o->exec_files.n ? 1 : 0);
    r1run *r = xcalloc(1, sizeof *r);
    r->opts = opts;
    r->b = b;
    r->o = o;
    r->pid = -1;
    mode_t old = umask(0);
    r->old = old;
    bw_launch *bw = NULL;
    int *gfds = NULL;
    int sv[2] = {-1, -1}, ap[2];
    if (!strcmp(launcher, "bwrap")) {
        for (int i = 0; i < o->nssh; i++)
            sv_push(&r->ssh, o->ssh[i].dst);
        bw = bw_new(opts->cmd, old, &o->fuse, &o->natives, o->private_pts,
                    &r->ssh, &o->exec_files, o->exec_probe);
        gfds = xcalloc(ng, sizeof *gfds);
        char err[1024];
        if (bw_mount_gates(bw, gfds, err, sizeof err) != 0) {
            umask(old);
            fbx_warn("R1: cannot mount the gates (%s); nothing ran", err);
            bw_close(bw);
            return NULL;
        }
    } else if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        fbx_warn("R1: %s; nothing ran", strerror(errno));
        umask(old);
        return NULL;
    }
    if (pipe2(r->sig, O_NONBLOCK | O_CLOEXEC) != 0 ||
        pipe2(ap, O_NONBLOCK | O_CLOEXEC) != 0) {
        fbx_warn("R1: %s; nothing ran", strerror(errno));
        if (bw) {
            for (size_t i = 0; i < ng; i++)
                close(gfds[i]);
            bw_close(bw);
        } else {
            close(sv[0]);
            close(sv[1]);
        }
        umask(old);
        return NULL;
    }
    server *s = xcalloc(1, sizeof *s);
    s->o = o;
    s->b = b;
    s->bw = bw;
    s->nthreads = o->fuse_threads;
    s->extra = extra;
    const char *nfe = getenv("LVSB_NO_FMODE_EXEC");
    s->no_fmode_exec = nfe && *nfe;
    fopt_parse();
    cred_init();
    s->probe_active = 1;
    pthread_mutex_init(&s->plock, NULL);
    s->ans_r = ap[0];
    s->ans_w = ap[1];
    s->atail = &s->ahead;
    pthread_mutex_init(&s->alock, NULL);
    srvarg *sa = xcalloc(1, sizeof *sa);
    sa->s = s;
    sa->src = sv[0];
    sa->sig_r = r->sig[0];
    sa->fds = gfds;
    if (pthread_create(&r->th, NULL, serve_main, sa) != 0) {
        fbx_warn("R1: cannot start the server thread; nothing ran");
        if (bw) {
            for (size_t i = 0; i < ng; i++)
                close(gfds[i]);
            bw_close(bw);
        }
        umask(old);
        return NULL;
    }
    r->s = s;
    r->bw = bw;
    r->gfds = gfds;
    ready_arg ra = {bw, s, opts, o};
    if (bw) {
        r->pid = sc_start(opts, b, NULL, NULL, 0, &r->t0, bw_spawn, bw,
                          on_ready, &ra);
    } else {
        prep_arg pa;
        pa.o = o;
        pa.src = sv[0];
        pa.fb = sv[1];
        pa.old = old;
        pa.ctl = ctl;
        r->pid = sc_start(opts, b, prep, &pa, 0, &r->t0, NULL, NULL,
                          on_ready, &ra);
        close(sv[1]);
    }
    return r;
}

/* Ends the server once the command's tree is gone; returns code. */
static int r1_end(r1run *r, int code)
{
    server *s = r->s;
    /* The server stays: a caller check waits on bw_ns, so bw outlives it
     * (bw_close only takes down what the host still has mounted). */
    if (r->bw)
        bw_release(r->bw);
    __atomic_store_n(&s->status_set, 1, __ATOMIC_RELEASE);
    if (write(r->sig[1], "x", 1) < 0) {
        /* the loop polls with a timeout once the status is set */
    }
    pthread_join(r->th, NULL);
    if (s->started && r->opts->verbose)
        flog("ops %ld, questions %ld, lost %ld, eintr %ld, outsiders %d, "
             "spin hit %ld miss %ld %.1f ms",
             s->ops, s->questions, s->lost, s->eintr, s->outsiders,
             s->spin_hit, s->spin_miss, s->spin_ns / 1e6);
    /* Late answers (broker_close settles what is still open) go nowhere;
     * the server and its pipe stay for them. */
    pthread_mutex_lock(&s->alock);
    s->dead = 1;
    pthread_mutex_unlock(&s->alock);
    if (r->bw) {
        bw_close(r->bw);
        s->bw = NULL;
    }
    sv_free(&r->ssh);
    free(r->gfds);
    umask(r->old);
    return code;
}

int fuse_run(fbx_opts *opts, broker *b)
{
    r1run *r = r1_start(opts, b, -1, NULL, 0);
    if (!r)
        return 126;
    int code;
    if (r->pid < 0) {
        fbx_warn("sandbox setup failed; nothing ran");
        code = 126;
    } else
        code = sc_finish(opts, r->pid, r->t0, "fuse");
    return r1_end(r, code);
}

/* ---- sessions: one view for many commands (session.c) ---- */

#define SESSION_GATES 64         /* gates a session may add */

r1run *r1_session_open(fbx_opts *opts, broker *b, int ctl, const char *mask)
{
    r1run *r = r1_start(opts, b, ctl, mask, SESSION_GATES);
    if (r && r->pid < 0) {
        fbx_warn("sandbox setup failed; nothing ran");
        r1_end(r, 126);
        return NULL;
    }
    return r;
}

pid_t r1_session_pid(const r1run *r)
{
    return r->pid;
}

/* Once the daemon has killed what ran in the session: reaps, reports
 * the session's stats and ends the server. */
int r1_session_close(r1run *r)
{
    return r1_end(r, sc_finish(r->opts, r->pid, r->t0, "fuse"));
}

/* The fds a gate helper sent, or 0 with its error text in err. */
static int recv_fds(int sock, int *v, int max, char *err, size_t n)
{
    char data[256];
    struct iovec iov;
    union {
        struct cmsghdr h;
        char buf[CMSG_SPACE(MAX_READERS * sizeof(int))];
    } cm;
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    iov.iov_base = data;
    iov.iov_len = sizeof data - 1;
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cm.buf;
    mh.msg_controllen = sizeof cm.buf;
    ssize_t r;
    do
        r = recvmsg(sock, &mh, MSG_CMSG_CLOEXEC);
    while (r < 0 && errno == EINTR);
    struct cmsghdr *ch = r > 0 ? CMSG_FIRSTHDR(&mh) : NULL;
    if (ch && ch->cmsg_level == SOL_SOCKET && ch->cmsg_type == SCM_RIGHTS) {
        int k = (int)((ch->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        memcpy(v, CMSG_DATA(ch), (size_t)(k < max ? k : max) * sizeof(int));
        return k < max ? k : max;
    }
    data[r > 0 ? r : 0] = 0;
    snprintf(err, n, "%s", r > 0 ? data : "the gate helper died");
    return 0;
}

/* Mounts a gate over dir inside the sandbox pid runs in: a child joins
 * its user and mount namespaces (it owns them, as their creator's user)
 * and sends back the /dev/fuse fd and its clones.  Their count, or 0. */
static int gate_mount(pid_t pid, const char *dir, int nr, int *fds,
                      char *err, size_t n)
{
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/user", (int)pid);
    int ufd = open(p, O_RDONLY | O_CLOEXEC);
    snprintf(p, sizeof p, "/proc/%d/ns/mnt", (int)pid);
    int mfd = ufd >= 0 ? open(p, O_RDONLY | O_CLOEXEC) : -1;
    int sp[2] = {-1, -1};
    if (mfd < 0 || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp)) {
        snprintf(err, n, "the sandbox is gone: %s", strerror(errno));
        if (ufd >= 0)
            close(ufd);
        if (mfd >= 0)
            close(mfd);
        return 0;
    }
    unsigned uid = (unsigned)getuid(), gid = (unsigned)getgid();
    pid_t h = fork();
    if (h == 0) {
        char msg[PATH_MAX + 128], mo[160];
        const char *step = "setns user";
        int v[MAX_READERS], k;
        if (setns(ufd, CLONE_NEWUSER) != 0)
            goto fail;
        step = "setns mnt";
        if (setns(mfd, CLONE_NEWNS) != 0)
            goto fail;
        step = "open /dev/fuse";
        if ((v[0] = open("/dev/fuse", O_RDWR | O_CLOEXEC)) < 0)
            goto fail;
        snprintf(mo, sizeof mo, "fd=%d,rootmode=40000,user_id=%u,"
                 "group_id=%u,allow_other", v[0], uid, gid);
        step = "mount fuse";
        if (mount("fusegate", dir, "fuse", MS_NOSUID | MS_NODEV, mo) != 0)
            goto fail;
        uint32_t src = (uint32_t)v[0];
        for (k = 1; k < nr && k < MAX_READERS; k++) {
            int c = open("/dev/fuse", O_RDWR | O_CLOEXEC);
            if (c < 0)
                break;
            if (ioctl(c, FUSE_DEV_IOC_CLONE, &src) != 0) {
                close(c);
                break;
            }
            v[k] = c;
        }
        _exit(send_fds(sp[1], v, k) == 0 ? 0 : 1);
    fail:
        snprintf(msg, sizeof msg, "%s %s: %s", step, dir, strerror(errno));
        if (write(sp[1], msg, strlen(msg)) < 0) {
            /* the parent reports the helper's death instead */
        }
        _exit(1);
    }
    close(sp[1]);
    close(ufd);
    close(mfd);
    int k = 0;
    if (h < 0) {
        snprintf(err, n, "fork: %s", strerror(errno));
    } else {
        int st;
        k = recv_fds(sp[0], fds, MAX_READERS, err, n);
        while (waitpid(h, &st, 0) < 0 && errno == EINTR)
            ;
    }
    close(sp[0]);
    return k;
}

/* Stats dir from inside the sandbox pid runs in, once its gate serves:
 * the root's owner is uid 0 (unmapped there) until the server reports it,
 * and creating right in the root fails until then. */
static void gate_touch(pid_t pid, const char *dir)
{
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/ns/user", (int)pid);
    int ufd = open(p, O_RDONLY | O_CLOEXEC);
    snprintf(p, sizeof p, "/proc/%d/ns/mnt", (int)pid);
    int mfd = ufd >= 0 ? open(p, O_RDONLY | O_CLOEXEC) : -1;
    pid_t h = mfd >= 0 ? fork() : -1;
    if (h == 0) {
        struct stat st;
        _exit(setns(ufd, CLONE_NEWUSER) || setns(mfd, CLONE_NEWNS) ||
              stat(dir, &st) ? 1 : 0);
    }
    if (ufd >= 0)
        close(ufd);
    if (mfd >= 0)
        close(mfd);
    int st;
    while (h > 0 && waitpid(h, &st, 0) < 0 && errno == EINTR)
        ;
}

/* Adds dir to a running session: a rule allowing writes under it (write)
 * and, unless a gate or the native scratch already covers it, a new gate
 * over it, kept for the rest of the session.  0, or -1 with err set. */
static void session_allow(r1run *r, const char *d)
{
    policy_add(r->b->pol, K_WRITE, d, 1, D_ALLOW, 0);
    int n = policy_clear_denials(r->b->pol, K_WRITE, d);
    if (n && !r->o->quiet)
        flog("session: forgot %d earlier denial%s under %s", n,
             n == 1 ? "" : "s", d);
}

int r1_session_gate(r1run *r, const char *dir, int write, char *err,
                    size_t n)
{
    view *o = r->o;
    server *s = r->s;
    char *d = canon(dir);
    if (!is_dir(d) || !strcmp(d, "/")) {
        snprintf(err, n, "%s: %s", dir, strcmp(d, "/") ?
                 "not a directory" : "the root cannot be gated");
        free(d);
        return -1;
    }
    if (under_any(d, &o->fuse) || under_any(d, &o->natives)) {
        if (write)
            session_allow(r, d);
        free(d);
        return 0;
    }
    if (access(d, W_OK) != 0) {
        snprintf(err, n, "%s: %s", d, strerror(errno));
        free(d);
        return -1;
    }
    for (int t = 0; !__atomic_load_n(&s->started, __ATOMIC_ACQUIRE); t++) {
        if (t >= 500) {
            snprintf(err, n, "the session's server is not up");
            free(d);
            return -1;
        }
        poll(NULL, 0, 10);
    }
    int i = s->ngates;           /* only this thread adds gates */
    if (i >= s->capgates) {
        snprintf(err, n, "%s: the session has no room for more gates", d);
        free(d);
        return -1;
    }
    int fds[MAX_READERS];
    int k = gate_mount(r->pid, d, o->fuse_threads, fds, err, n);
    if (k < 1) {
        free(d);
        return -1;
    }
    sv_pushn(&o->fuse, d);
    gate *g = &s->gates[i];
    gate_init(g, s, fds[0], d);
    if (k > 1) {
        g->spare = xmalloc((size_t)(k - 1) * sizeof(int));
        memcpy(g->spare, fds + 1, (size_t)(k - 1) * sizeof(int));
        g->nspare = k - 1;
    }
    start_gate(s, g);
    __atomic_store_n(&s->ngates, i + 1, __ATOMIC_RELEASE);
    gate_touch(r->pid, d);
    if (!__atomic_load_n(&s->exec_fallback, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&SUP.lock);
        sv_pushn(&SUP.fuse_exec, xasprintf("%s/", d));
        pthread_mutex_unlock(&SUP.lock);
    }
    if (write)
        session_allow(r, d);
    if (!o->quiet)
        flog("session: gated %s", d);
    return 0;
}

