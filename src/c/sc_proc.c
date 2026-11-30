/* Process and socket syscall handlers of the seccomp rung: signals,
 * priorities and other calls naming another process are kept to the
 * sandbox's own process tree, and sockets are checked where they lead.
 * A port of the corresponding part of seccomp.py. */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysmacros.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include "sc.h"
#include "util.h"

/* ---- warn once per (syscall, what) ---- */

static strvec warned;
static pthread_mutex_t warned_lock = PTHREAD_MUTEX_INITIALIZER;

static int first_time(int nr, const char *what)
{
    char *key = xasprintf("%d %s", nr, what);
    pthread_mutex_lock(&warned_lock);
    int fresh = !sv_has(&warned, key);
    if (fresh)
        sv_push(&warned, key);
    pthread_mutex_unlock(&warned_lock);
    free(key);
    return fresh;
}

/* ---- the process table ---- */

typedef struct {
    pid_t pid, ppid, pgrp;
} proc_ent;

typedef struct {
    proc_ent *v;
    size_t n, cap;
} proc_tab;

static void procs(proc_tab *t)
{
    t->v = NULL;
    t->n = t->cap = 0;
    DIR *d = opendir("/proc");
    if (!d)
        return;
    struct dirent *e;
    char path[300], buf[1024], *f[4];
    while ((e = readdir(d))) {
        if (!isdigit((unsigned char)e->d_name[0]))
            continue;
        snprintf(path, sizeof(path), "/proc/%s/stat", e->d_name);
        if (sc_stat_fields(path, f, 3, buf, sizeof(buf)) < 3)
            continue;
        if (t->n == t->cap) {
            t->cap = t->cap ? t->cap * 2 : 256;
            t->v = xrealloc(t->v, t->cap * sizeof(*t->v));
        }
        t->v[t->n].pid = atoi(e->d_name);
        t->v[t->n].ppid = atoi(f[1]);
        t->v[t->n].pgrp = atoi(f[2]);
        t->n++;
    }
    closedir(d);
}

/* Mark the processes of the sandbox: the child and everything below it,
 * plus other children of the supervisor (orphans it reaped as
 * subreaper), never the supervisor itself. */
static void tree(proc_tab *t, char *mine)
{
    size_t top = 0;
    pid_t *todo = xmalloc((t->n + 2) * sizeof(pid_t) * 2);
    memset(mine, 0, t->n);
    todo[top++] = SUP.root;
    for (size_t i = 0; i < t->n; i++)
        if (t->v[i].ppid == SUP.pid)
            todo[top++] = t->v[i].pid;
    while (top) {
        pid_t p = todo[--top];
        if (p == SUP.pid)
            continue;
        for (size_t i = 0; i < t->n; i++) {
            if (t->v[i].pid == p && !mine[i]) {
                mine[i] = 1;
                for (size_t j = 0; j < t->n; j++)
                    if (t->v[j].ppid == p && !mine[j] &&
                        top < 2 * (t->n + 2))
                        todo[top++] = t->v[j].pid;
            }
        }
    }
    free(todo);
}

static int pgrp_of(pid_t tid)
{
    char path[64], buf[1024], *f[4];
    snprintf(path, sizeof(path), "/proc/%d/stat", tid);
    if (sc_stat_fields(path, f, 3, buf, sizeof(buf)) < 3)
        return -1;
    return atoi(f[2]);
}

static int tgid_of(pid_t tid)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", tid);
    FILE *fp = fopen(path, "re");
    if (!fp)
        return -1;
    char line[256];
    int r = -1;
    while (fgets(line, sizeof(line), fp))
        if (!strncmp(line, "Tgid:", 5)) {
            r = atoi(line + 5);
            break;
        }
    fclose(fp);
    return r;
}

static int pid_exists(pid_t pid)
{
    char path[64];
    struct stat st;
    snprintf(path, sizeof(path), "/proc/%d", pid);
    return stat(path, &st) == 0;
}

static int reach(pid_t pid)
{
    if (pid > 0 && sc_in_tree(pid))
        return 0;
    return pid_exists(pid) ? EPERM : ESRCH;
}

/* 0 if every member of group g is ours, EPERM if some are not, ESRCH if
 * the group is empty; own (if given) receives our members. */
static int group_reach(pid_t g, pid_t **own, size_t *nown)
{
    proc_tab t;
    procs(&t);
    char *mine = xcalloc(t.n + 1, 1);
    tree(&t, mine);
    size_t members = 0, n = 0;
    pid_t *v = xmalloc((t.n + 1) * sizeof(pid_t));
    for (size_t i = 0; i < t.n; i++)
        if (t.v[i].pgrp == g) {
            members++;
            if (mine[i])
                v[n++] = t.v[i].pid;
        }
    free(mine);
    free(t.v);
    if (own) {
        *own = v;
        *nown = n;
    } else
        free(v);
    if (!members)
        return ESRCH;
    return n == members ? 0 : EPERM;
}

static void comm(pid_t pid, char out[64])
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read(fd, out, 63);
    if (fd >= 0)
        close(fd);
    if (n <= 0) {
        strcpy(out, "?");
        return;
    }
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == ' '))
        n--;
    out[n] = 0;
    for (ssize_t i = 0; i < n; i++)
        if ((unsigned char)out[i] >= 0x80)
            out[i] = '?';
}

static int refuse_proc(sc_req *rq, const char *what, int e)
{
    if (e == EPERM) {
        __atomic_fetch_add(&SUP.ndenied, 1, __ATOMIC_RELAXED);
        if (first_time(rq->nr, what)) {
            const char *nm = sc_sysname(rq->nr);
            char num[16];
            snprintf(num, sizeof(num), "%d", rq->nr);
            fbx_warn("refused %s on %s: it is outside the sandbox",
                     nm ? nm : num, what);
        }
    }
    return sc_fail(rq, e, e == EPERM ? OC_DENY : OC_ERR);
}

static int refuse_pid(sc_req *rq, pid_t pid, int e)
{
    char c[64], what[128];
    comm(pid, c);
    snprintf(what, sizeof(what), "pid %d (%s)", pid, c);
    return refuse_proc(rq, what, e);
}

/* ---- calls naming processes ---- */

/* Each listed argument is a pid that must be ours; 0 in the first one
 * means the caller itself. */
static int pids(sc_req *rq, int i0, int i1)
{
    int idx[2] = {i0, i1};
    for (int k = 0; k < 2; k++) {
        int i = idx[k];
        if (i < 0)
            continue;
        pid_t pid = s32(rq->a[i]);
        if (pid < 0 || (pid == 0 && k == 0))
            continue;
        int e = reach(pid);
        if (e)
            return refuse_pid(rq, pid, e);
    }
    return sc_cont(rq);
}

static int h_pids0(sc_req *rq) { return pids(rq, 0, -1); }
static int h_pids01(sc_req *rq) { return pids(rq, 0, 1); }

static int h_kill(sc_req *rq)
{
    pid_t pid = s32(rq->a[0]);
    int sig = s32(rq->a[1]);
    if (pid > 0) {
        int e = reach(pid);
        if (e)
            return refuse_pid(rq, pid, e);
        return sc_cont(rq);
    }
    char what[64];
    pid_t *who = NULL;
    size_t nwho = 0;
    if (pid == -1) {
        pid_t me = tgid_of(rq->tid);
        proc_tab t;
        procs(&t);
        char *mine = xcalloc(t.n + 1, 1);
        tree(&t, mine);
        who = xmalloc((t.n + 1) * sizeof(pid_t));
        for (size_t i = 0; i < t.n; i++)
            if (mine[i] && t.v[i].pid != me)
                who[nwho++] = t.v[i].pid;
        free(mine);
        free(t.v);
        strcpy(what, "every process");
    } else {
        pid_t g = pid ? -pid : pgrp_of(rq->tid);
        if (g < 0)
            return sc_err(rq, ESRCH);
        int e = group_reach(g, &who, &nwho);
        if (!e) {
            free(who);
            return sc_cont(rq);
        }
        snprintf(what, sizeof(what), "process group %d", g);
        if (!nwho) {
            free(who);
            return refuse_proc(rq, what, e);
        }
    }
    if (first_time(rq->nr, what))
        fbx_warn("kill %s: only the sandbox's own processes signalled",
                 what);
    if (sc_valid(rq) < 0) {
        free(who);
        return -1;
    }
    int sent = 0, err = ESRCH;
    for (size_t i = 0; i < nwho; i++) {
        if (kill(who[i], sig) == 0)
            sent++;
        else
            err = errno;
    }
    free(who);
    return sent ? sc_ok(rq, 0) : sc_fail(rq, err, OC_ERR);
}

static int prio(sc_req *rq, int proc, int pgrp, int user)
{
    int which = s32(rq->a[0]);
    pid_t who = s32(rq->a[1]);
    char what[128];
    int e;
    if (which == proc) {
        if (who == 0)
            return sc_cont(rq);
        e = reach(who);
        if (e)
            return refuse_pid(rq, who, e);
        return sc_cont(rq);
    } else if (which == pgrp) {
        pid_t g = who ? who : pgrp_of(rq->tid);
        e = group_reach(g, NULL, NULL);
        snprintf(what, sizeof(what), "process group %d", g);
    } else if (which == user) {
        e = EPERM;
        snprintf(what, sizeof(what), "every process of uid %d",
                 who ? who : (int)getuid());
    } else
        return sc_cont(rq);
    return e ? refuse_proc(rq, what, e) : sc_cont(rq);
}

static int h_setpriority(sc_req *rq) { return prio(rq, 0, 1, 2); }
static int h_ioprio_set(sc_req *rq) { return prio(rq, 1, 2, 3); }

static int h_perf(sc_req *rq)
{
    pid_t pid = s32(rq->a[1]);
    uint64_t flags = rq->a[4];
    if ((flags & (1u << 2)) || pid == -1) /* PERF_FLAG_PID_CGROUP */
        return refuse_proc(rq, "a cgroup or every process on a CPU", EPERM);
    if (pid <= 0)
        return sc_cont(rq);
    int e = reach(pid);
    return e ? refuse_pid(rq, pid, e) : sc_cont(rq);
}

/* The pid a pidfd (or an fd of a /proc/<pid> directory) refers to; 0 if
 * it cannot tell. */
static pid_t pidfd_target(int fd, int *known)
{
    char path[64], line[256];
    *known = 0;
    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
    FILE *fp = fopen(path, "re");
    if (fp) {
        while (fgets(line, sizeof(line), fp))
            if (!strncmp(line, "Pid:", 4)) {
                fclose(fp);
                *known = 1;
                return atoi(line + 4);
            }
        fclose(fp);
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_dev == SUP.proc_dev &&
        S_ISDIR(st.st_mode)) {
        char t[PATH_MAX];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(path, t, sizeof(t) - 1);
        if (n > 6) {
            t[n] = 0;
            if (!strncmp(t, "/proc/", 6)) {
                char *end;
                long v = strtol(t + 6, &end, 10);
                if (!*end && isdigit((unsigned char)t[6])) {
                    *known = 1;
                    return (pid_t)v;
                }
            }
        }
    }
    return 0;
}

static int h_pidfd_signal(sc_req *rq)
{
    int pfd = s32(rq->a[0]), sig = s32(rq->a[1]);
    uint64_t info = rq->a[2];
    unsigned flags = (unsigned)rq->a[3];
    int tg = tgid_of(rq->tid);
    if (tg < 0)
        return sc_err(rq, ESRCH);
    int p = (int)syscall(SYS_pidfd_open, tg, 0);
    if (p < 0)
        return sc_oserr(rq);
    int fd = (int)syscall(SYS_pidfd_getfd, p, pfd, 0);
    int e = errno;
    close(p);
    if (fd < 0)
        return sc_err(rq, e);
    sc_keep(rq, fd);
    int known;
    pid_t pid = pidfd_target(fd, &known);
    if (known) {
        if (pid <= 0)
            return sc_fail(rq, ESRCH, OC_ERR);
        e = reach(pid);
        if (e)
            return refuse_pid(rq, pid, e);
    }
    char buf[128];
    if (info && sc_mem(rq, info, buf, sizeof(buf)) < 0)
        return -1;
    if (sc_valid(rq) < 0)
        return -1;
    if (syscall(SYS_pidfd_send_signal, fd, sig, info ? buf : NULL, flags) < 0)
        return sc_fail(rq, errno, OC_ERR);
    return sc_ok(rq, 0);
}

/* ---- sockets ---- */

#define SUN_MAX 110
#ifndef SO_DOMAIN
#define SO_DOMAIN 39
#endif
#define NL_SOCK_DIAG 4
#define DIAG_BY_FAMILY 20
#define DIAG_SHOW_VFS 0x2
#define DIAG_VFS 1

typedef struct {
    unsigned char b[SUN_MAX + 32];
    size_t n;
} rawaddr;

static int sock_copy(sc_req *rq, int fd)
{
    int tg = tgid_of(rq->tid);
    if (tg < 0)
        return sc_err(rq, ESRCH);
    int p = (int)syscall(SYS_pidfd_open, tg, 0);
    if (p < 0)
        return sc_oserr(rq);
    int s = (int)syscall(SYS_pidfd_getfd, p, fd, 0);
    int e = errno;
    close(p);
    if (s < 0)
        return sc_err(rq, e);
    return sc_keep(rq, s);
}

static int sock_domain(sc_req *rq, int s)
{
    int v = 0;
    socklen_t n = sizeof(v);
    if (getsockopt(s, SOL_SOCKET, SO_DOMAIN, &v, &n) != 0)
        return sc_oserr(rq);
    return v;
}

static int sock_addr(sc_req *rq, uint64_t addr, uint64_t alen, rawaddr *r)
{
    size_t n = (size_t)(alen & 0xffffffff);
    if (n > 128)
        return sc_err(rq, EINVAL);
    r->n = n;
    if (n && sc_mem(rq, addr, r->b, n) < 0)
        return -1;
    return 0;
}

static unsigned short fam(const rawaddr *r)
{
    unsigned short f;
    memcpy(&f, r->b, 2);
    return f;
}

static int sock_name(int s, unsigned char *out, size_t *len)
{
    unsigned char buf[128];
    socklen_t n = sizeof(buf);
    if (getsockname(s, (struct sockaddr *)buf, &n) != 0 || n <= 2) {
        *len = 0;
        return 0;
    }
    if (n > 128)
        n = 128;
    *len = n - 2;
    memcpy(out, buf + 2, *len);
    return 0;
}

/* The (dev, ino) of the file a unix socket is bound to, via sock_diag. */
static int sock_file(int s, dev_t *dev, ino_t *ino)
{
    struct stat st;
    if (fstat(s, &st) < 0)
        return -1;
    struct {
        uint32_t len;
        uint16_t type, flags;
        uint32_t seq, pid;
        uint8_t family, protocol;
        uint16_t pad;
        uint32_t states, ino, show, cookie[2];
    } __attribute__((packed)) req = {
        sizeof(req), DIAG_BY_FAMILY, 1, 1, 0,
        AF_UNIX, 0, 0, 0xffffffff, (uint32_t)st.st_ino, DIAG_SHOW_VFS,
        {0xffffffff, 0xffffffff}};
    int n = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NL_SOCK_DIAG);
    if (n < 0)
        return -1;
    unsigned char data[8192];
    ssize_t got = -1;
    if (send(n, &req, sizeof(req), 0) == (ssize_t)sizeof(req))
        got = recv(n, data, sizeof(data), 0);
    close(n);
    if (got < 18)
        return -1;
    uint32_t ln;
    uint16_t typ;
    memcpy(&ln, data, 4);
    memcpy(&typ, data + 4, 2);
    size_t end = ln < (size_t)got ? ln : (size_t)got, off = 32;
    while (typ == DIAG_BY_FAMILY && off + 12 <= end) {
        uint16_t alen, atyp;
        memcpy(&alen, data + off, 2);
        memcpy(&atyp, data + off + 2, 2);
        if (alen < 4)
            break;
        if (atyp == DIAG_VFS) {
            uint32_t i, d;
            memcpy(&i, data + off + 4, 4);
            memcpy(&d, data + off + 8, 4);
            *dev = makedev(d >> 20, d & 0xfffff);
            *ino = i;
            return 0;
        }
        off += (alen + 3u) & ~3u;
    }
    return -1;
}

static void hexname(const unsigned char *s, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = hx[s[i] >> 4];
        out[2 * i + 1] = hx[s[i] & 15];
    }
    out[2 * n] = 0;
}

static void note_bound(int s, int atfd, const char *leaf)
{
    unsigned char name[128];
    size_t n;
    sock_name(s, name, &n);
    if (n && name[0] == 0) {
        struct stat st;
        char hx[260];
        if (fstat(s, &st) < 0)
            return;
        hexname(name, n, hx);
        char *e = xasprintf("%lu %s", (unsigned long)st.st_ino, hx);
        pthread_mutex_lock(&SUP.lock);
        sv_push(&SUP.abstract, e);
        pthread_mutex_unlock(&SUP.lock);
        free(e);
    } else if (n) {
        dev_t dev;
        ino_t ino;
        if (sock_file(s, &dev, &ino) < 0) {
            if (first_time(-1, "sock_diag"))
                fbx_warn("cannot tell which file a socket was bound to "
                         "(no sock_diag): the command cannot connect to "
                         "its own path sockets");
            return;
        }
        struct stat st;
        if (leaf && fstatat(atfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(st.st_mode) && (st.st_ino & 0xffffffff) == ino)
            dev = st.st_dev;
        dis_add(&SUP.bound, dev, ino);
    }
}

/* Is the abstract name (with its leading NUL) still held by the socket
 * of inode ino, the one the sandbox bound? */
static int abstract_held(const unsigned char *name, size_t n, unsigned long ino)
{
    char want[260];
    want[0] = '@';
    for (size_t i = 1; i < n; i++)
        want[i] = name[i] ? (char)name[i] : '@';
    want[n] = 0;
    FILE *fp = fopen("/proc/net/unix", "re");
    if (!fp)
        return 0;
    char line[512];
    int held = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *f[8], *save = NULL, *t = line;
        int k = 0;
        for (; k < 7; k++) {
            f[k] = strtok_r(t, " \n", &save);
            t = NULL;
            if (!f[k])
                break;
        }
        if (k < 7 || strtoul(f[6], NULL, 10) != ino)
            continue;
        char *rest = save;
        while (rest && *rest == ' ')
            rest++;
        if (!rest)
            break;
        rest[strcspn(rest, "\n")] = 0;
        held = !strcmp(rest, want);
        break;
    }
    fclose(fp);
    return held;
}

static unsigned long abstract_ino(const unsigned char *name, size_t n)
{
    char hx[260];
    hexname(name, n, hx);
    unsigned long ino = 0;
    pthread_mutex_lock(&SUP.lock);
    for (size_t i = 0; i < SUP.abstract.n; i++) {
        char *sp = strchr(SUP.abstract.v[i], ' ');
        if (sp && !strcmp(sp + 1, hx))
            ino = strtoul(SUP.abstract.v[i], NULL, 10);
    }
    pthread_mutex_unlock(&SUP.lock);
    return ino;
}

static int sock_gate(sc_req *rq, const char *key, const char *what)
{
    if (sc_gate(rq, K_CONNECT, key, 0) == 1)
        return 0;
    if (first_time(rq->nr, key)) {
        const char *nm = sc_sysname(rq->nr);
        fbx_warn("refused %s to %s: a server outside the sandbox",
                 nm ? nm : "?", what);
    }
    return sc_deny(rq, EACCES);
}

static int reachable(const struct stat *st)
{
    if (dis_has(&SUP.bound, st->st_dev, st->st_ino & 0xffffffff))
        return 1;
    return st->st_uid != SUP.uid && (st->st_mode & S_IWOTH);
}

/* Check a unix destination; a path one is rewritten to the pinned socket
 * file so the call cannot be redirected after the check. */
static int unix_dest(sc_req *rq, rawaddr *r)
{
    if (r->n <= 2 || fam(r) != AF_UNIX)
        return 0;
    if (r->n > SUN_MAX)
        return sc_err(rq, EINVAL);
    const unsigned char *name = r->b + 2;
    size_t n = r->n - 2;
    char key[260], what[PATH_MAX + 16];
    if (name[0] == 0) {
        unsigned long ino = abstract_ino(name, n);
        if (ino && abstract_held(name, n, ino))
            return 0;
        key[0] = '@';
        for (size_t i = 1; i < n; i++)
            key[i] = name[i] ? (char)name[i] : '@';
        key[n] = 0;
        snprintf(what, sizeof(what), "abstract socket %s", key);
        return sock_gate(rq, key, what);
    }
    char raw[PATH_MAX], p[PATH_MAX], real[PATH_MAX];
    memcpy(raw, name, n);
    raw[n] = 0;
    sc_rewrite(raw, rq->tid, p);
    int base = sc_base(rq, AT_FDCWD, p);
    if (base < 0)
        return -1;
    int o = sc_resolve(rq, p, O_PATH, base);
    if (o < 0)
        return -1;
    struct stat st;
    if (fstat(o, &st) < 0)
        return sc_oserr(rq);
    if (S_ISSOCK(st.st_mode) && !reachable(&st)) {
        if (sc_realpath(rq, o, real) < 0)
            return -1;
        snprintf(what, sizeof(what), "socket %s", real);
        if (sock_gate(rq, real, what) < 0)
            return -1;
    }
    unsigned short f = AF_UNIX;
    memcpy(r->b, &f, 2);
    int k = snprintf((char *)r->b + 2, sizeof(r->b) - 2, "/proc/self/fd/%d", o);
    r->n = 2 + (size_t)k + 1;
    return 0;
}

static int h_connect(sc_req *rq)
{
    rawaddr r;
    int s = sock_copy(rq, s32(rq->a[0]));
    if (s < 0 || sock_addr(rq, rq->a[1], rq->a[2], &r) < 0)
        return -1;
    int d = sock_domain(rq, s);
    if (d < 0)
        return -1;
    if (d == AF_UNIX && unix_dest(rq, &r) < 0)
        return -1;
    if (sc_valid(rq) < 0)
        return -1;
    int wait = !(fcntl(s, F_GETFL) & O_NONBLOCK);
    if (wait)
        sc_park();
    int e = connect(s, r.n ? (struct sockaddr *)r.b : NULL,
                    (socklen_t)r.n) < 0 ? errno : 0;
    if (wait)
        sc_unpark();
    return e ? sc_fail(rq, e, OC_ERR) : sc_ok(rq, 0);
}

static int h_bind(sc_req *rq)
{
    rawaddr r;
    int s = sock_copy(rq, s32(rq->a[0]));
    if (s < 0 || sock_addr(rq, rq->a[1], rq->a[2], &r) < 0)
        return -1;
    int d = sock_domain(rq, s);
    if (d < 0)
        return -1;
    int unixs = d == AF_UNIX, atfd = -1, e;
    char leaf[PATH_MAX];
    if (unixs && r.n > 2 && r.b[2] != 0 && fam(&r) == AF_UNIX) {
        if (r.n > SUN_MAX)
            return sc_err(rq, EINVAL);
        char raw[PATH_MAX], p[PATH_MAX], t[PATH_MAX];
        memcpy(raw, r.b + 2, r.n - 2);
        raw[r.n - 2] = 0;
        sc_rewrite(raw, rq->tid, p);
        int base = sc_base(rq, AT_FDCWD, p);
        if (base < 0)
            return -1;
        int pfd = sc_parent(rq, base, p, leaf);
        if (pfd < 0)
            return -1;
        struct stat st;
        if (fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0)
            return sc_err(rq, EADDRINUSE);
        if (sc_entry(rq, pfd, leaf, t) < 0 || sc_check(rq, t) < 0)
            return -1;
        int um = sc_umask(rq);
        if (um < 0 || sc_valid(rq) < 0)
            return -1;
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        if (strlen(leaf) >= sizeof(sun.sun_path))
            return sc_err(rq, ENAMETOOLONG);
        strcpy(sun.sun_path, leaf);
        int old = sc_in_dir(rq, pfd, um);
        if (old < 0)
            return -1;
        e = bind(s, (struct sockaddr *)&sun,
                 (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                             strlen(leaf) + 1)) < 0 ? errno : 0;
        sc_out_dir(rq, old);
        atfd = pfd;
    } else {
        if (sc_valid(rq) < 0)
            return -1;
        e = bind(s, r.n ? (struct sockaddr *)r.b : NULL, (socklen_t)r.n) < 0
                ? errno : 0;
    }
    if (e)
        return sc_fail(rq, e, OC_ERR);
    if (unixs)
        note_bound(s, atfd, atfd >= 0 ? leaf : NULL);
    return sc_ok(rq, 0);
}

static int unix_check(sc_req *rq, rawaddr *raws, int n)
{
    int s = sock_copy(rq, s32(rq->a[0]));
    if (s < 0)
        return -1;
    int d = sock_domain(rq, s);
    if (d < 0)
        return -1;
    if (d == AF_UNIX)
        for (int i = 0; i < n; i++)
            if (unix_dest(rq, &raws[i]) < 0)
                return -1;
    return sc_cont_valid(rq);
}

static int h_sendto(sc_req *rq)
{
    rawaddr r;
    if (sock_addr(rq, rq->a[4], rq->a[5], &r) < 0)
        return -1;
    return unix_check(rq, &r, 1);
}

static int h_sendmsg(sc_req *rq)
{
    unsigned char m[12];
    uint64_t name;
    uint32_t nlen;
    if (sc_mem(rq, rq->a[1], m, 12) < 0)
        return -1;
    memcpy(&name, m, 8);
    memcpy(&nlen, m + 8, 4);
    if (!name || !nlen)
        return sc_cont(rq);
    rawaddr r;
    if (sock_addr(rq, name, nlen, &r) < 0)
        return -1;
    return unix_check(rq, &r, 1);
}

static int h_sendmmsg(sc_req *rq)
{
    unsigned vlen = (unsigned)rq->a[2];
    if (vlen > 1024)
        vlen = 1024;
    rawaddr *raws = xmalloc((vlen + 1) * sizeof(rawaddr));
    int n = 0, r = -1;
    for (unsigned i = 0; i < vlen; i++) {
        unsigned char m[12];
        uint64_t name;
        uint32_t nlen;
        if (sc_mem(rq, rq->a[1] + 64 * (uint64_t)i, m, 12) < 0)
            goto out;
        memcpy(&name, m, 8);
        memcpy(&nlen, m + 8, 4);
        if (name && nlen && sock_addr(rq, name, nlen, &raws[n++]) < 0)
            goto out;
    }
    r = n ? unix_check(rq, raws, n) : sc_cont(rq);
out:
    free(raws);
    return r;
}

static void reg(const char *name, sc_handler h)
{
    sc_handlers[sc_sysnr(name)] = h;
}

void sc_register_proc(void)
{
    reg("kill", h_kill);
    reg("tkill", h_pids0);
    reg("tgkill", h_pids01);
    reg("rt_sigqueueinfo", h_pids0);
    reg("rt_tgsigqueueinfo", h_pids01);
    reg("pidfd_send_signal", h_pidfd_signal);
    reg("setpriority", h_setpriority);
    reg("ioprio_set", h_ioprio_set);
    reg("process_vm_readv", h_pids0);
    reg("kcmp", h_pids01);
    reg("perf_event_open", h_perf);
    for (int i = 0; SC_PROC_SELF0[i]; i++)
        reg(SC_PROC_SELF0[i], h_pids0);
    reg("connect", h_connect);
    reg("bind", h_bind);
    reg("sendto", h_sendto);
    reg("sendmsg", h_sendmsg);
    reg("sendmmsg", h_sendmmsg);
}
