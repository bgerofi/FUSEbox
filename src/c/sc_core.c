/* sc_core.c - replies, the descriptor guard, tracee memory, path pinning
 * and the policy gate of the seccomp rung. Mirrors seccomp.py's Request
 * and Supervisor helpers; a helper that fails returns -1 with the error
 * kind left in the request (the Python version raises instead). */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <unistd.h>

#include "sc.h"

#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#define PIPEFS_MAGIC_ 0x50495045
#define TIOCGDEV_ 0x80045432u
#define MAXSYMLINKS 40
#define PAGE 4096u

sc_sup SUP;
sc_handler sc_handlers[SC_NSYS];
const char *const sc_oc_name[OC_N] = {"cont", "emul", "err", "deny", "gone",
                                      "bug", "fifo", "fallback"};

/* ---- (dev, ino) set ---- */

static size_t dis_slot(const diset *s, dev_t dev, ino_t ino)
{
    uint64_t h = ((uint64_t)dev * 0x9E3779B97F4A7C15ull) ^ (uint64_t)ino;
    h ^= h >> 29;
    h *= 0xBF58476D1CE4E5B9ull;
    return (size_t)(h ^ (h >> 32)) & (s->cap - 1);
}

void dis_init(diset *s)
{
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->lock, NULL);
}

static void dis_put(diset *s, uint64_t dev, uint64_t ino)
{
    size_t i = dis_slot(s, dev, ino);
    while (s->u[i]) {
        if (s->k[2 * i] == dev && s->k[2 * i + 1] == ino)
            return;
        i = (i + 1) & (s->cap - 1);
    }
    s->u[i] = 1;
    s->k[2 * i] = dev;
    s->k[2 * i + 1] = ino;
    s->n++;
}

void dis_add(diset *s, dev_t dev, ino_t ino)
{
    pthread_mutex_lock(&s->lock);
    if (2 * (s->n + 1) > s->cap) {
        diset old = *s;
        s->cap = old.cap ? 2 * old.cap : 64;
        s->k = xcalloc(2 * s->cap, sizeof(*s->k));
        s->u = xcalloc(s->cap, 1);
        s->n = 0;
        for (size_t i = 0; i < old.cap; i++)
            if (old.u[i])
                dis_put(s, old.k[2 * i], old.k[2 * i + 1]);
        free(old.k);
        free(old.u);
    }
    dis_put(s, dev, ino);
    pthread_mutex_unlock(&s->lock);
}

int dis_has(diset *s, dev_t dev, ino_t ino)
{
    int r = 0;
    pthread_mutex_lock(&s->lock);
    if (s->cap) {
        size_t i = dis_slot(s, dev, ino);
        while (s->u[i]) {
            if (s->k[2 * i] == dev && s->k[2 * i + 1] == ino) {
                r = 1;
                break;
            }
            i = (i + 1) & (s->cap - 1);
        }
    }
    pthread_mutex_unlock(&s->lock);
    return r;
}

/* ---- errors and replies ---- */

int sc_err(sc_req *rq, int e)
{
    rq->ek = EK_ERR;
    rq->eno = e ? e : EIO;
    return -1;
}

int sc_deny(sc_req *rq, int e)
{
    rq->ek = EK_DENY;
    rq->eno = e ? e : EACCES;
    return -1;
}

int sc_gone(sc_req *rq)
{
    rq->ek = EK_GONE;
    rq->eno = 0;
    return -1;
}

int sc_oserr(sc_req *rq) { return sc_err(rq, errno); }

int sc_send(sc_req *rq, int64_t val, int err, uint32_t flags)
{
    struct seccomp_notif_resp r;
    memset(&r, 0, sizeof(r));
    r.id = rq->id;
    r.val = val;
    r.error = err;
    r.flags = flags;
    return ioctl(SUP.lfd, SECCOMP_IOCTL_NOTIF_SEND, &r) == 0;
}

int sc_cont(sc_req *rq)
{
    return sc_send(rq, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE) ? OC_CONT
                                                               : OC_GONE;
}

int sc_valid(sc_req *rq)
{
    uint64_t id = rq->id;
    if (ioctl(SUP.lfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) != 0)
        return sc_gone(rq);
    return 0;
}

int sc_cont_valid(sc_req *rq)
{
    if (sc_valid(rq) < 0)
        return -1;
    return sc_cont(rq);
}

int sc_ok(sc_req *rq, int64_t val)
{
    return sc_send(rq, val, 0, 0) ? OC_EMUL : OC_GONE;
}

int sc_fail(sc_req *rq, int code, int oc)
{
    return sc_send(rq, 0, -code, 0) ? oc : OC_GONE;
}

int sc_refuse(const char *what)
{
    fbx_warn("refused %s: it is outside the sandbox", what);
    return EACCES;
}

/* ---- the descriptor guard ---- */

static void tty_add(dev_t d)
{
    pthread_mutex_lock(&SUP.lock);
    int seen = 0;
    for (int i = 0; i < SUP.nttys; i++)
        seen |= SUP.ttys[i] == d;
    if (!seen && SUP.nttys < (int)(sizeof(SUP.ttys) / sizeof(SUP.ttys[0])))
        SUP.ttys[SUP.nttys++] = d;
    pthread_mutex_unlock(&SUP.lock);
}

static int tty_has(dev_t d)
{
    int r = 0;
    pthread_mutex_lock(&SUP.lock);
    for (int i = 0; i < SUP.nttys; i++)
        r |= SUP.ttys[i] == d;
    pthread_mutex_unlock(&SUP.lock);
    return r;
}

static int holds(sc_req *rq, const struct stat *st)
{
    char d[64];
    snprintf(d, sizeof(d), "/proc/%d/fd", rq->tid);
    DIR *dir = opendir(d);
    if (!dir)
        return 0;
    int r = 0;
    struct dirent *e;
    while (!r && (e = readdir(dir))) {
        struct stat s;
        if (e->d_name[0] == '.')
            continue;
        if (fstatat(dirfd(dir), e->d_name, &s, 0) == 0 &&
            s.st_ino == st->st_ino && s.st_dev == st->st_dev)
            r = 1;
    }
    closedir(dir);
    return r;
}

static int in_list(const char *s, const char *const *l)
{
    for (; *l; l++)
        if (!strcmp(s, *l))
            return 1;
    return 0;
}

static const char *const PROC_PUBLIC[] = {"stat", "status", "cmdline",
                                          "comm", "statm", "cgroup", NULL};
static const char *const PROC_PRIVATE_DIRS[] = {"fd", "fdinfo", "map_files",
                                                NULL};

static int guard_proc(int fd, mode_t m)
{
    char lp[64], link[PATH_MAX];
    snprintf(lp, sizeof(lp), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(lp, link, sizeof(link) - 1);
    if (n < 0)
        return EACCES;
    link[n] = 0;
    if (strncmp(link, "/proc/", 6))
        return 0;
    const char *p = link + 6;
    size_t k = strcspn(p, "/");
    if (!k)
        return 0;
    for (size_t i = 0; i < k; i++)
        if (!isdigit((unsigned char)p[i]))
            return 0;
    if (sc_in_tree((pid_t)atol(p)))
        return 0;
    const char *leaf = strrchr(link, '/') + 1;
    if (S_ISDIR(m)) {
        if (!in_list(leaf, PROC_PRIVATE_DIRS))
            return 0;
    } else if (in_list(leaf, PROC_PUBLIC) &&
               (fcntl(fd, F_GETFL) & 3) == O_RDONLY) {
        return 0;
    }
    return sc_refuse(link);
}

/* guard: refuse handing the tracee a descriptor for something outside
 * the sandbox (another terminal, another tree's /proc, an anonymous pipe
 * or unlinked file it does not already hold); returns an errno or 0. */
int sc_guard(sc_req *rq, int fd, int tmp)
{
    struct stat st;
    if (fstat(fd, &st) < 0)
        return EACCES;
    mode_t m = st.st_mode;
    if (S_ISCHR(m)) {
        unsigned int dev = 0;
        if (ioctl(fd, TIOCGDEV_, &dev) < 0)
            return 0;
        if (st.st_rdev == makedev(5, 2)) {
            tty_add(dev);
            return 0;
        }
        if (tty_has(dev))
            return 0;
        char what[64];
        snprintf(what, sizeof(what), "terminal %u:%u", major(dev),
                 minor(dev));
        return sc_refuse(what);
    }
    if (st.st_dev == SUP.proc_dev)
        return guard_proc(fd, m);
    int anon;
    if (S_ISFIFO(m)) {
        struct statfs sf;
        anon = fstatfs(fd, &sf) == 0 && sf.f_type == PIPEFS_MAGIC_;
    } else {
        anon = S_ISREG(m) && st.st_nlink == 0 && !tmp;
    }
    if (anon && !holds(rq, &st))
        return sc_refuse(S_ISFIFO(m) ? "pipe" : "unlinked file");
    return 0;
}

int sc_addfd(sc_req *rq, int fd, int cloexec, int tmp)
{
    int e = SUP.guard ? sc_guard(rq, fd, tmp) : 0;
    int denied = e != 0;
    if (!denied) {
        struct seccomp_notif_addfd a;
        memset(&a, 0, sizeof(a));
        a.id = rq->id;
        a.flags = SECCOMP_ADDFD_FLAG_SEND;
        a.srcfd = (uint32_t)fd;
        a.newfd_flags = cloexec ? O_CLOEXEC : 0;
        if (ioctl(SUP.lfd, SECCOMP_IOCTL_NOTIF_ADDFD, &a) >= 0) {
            close(fd);
            return OC_EMUL;
        }
        e = errno;
        if (e == ENOENT) {
            close(fd);
            return OC_GONE;
        }
    }
    close(fd);
    return sc_fail(rq, e, denied ? OC_DENY : OC_ERR);
}

/* ---- tracee memory ---- */

static ssize_t readsome(sc_req *rq, uint64_t addr, void *buf, size_t n)
{
    struct iovec l = {buf, n}, r = {(void *)(uintptr_t)addr, n};
    ssize_t k = process_vm_readv(rq->tid, &l, 1, &r, 1, 0);
    if (k <= 0)
        return sc_err(rq, EFAULT);
    return k;
}

int sc_mem(sc_req *rq, uint64_t addr, void *buf, size_t n)
{
    if (!addr)
        return sc_err(rq, EFAULT);
    ssize_t k = readsome(rq, addr, buf, n);
    if (k < 0)
        return -1;
    if ((size_t)k != n)
        return sc_err(rq, EFAULT);
    return 0;
}

/* cstr: a NUL-terminated string from the tracee; returns its length. */
int sc_cstr(sc_req *rq, uint64_t addr, char out[PATH_MAX])
{
    if (!addr)
        return sc_err(rq, EFAULT);
    size_t len = 0;
    for (;;) {
        size_t want = PAGE - (addr & (PAGE - 1));
        if (want > PATH_MAX - len)
            want = PATH_MAX - len;
        ssize_t k = readsome(rq, addr, out + len, want);
        if (k < 0)
            return -1;
        char *z = memchr(out + len, 0, (size_t)k);
        if (z)
            return (int)(z - out);
        len += (size_t)k;
        if (len >= PATH_MAX)
            return sc_err(rq, ENAMETOOLONG);
        addr += (uint64_t)k;
    }
}

int sc_umask(sc_req *rq)
{
    char p[64], d[1025];
    snprintf(p, sizeof(p), "/proc/%d/status", rq->tid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return sc_oserr(rq);
    ssize_t n = read(fd, d, sizeof(d) - 1);
    int e = errno;
    close(fd);
    if (n < 0)
        return sc_err(rq, e);
    d[n] = 0;
    char *u = strstr(d, "\nUmask:");
    if (!u)
        return 022;
    return (int)strtol(u + 7, NULL, 8);
}

/* ---- pinned descriptors and path resolution ---- */

int sc_keep(sc_req *rq, int fd)
{
    if (rq->nfds == rq->capfds) {
        int cap = rq->capfds * 2;
        int *v = xmalloc(cap * sizeof(int));
        memcpy(v, rq->fds, rq->nfds * sizeof(int));
        if (rq->fds != rq->fdbuf)
            free(rq->fds);
        rq->fds = v;
        rq->capfds = cap;
    }
    rq->fds[rq->nfds++] = fd;
    return fd;
}

int sc_pinned(sc_req *rq, int dirfd, const char *path, int flags)
{
    int fd = openat(dirfd, path, flags | O_CLOEXEC);
    if (fd < 0)
        return sc_oserr(rq);
    return sc_keep(rq, fd);
}

int sc_realpath(sc_req *rq, int fd, char out[PATH_MAX])
{
    if (fd == SUP.rootfd) {
        strcpy(out, "/");
        return 0;
    }
    char lp[64];
    snprintf(lp, sizeof(lp), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(lp, out, PATH_MAX - 1);
    if (n < 0)
        return sc_oserr(rq);
    out[n] = 0;
    return 0;
}

static int proc_root(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && st.st_dev == SUP.proc_dev &&
           st.st_ino == 1;
}

/* mine: a path the supervisor resolved through its own /proc/self is
 * reopened through the tracee's /proc/<tid>. */
static int sc_mine(sc_req *rq, int o, int flags)
{
    char rp[PATH_MAX], nb[PATH_MAX + 64];
    if (sc_realpath(rq, o, rp) < 0)
        return -1;
    size_t sl = strlen(SUP.selfdir);
    if (strncmp(rp, SUP.selfdir, sl) || (rp[sl] && rp[sl] != '/'))
        return o;
    const char *rest = rp + sl;
    if (!strncmp(rest, "/task/", 6)) {
        const char *s = strchr(rest + 6, '/');
        snprintf(nb, sizeof(nb), "/proc/%d/task/%d%s", rq->tid, rq->tid,
                 s ? s : "");
    } else {
        snprintf(nb, sizeof(nb), "/proc/%d%s", rq->tid, rest);
    }
    return sc_pinned(rq, AT_FDCWD, nb, flags);
}

static int sc_walk(sc_req *rq, int fd, const char *p, int follow, int *hops)
{
    if (p[0] == '/' || fd == AT_FDCWD)
        fd = SUP.rootfd;
    char *copy = xstrdup(p), *save = NULL;
    char **parts = xmalloc((strlen(p) / 2 + 2) * sizeof(char *));
    int np = 0, r = -1;
    for (char *c = strtok_r(copy, "/", &save); c;
         c = strtok_r(NULL, "/", &save))
        if (strcmp(c, "."))
            parts[np++] = c;
    if (!np) {
        r = sc_pinned(rq, fd, ".", O_PATH);
        goto out;
    }
    for (int i = 0; i < np; i++) {
        char cb[32], sub[48];
        const char *c = parts[i];
        int self = !strcmp(c, "self"), ts = !strcmp(c, "thread-self");
        if ((self || ts) && proc_root(fd)) {
            if (ts) {
                snprintf(sub, sizeof(sub), "%d/task", rq->tid);
                if ((fd = sc_pinned(rq, fd, sub, O_PATH)) < 0)
                    goto out;
            }
            snprintf(cb, sizeof(cb), "%d", rq->tid);
            c = cb;
        }
        int n = sc_pinned(rq, fd, c, O_PATH | O_NOFOLLOW);
        if (n < 0)
            goto out;
        struct stat st;
        if (fstat(n, &st) < 0) {
            sc_oserr(rq);
            goto out;
        }
        if (S_ISLNK(st.st_mode) && (follow || i < np - 1)) {
            if (++*hops > MAXSYMLINKS) {
                sc_err(rq, ELOOP);
                goto out;
            }
            if (st.st_dev == SUP.proc_dev && !proc_root(fd)) {
                n = sc_pinned(rq, fd, c, O_PATH);
            } else {
                char lk[PATH_MAX];
                ssize_t k = readlinkat(n, "", lk, sizeof(lk) - 1);
                if (k < 0) {
                    sc_oserr(rq);
                    goto out;
                }
                lk[k] = 0;
                n = sc_walk(rq, fd, lk, 1, hops);
            }
            if (n < 0)
                goto out;
        }
        fd = n;
    }
    r = fd;
out:
    free(parts);
    free(copy);
    return r;
}

int sc_resolve(sc_req *rq, const char *p, int flags, int base)
{
    struct open_how how;
    flags |= O_CLOEXEC;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)flags;
    how.resolve = RESOLVE_NO_MAGICLINKS;
    long fd = syscall(SYS_openat2, base, p, &how, sizeof(how));
    if (fd < 0) {
        int e = errno;
        if (e == ENOSYS) {
            int o = sc_pinned(rq, base, p, flags);
            return o < 0 ? -1 : sc_mine(rq, o, flags);
        }
        if (e != ELOOP)
            return sc_err(rq, e);
        int hops = 0;
        int o = sc_walk(rq, base, p, !(flags & O_NOFOLLOW), &hops);
        if (o < 0)
            return -1;
        if (flags & O_DIRECTORY) {
            struct stat st;
            if (fstat(o, &st) < 0)
                return sc_oserr(rq);
            if (!S_ISDIR(st.st_mode))
                return sc_err(rq, ENOTDIR);
        }
        return o;
    }
    sc_keep(rq, (int)fd);
    return sc_mine(rq, (int)fd, flags);
}

int sc_fd_dir(sc_req *rq, const char *rp)
{
    char a[64], b[96];
    snprintf(a, sizeof(a), "/proc/%d/fd", rq->tid);
    snprintf(b, sizeof(b), "/proc/%d/task/%d/fd", rq->tid, rq->tid);
    return !strcmp(rp, a) || !strcmp(rp, b);
}

int sc_base(sc_req *rq, int dirfd, const char *p)
{
    char link[64];
    if (p[0] == '/')
        return SUP.rootfd;
    if (dirfd == AT_FDCWD)
        snprintf(link, sizeof(link), "/proc/%d/cwd", rq->tid);
    else if (dirfd < 0)
        return sc_err(rq, EBADF);
    else
        snprintf(link, sizeof(link), "/proc/%d/fd/%d", rq->tid, dirfd);
    int fd;
    if (SUP.host_paths) {
        char t[PATH_MAX];
        if (sc_host_path(rq, link, t) < 0)
            return -1;
        const char *r = t;
        while (*r == '/')
            r++;
        fd = sc_pinned(rq, SUP.rootfd, *r ? r : ".", O_PATH | O_DIRECTORY);
    } else
        fd = sc_pinned(rq, AT_FDCWD, link, O_PATH | O_DIRECTORY);
    if (fd < 0 && rq->eno == ENOENT)
        rq->eno = EBADF;
    return fd;
}

/* R1: the target's directories may be on its FUSE view, which only its
 * own user namespace may use; the same path on the host is the same
 * directory (the view passes through), so go there instead.  What is
 * opened is checked afterwards, so a rename in between can only make the
 * call fail or read what the policy allows. */
int sc_host_path(sc_req *rq, const char *link, char out[PATH_MAX])
{
    ssize_t n = readlink(link, out, PATH_MAX - 1);
    if (n < 0)
        return sc_err(rq, errno == ENOENT ? EBADF : errno);
    out[n] = 0;
    if (out[0] != '/')
        return sc_err(rq, ENOTDIR);
    return 0;
}

/* ---- path strings ---- */

void sc_split(const char *p, char *dir, char *name)
{
    size_t n = strlen(p), q = n;
    while (q && p[q - 1] == '/')
        q--;
    if (!q) {
        strcpy(dir, "/");
        strcpy(name, ".");
        return;
    }
    int trail = q < n;
    size_t i = q;
    while (i && p[i - 1] != '/')
        i--;
    if (!i) {
        dir[0] = 0;
    } else if (i == 1) {
        strcpy(dir, "/");
    } else {
        memcpy(dir, p, i - 1);
        dir[i - 1] = 0;
    }
    memcpy(name, p + i, q - i);
    name[q - i] = 0;
    if (trail)
        strcat(name, "/");
}

void sc_join(const char *rp, const char *name, char out[PATH_MAX])
{
    if (!strcmp(name, ".")) {
        snprintf(out, PATH_MAX, "%s", rp);
    } else if (!strcmp(name, "..")) {
        const char *s = strrchr(rp, '/');
        size_t k = s ? (size_t)(s - rp) : 0;
        if (!k)
            strcpy(out, "/");
        else
            snprintf(out, PATH_MAX, "%.*s", (int)k, rp);
    } else if (!strcmp(rp, "/")) {
        snprintf(out, PATH_MAX, "/%s", name);
    } else {
        snprintf(out, PATH_MAX, "%s/%s", rp, name);
    }
}

void sc_rewrite(const char *p, int tid, char out[PATH_MAX])
{
    char rep[64];
    static const char *const pre[] = {"/proc/self", "/proc/thread-self",
                                      "/dev/fd"};
    static const char *const std[] = {"/dev/stdin", "/dev/stdout",
                                      "/dev/stderr"};
    snprintf(out, PATH_MAX, "%s", p);
    if (strncmp(p, "/proc/", 6) && strncmp(p, "/dev/", 5))
        return;
    for (int i = 0; i < 3; i++) {
        size_t l = strlen(pre[i]);
        if (!strncmp(p, pre[i], l) && (!p[l] || p[l] == '/')) {
            if (i == 0)
                snprintf(rep, sizeof(rep), "/proc/%d", tid);
            else if (i == 1)
                snprintf(rep, sizeof(rep), "/proc/%d/task/%d", tid, tid);
            else
                snprintf(rep, sizeof(rep), "/proc/%d/fd", tid);
            snprintf(out, PATH_MAX, "%s%s", rep, p + l);
            return;
        }
    }
    for (int i = 0; i < 3; i++)
        if (!strcmp(p, std[i])) {
            snprintf(out, PATH_MAX, "/proc/%d/fd/%d", tid, i);
            return;
        }
}

int sc_parent(sc_req *rq, int base, const char *p,
              char name[PATH_MAX])
{
    char d[PATH_MAX];
    sc_split(p, d, name);
    if (d[0])
        return sc_resolve(rq, d, O_PATH | O_DIRECTORY, base);
    return base;
}

int sc_at_path(sc_req *rq, int dirfd, const char *p0, char name[PATH_MAX])
{
    char p[PATH_MAX];
    if (!p0[0])
        return sc_err(rq, ENOENT);
    sc_rewrite(p0, rq->tid, p);
    int b = sc_base(rq, dirfd, p);
    if (b < 0)
        return -1;
    return sc_parent(rq, b, p, name);
}

int sc_at(sc_req *rq, int dirfd, uint64_t addr, char name[PATH_MAX])
{
    char p[PATH_MAX];
    if (sc_cstr(rq, addr, p) < 0)
        return -1;
    return sc_at_path(rq, dirfd, p, name);
}

int sc_relink(sc_req *rq, int pfd, const char *link0, char name[PATH_MAX])
{
    char link[PATH_MAX];
    sc_rewrite(link0, rq->tid, link);
    if (!link[0])
        return sc_err(rq, ENOENT);
    return sc_parent(rq, link[0] == '/' ? SUP.rootfd : pfd, link, name);
}

static void strip_slash(const char *in, char out[PATH_MAX])
{
    size_t n = strlen(in);
    while (n && in[n - 1] == '/')
        n--;
    if (!n) {
        strcpy(out, ".");
        return;
    }
    memcpy(out, in, n);
    out[n] = 0;
}

int sc_entry(sc_req *rq, int pfd, const char *name, char out[PATH_MAX])
{
    char rp[PATH_MAX], nm[PATH_MAX];
    if (sc_realpath(rq, pfd, rp) < 0)
        return -1;
    strip_slash(name, nm);
    sc_join(rp, nm, out);
    return 0;
}

/* ---- process tree ---- */

/* stat_fields: the fields of a /proc stat file after "(comm)". */
int sc_stat_fields(const char *path, char **fields, int max, char *buf,
                   size_t bufsz)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, bufsz - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    char *s = strrchr(buf, ')');
    if (!s || !s[1])
        return -1;
    int k = 0;
    char *save = NULL;
    for (char *t = strtok_r(s + 2, " \n", &save); t && k < max;
         t = strtok_r(NULL, " \n", &save))
        fields[k++] = t;
    return k;
}

int sc_in_tree(pid_t pid)
{
    if (pid == SUP.pid)
        return 0;
    for (int i = 0; i < 256; i++) {
        char p[64], buf[1024], *f[4];
        if (pid == SUP.root)
            return 1;
        snprintf(p, sizeof(p), "/proc/%d/stat", (int)pid);
        if (sc_stat_fields(p, f, 4, buf, sizeof(buf)) < 2)
            return 0;
        char *end;
        long pp = strtol(f[1], &end, 10);
        if (*end)
            return 0;
        pid = (pid_t)pp;
        if (pid == SUP.pid)
            return 1;
        if (pid <= 1)
            return 0;
    }
    return 0;
}

int sc_foreign_proc(const char *t)
{
    if (strncmp(t, "/proc/", 6))
        return 0;
    const char *p = t + 6;
    size_t k = strcspn(p, "/");
    if (!k)
        return 0;
    for (size_t i = 0; i < k; i++)
        if (!isdigit((unsigned char)p[i]))
            return 0;
    return !sc_in_tree((pid_t)atol(p));
}

/* ---- checks ---- */

int sc_check(sc_req *rq, const char *t)
{
    if (SUP.guard && sc_foreign_proc(t))
        return sc_deny(rq, sc_refuse(t));
    if (!sc_gate(rq, K_WRITE, t, 0))
        return sc_deny(rq, EACCES);
    return 0;
}

int sc_check_read(sc_req *rq, const char *t)
{
    if (!sc_gate(rq, K_READ, t, 0))
        return sc_deny(rq, EACCES);
    return 0;
}

int sc_check_obj(sc_req *rq, int o)
{
    char t[PATH_MAX];
    if (sc_realpath(rq, o, t) < 0)
        return -1;
    if (t[0] == '/') {
        if (sc_check(rq, t) < 0)
            return -1;
        sc_kernel(rq, t, 0);
    }
    return 0;
}

/* R2 check mode: CONTINUE only what Landlock will allow; an approved
 * write outside its grants is done here instead.  entry: the call makes,
 * removes or renames t itself. */
void sc_kernel(sc_req *rq, const char *t, int entry)
{
    if (SUP.kernel_ok && !SUP.kernel_ok(t, entry))
        rq->native = 0;
}

int sc_entry_op(sc_req *rq, int dirfd, uint64_t addr, int isnew,
                char name[PATH_MAX])
{
    char e[PATH_MAX];
    int pfd = sc_at(rq, dirfd, addr, name);
    if (pfd < 0)
        return -1;
    if (isnew) {
        struct stat st;
        if (fstatat(pfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0)
            return sc_err(rq, EEXIST);
    }
    if (sc_entry(rq, pfd, name, e) < 0 || sc_check(rq, e) < 0)
        return -1;
    sc_kernel(rq, e, 1);
    return pfd;
}

int sc_pin(sc_req *rq, int pfd, const char *name0, int follow)
{
    char name[PATH_MAX], rp[PATH_MAX], lk[PATH_MAX], nn[PATH_MAX];
    size_t l = strlen(name0);
    int trail = l && name0[l - 1] == '/';
    strip_slash(name0, name);
    for (int i = 0; i < MAXSYMLINKS; i++) {
        if (sc_realpath(rq, pfd, rp) < 0)
            return -1;
        if (sc_fd_dir(rq, rp))
            return sc_pinned(rq, pfd, name, O_PATH);
        int o = sc_pinned(rq, pfd, name, O_PATH | O_NOFOLLOW);
        if (o < 0)
            return -1;
        struct stat st;
        if (fstat(o, &st) < 0)
            return sc_oserr(rq);
        if (S_ISLNK(st.st_mode) && (follow || trail)) {
            ssize_t k = readlinkat(o, "", lk, sizeof(lk) - 1);
            if (k < 0)
                return sc_oserr(rq);
            lk[k] = 0;
            if ((pfd = sc_relink(rq, pfd, lk, nn)) < 0)
                return -1;
            l = strlen(nn);
            trail = trail || (l && nn[l - 1] == '/');
            strip_slash(nn, name);
            continue;
        }
        if (trail && !S_ISDIR(st.st_mode))
            return sc_err(rq, ENOTDIR);
        return o;
    }
    return sc_err(rq, ELOOP);
}

int sc_pin_fd(sc_req *rq, int fd)
{
    char p[64];
    if (fd < 0)
        return sc_err(rq, EBADF);
    snprintf(p, sizeof(p), "/proc/%d/fd/%d", rq->tid, fd);
    int o = sc_pinned(rq, AT_FDCWD, p, O_PATH);
    if (o < 0) {
        if (rq->eno == ENOENT)
            rq->eno = EBADF;
        return -1;
    }
    if (sc_check_obj(rq, o) < 0)
        return -1;
    return o;
}

int sc_pin_path(sc_req *rq, int dirfd, uint64_t addr, int follow,
                int empty_ok)
{
    char p[PATH_MAX], name[PATH_MAX];
    if (empty_ok) {
        int n = sc_cstr(rq, addr, p);
        if (n < 0)
            return -1;
        if (!n)
            return sc_pin_fd(rq, dirfd);
    }
    int pfd = sc_at(rq, dirfd, addr, name);
    if (pfd < 0)
        return -1;
    int o = sc_pin(rq, pfd, name, follow);
    if (o < 0 || sc_check_obj(rq, o) < 0)
        return -1;
    return o;
}

/* in_dir: run the next calls in dfd with the tracee's umask; the
 * worker's fs context is made private once so it cannot leak. Returns
 * the old umask for sc_out_dir. */
int sc_in_dir(sc_req *rq, int dfd, int um)
{
    if (!rq->w->own_fs) {
        if (unshare(CLONE_FS) != 0)
            return sc_oserr(rq);
        rq->w->own_fs = 1;
    }
    int old = (int)umask((mode_t)um);
    if (fchdir(dfd) != 0) {
        int e = errno;
        umask((mode_t)old);
        return sc_err(rq, e);
    }
    return old;
}

void sc_out_dir(sc_req *rq, int old)
{
    (void)rq;
    umask((mode_t)old);
    if (chdir("/") != 0)
        fbx_warn("chdir /: %s", strerror(errno));
}

/* ---- supervisor ---- */

void sc_park(void)
{
    pthread_mutex_lock(&SUP.lock);
    SUP.blocked++;
    int spawn = SUP.blocked >= SUP.nworkers;
    pthread_mutex_unlock(&SUP.lock);
    if (spawn)
        sc_spawn();
}

void sc_unpark(void)
{
    pthread_mutex_lock(&SUP.lock);
    SUP.blocked--;
    pthread_mutex_unlock(&SUP.lock);
}

int sc_gate(sc_req *rq, int kind, const char *path, int fresh)
{
    int d = policy_decide(SUP.b->pol, kind, path, fresh);
    if (d == D_ALLOW)
        return 1;
    char opb[16];
    const char *op = sc_sysname(rq->nr);
    if (!op) {
        snprintf(opb, sizeof(opb), "%d", rq->nr);
        op = opb;
    }
    if (d == D_DENY) {
        __atomic_fetch_add(&SUP.ndenied, 1, __ATOMIC_RELAXED);
        broker_record(SUP.b, kind, path, "deny-policy", op, 0, NULL, 0);
        return 0;
    }
    procinfo pi;
    proc_info(rq->tid, &pi);
    pi.ri.op = op;
    char *extra = NULL;
    if (rq->argv) {
        int has = pi.ri.extra && pi.ri.extra[0];
        extra = xasprintf("%s%s\"new_argv\": %s", has ? pi.ri.extra : "",
                          has ? ", " : "", rq->argv);
        pi.ri.extra = extra;
    }
    sc_park();
    int ok = broker_gate(SUP.b, kind, path, &pi.ri, fresh);
    sc_unpark();
    if (!ok)
        __atomic_fetch_add(&SUP.ndenied, 1, __ATOMIC_RELAXED);
    free(extra);
    procinfo_free(&pi);
    return ok;
}

int sc_fresh(const struct stat *st)
{
    if (dis_has(&SUP.written, st->st_dev, st->st_ino))
        return 1;
    if (dis_has(&SUP.fuse_inos, st->st_dev, st->st_ino))
        return 1;
    double ct = (double)st->st_ctim.tv_sec + st->st_ctim.tv_nsec / 1e9;
    return SUP.has_since && ct >= SUP.since;
}

void sc_wrote(int fd)
{
    struct stat st;
    if (fstat(fd, &st) == 0)
        dis_add(&SUP.written, st.st_dev, st.st_ino);
}

void sc_bug(const char *fmt, ...)
{
    va_list ap;
    char buf[1024];
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    pthread_mutex_lock(&SUP.lock);
    if (SUP.bugs.n < 20)
        sv_push(&SUP.bugs, buf);
    pthread_mutex_unlock(&SUP.lock);
}

int sc_handle(sc_req *rq)
{
    sc_handler h = rq->nr >= 0 && rq->nr < SC_NSYS ? sc_handlers[rq->nr]
                                                   : NULL;
    int r;
    if (!h || SUP.cont_mode) {
        r = sc_cont(rq);
    } else if ((r = h(rq)) < 0) {
        switch (rq->ek) {
        case EK_GONE:
            r = OC_GONE;
            break;
        case EK_DENY:
            r = sc_fail(rq, rq->eno, OC_DENY);
            break;
        case EK_ERR:
            r = sc_fail(rq, rq->eno, OC_ERR);
            break;
        default:
            sc_bug("nr %d: failed without an error", rq->nr);
            r = sc_fail(rq, EPERM, OC_BUG);
        }
    }
    for (int i = 0; i < rq->nfds; i++)
        close(rq->fds[i]);
    if (rq->fds != rq->fdbuf)
        free(rq->fds);
    rq->fds = rq->fdbuf;
    rq->nfds = 0;
    return r;
}
