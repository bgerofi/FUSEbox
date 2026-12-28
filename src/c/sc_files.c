/* File-system syscall handlers of the seccomp rung: the opens, the
 * entry operations, attribute changes and exec.  A port of the h_* file
 * handlers of seccomp.py; each returns an outcome, or -1 with the
 * request's error state set (sc_handle turns that into a reply). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "sc.h"
#include "util.h"

#ifndef O_TMPFILE_BIT
#define O_TMPFILE_BIT 020000000
#endif
#define WRMASK (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_TMPFILE_BIT)
#define MAXSYMLINKS 40
#define CHECK (SUP.check)

static void via(int o, char out[64])
{
    snprintf(out, 64, "/proc/self/fd/%d", o);
}

static void rstrip_slash(char *name)
{
    size_t n = strlen(name);
    while (n > 0 && name[n - 1] == '/')
        name[--n] = 0;
    if (!n)
        strcpy(name, ".");
}

static int ends_slash(const char *s)
{
    size_t n = strlen(s);
    return n > 0 && s[n - 1] == '/';
}

/* Drop o from the descriptors the request closes when it is done. */
static void unkeep(sc_req *rq, int o)
{
    for (int i = 0; i < rq->nfds; i++)
        if (rq->fds[i] == o) {
            rq->fds[i] = rq->fds[--rq->nfds];
            return;
        }
}

static int trailing_errno(int pfd, const char *name, int fl)
{
    struct stat st;
    if (fstatat(pfd, name, &st, 0) < 0) {
        if (errno == ENOENT && (fl & O_CREAT))
            return EISDIR;
        return errno;
    }
    return S_ISDIR(st.st_mode) ? EISDIR : ENOTDIR;
}

static int open_magic(sc_req *rq, int pfd, const char *name, int fl)
{
    int o = sc_pinned(rq, pfd, name, O_PATH);
    if (o < 0 || sc_check_obj(rq, o) < 0 || sc_valid(rq) < 0)
        return -1;
    char v[64];
    via(o, v);
    int fd = open(v, (fl & ~(O_NOFOLLOW | O_CREAT | O_EXCL)) | O_CLOEXEC |
                         O_NOCTTY);
    if (fd < 0)
        return sc_oserr(rq);
    return sc_addfd(rq, fd, fl & O_CLOEXEC, 0);
}

struct async_open {
    sc_req rq;
    int o, flags, cloexec;
};

static void *async_run(void *arg)
{
    struct async_open *a = arg;
    char v[64];
    via(a->o, v);
    int fd = open(v, a->flags);
    int e = errno;
    close(a->o);
    if (fd < 0)
        sc_fail(&a->rq, e ? e : EIO, OC_ERR);
    else
        sc_addfd(&a->rq, fd, a->cloexec, 0);
    free(a);
    return NULL;
}

/* A blocking open of a FIFO waits for the other end; do it on a thread of
 * its own so the worker stays free. */
static int reopen_async(sc_req *rq, int o, int flags, int cloexec)
{
    unkeep(rq, o);
    struct async_open *a = xcalloc(1, sizeof(*a));
    a->rq.w = NULL;
    a->rq.id = rq->id;
    a->rq.tid = rq->tid;
    a->rq.nr = rq->nr;
    memcpy(a->rq.a, rq->a, sizeof(rq->a));
    a->rq.fds = a->rq.fdbuf;
    a->rq.capfds = SC_INLINE_FDS;
    a->rq.native = rq->native;
    a->o = o;
    a->flags = flags;
    a->cloexec = cloexec;
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, async_run, a) != 0) {
        pthread_attr_destroy(&at);
        close(o);
        free(a);
        return sc_err(rq, EAGAIN);
    }
    pthread_attr_destroy(&at);
    return OC_FIFO;
}

static int open_read(sc_req *rq, int dirfd, uint64_t addr, int fl)
{
    char name[PATH_MAX], p[PATH_MAX], rp[PATH_MAX];
    if (CHECK) {
        if (!SUP.gate_reads)
            return sc_cont(rq);
        int pfd = sc_at(rq, dirfd, addr, name);
        if (pfd < 0 || sc_entry(rq, pfd, name, p) < 0 ||
            sc_check_read(rq, p) < 0)
            return -1;
        return sc_cont_valid(rq);
    }
    char raw[PATH_MAX];
    int n = sc_cstr(rq, addr, raw);
    if (n < 0)
        return -1;
    if (!n)
        return sc_err(rq, ENOENT);
    sc_rewrite(raw, rq->tid, p);
    int base = AT_FDCWD;
    if (p[0] != '/') {
        char link[64];
        int viafd = 0;
        if (dirfd == AT_FDCWD)
            snprintf(link, sizeof(link), "/proc/%d/cwd", rq->tid);
        else if (dirfd < 0)
            return sc_err(rq, EBADF);
        else {
            snprintf(link, sizeof(link), "/proc/%d/fd/%d", rq->tid, dirfd);
            viafd = 1;
        }
        const char *via = link;
        char host[PATH_MAX];
        if (SUP.host_paths) {
            if (sc_host_path(rq, link, host) < 0)
                return -1;
            via = host;
        }
        base = sc_pinned(rq, AT_FDCWD, via, O_PATH | O_DIRECTORY);
        if (base < 0) {
            struct stat st;
            if (rq->eno == ENOENT && viafd && lstat(link, &st) < 0)
                return sc_err(rq, EBADF);
            return -1;
        }
    }
    int o = sc_resolve(rq, p, O_PATH | (fl & (O_NOFOLLOW | O_DIRECTORY)),
                       base);
    if (o < 0)
        return -1;
    if (SUP.gate_reads) {
        if (sc_realpath(rq, o, rp) < 0 || sc_check_read(rq, rp) < 0)
            return -1;
    }
    struct stat st;
    if (fstat(o, &st) < 0)
        return sc_oserr(rq);
    if (S_ISLNK(st.st_mode))
        return sc_err(rq, ELOOP);
    if (sc_valid(rq) < 0)
        return -1;
    int flags = (fl & ~O_NOFOLLOW) | O_CLOEXEC | O_NOCTTY;
    if (S_ISFIFO(st.st_mode) && !(fl & O_NONBLOCK))
        return reopen_async(rq, o, flags, fl & O_CLOEXEC);
    char v[64];
    via(o, v);
    int fd = open(v, flags);
    if (fd < 0)
        return sc_oserr(rq);
    return sc_addfd(rq, fd, fl & O_CLOEXEC, 0);
}

static int open_(sc_req *rq, int dirfd, uint64_t addr, int fl, int mode)
{
    char name[PATH_MAX], checked[PATH_MAX], rp[PATH_MAX], p[PATH_MAX];
    if (fl & O_PATH)
        return sc_cont(rq);
    if (!(fl & WRMASK)) {
        if (SUP.trap_read)
            return open_read(rq, dirfd, addr, fl);
        return sc_cont(rq);
    }
    int pfd = sc_at(rq, dirfd, addr, name);
    if (pfd < 0)
        return -1;
    checked[0] = 0;
    if (CHECK) {
        if (sc_entry(rq, pfd, name, checked) < 0 ||
            sc_check(rq, checked) < 0)
            return -1;
        sc_kernel(rq, checked, 0);
        if (rq->native)
            return sc_cont_valid(rq);
    }
    int tmp = (fl & O_TMPFILE_BIT) != 0;
    int um = 0;
    if (fl & (O_CREAT | O_TMPFILE_BIT)) {
        um = sc_umask(rq);
        if (um < 0)
            return -1;
    }
    if (ends_slash(name) && !tmp)
        return sc_fail(rq, trailing_errno(pfd, name, fl), OC_ERR);
    rstrip_slash(name);
    for (int i = 0; i < MAXSYMLINKS; i++) {
        if (sc_realpath(rq, pfd, rp) < 0)
            return -1;
        if (sc_fd_dir(rq, rp))
            return open_magic(rq, pfd, name, fl);
        sc_join(rp, name, p);
        if (strcmp(p, checked) && sc_check(rq, p) < 0)
            return -1;
        if ((fl & O_RDWR) && sc_check_read(rq, p) < 0)
            return -1;
        if (sc_valid(rq) < 0)
            return -1;
        int fd = openat(pfd, name, fl | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY,
                        mode & ~um);
        if (fd < 0) {
            if (errno != ELOOP || (fl & O_NOFOLLOW))
                return sc_oserr(rq);
            char link[PATH_MAX];
            ssize_t k = readlinkat(pfd, name, link, sizeof(link) - 1);
            if (k < 0)
                return sc_err(rq, ELOOP);
            link[k] = 0;
            pfd = sc_relink(rq, pfd, link, name);
            if (pfd < 0)
                return -1;
            rstrip_slash(name);
            continue;
        }
        sc_wrote(fd);
        return sc_addfd(rq, fd, fl & O_CLOEXEC, tmp);
    }
    return sc_err(rq, ELOOP);
}

/* ---- entry operations ---- */

static int x_openat(sc_req *rq, int d, uint64_t p, uint64_t fl, uint64_t mode)
{
    return open_(rq, d, p, (int)(uint32_t)fl, (int)(mode & 07777));
}

static int x_mkdirat(sc_req *rq, int d, uint64_t p, uint64_t mode)
{
    char name[PATH_MAX];
    int pfd = sc_entry_op(rq, d, p, 1, name);
    if (pfd < 0)
        return -1;
    if (CHECK && rq->native)
        return sc_cont_valid(rq);
    int um = sc_umask(rq);
    if (um < 0 || sc_valid(rq) < 0)
        return -1;
    if (mkdirat(pfd, name, (mode_t)(mode & 01777 & ~(uint64_t)um)) < 0)
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

static int x_mknodat(sc_req *rq, int d, uint64_t p, uint64_t mode,
                     uint64_t dev)
{
    char name[PATH_MAX];
    int pfd = sc_entry_op(rq, d, p, 1, name);
    if (pfd < 0)
        return -1;
    if (CHECK && rq->native)
        return sc_cont_valid(rq);
    int um = sc_umask(rq);
    if (um < 0 || sc_valid(rq) < 0)
        return -1;
    uint32_t m = (uint32_t)mode;
    if (mknodat(pfd, name, (m & S_IFMT) | (m & 07777 & ~(uint32_t)um),
                (dev_t)(uint32_t)dev) < 0)
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

static int x_unlinkat(sc_req *rq, int d, uint64_t p, uint64_t fl)
{
    char name[PATH_MAX];
    if (fl & ~(uint64_t)AT_REMOVEDIR)
        return sc_err(rq, EINVAL);
    int pfd = sc_entry_op(rq, d, p, 0, name);
    if (pfd < 0)
        return -1;
    if (CHECK && rq->native)
        return sc_cont_valid(rq);
    if (sc_valid(rq) < 0)
        return -1;
    if (unlinkat(pfd, name, (fl & AT_REMOVEDIR) ? AT_REMOVEDIR : 0) < 0)
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

static int x_renameat2(sc_req *rq, int od, uint64_t op, int nd, uint64_t np,
                       uint64_t fl)
{
    char n1[PATH_MAX], n2[PATH_MAX];
    int p1 = sc_entry_op(rq, od, op, 0, n1);
    if (p1 < 0)
        return -1;
    int p2 = sc_entry_op(rq, nd, np, 0, n2);
    if (p2 < 0)
        return -1;
    if (CHECK && rq->native)
        return sc_cont_valid(rq);
    if (sc_valid(rq) < 0)
        return -1;
    if (syscall(SYS_renameat2, p1, n1, p2, n2, (unsigned)(fl & 0xffffffff)))
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

static int x_symlinkat(sc_req *rq, uint64_t tp, int nd, uint64_t np)
{
    char target[PATH_MAX], name[PATH_MAX];
    if (sc_cstr(rq, tp, target) < 0)
        return -1;
    int pfd = sc_entry_op(rq, nd, np, 1, name);
    if (pfd < 0)
        return -1;
    if (CHECK && rq->native)
        return sc_cont_valid(rq);
    if (sc_valid(rq) < 0)
        return -1;
    if (symlinkat(target, pfd, name) < 0)
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

static int x_linkat(sc_req *rq, int od, uint64_t op, int nd, uint64_t np,
                    uint64_t fl)
{
    char n1[PATH_MAX], n2[PATH_MAX];
    int o = -1, p1 = -1;
    if (fl & ~(uint64_t)(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH))
        return sc_err(rq, EINVAL);
    if (fl & AT_EMPTY_PATH)
        return sc_err(rq, ENOENT);
    int follow = (fl & AT_SYMLINK_FOLLOW) != 0;
    if (follow) {
        if ((o = sc_pin_path(rq, od, op, 1, 0)) < 0)
            return -1;
    } else if ((p1 = sc_entry_op(rq, od, op, 0, n1)) < 0)
        return -1;
    int p2 = sc_entry_op(rq, nd, np, 0, n2);
    if (p2 < 0)
        return -1;
    if (CHECK && rq->native)
        return sc_cont_valid(rq);
    if (sc_valid(rq) < 0)
        return -1;
    int r;
    if (follow) {
        char v[64];
        via(o, v);
        r = linkat(AT_FDCWD, v, p2, n2, AT_SYMLINK_FOLLOW);
    } else
        r = linkat(p1, n1, p2, n2, 0);
    if (r < 0)
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

/* ---- attributes ---- */

static int chmod_obj(sc_req *rq, int o, uint64_t mode)
{
    if (o < 0)
        return -1;
    if (CHECK)
        return sc_cont_valid(rq);
    if (sc_valid(rq) < 0)
        return -1;
    char v[64];
    via(o, v);
    if (chmod(v, (mode_t)(mode & 07777)) < 0)
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

static int chown_obj(sc_req *rq, int o, uint64_t uid, uint64_t gid)
{
    if (o < 0)
        return -1;
    if (CHECK)
        return sc_cont_valid(rq);
    if (sc_valid(rq) < 0)
        return -1;
    if (syscall(SYS_fchownat, o, "", (uid_t)(uint32_t)uid,
                (gid_t)(uint32_t)gid, AT_EMPTY_PATH))
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

static int x_fchownat(sc_req *rq, int d, uint64_t p, uint64_t uid,
                      uint64_t gid, uint64_t fl)
{
    int o = sc_pin_path(rq, d, p, !(fl & AT_SYMLINK_NOFOLLOW),
                        (fl & AT_EMPTY_PATH) != 0);
    return chown_obj(rq, o, uid, gid);
}

static int x_truncate(sc_req *rq, uint64_t p, uint64_t length)
{
    int o = sc_pin_path(rq, AT_FDCWD, p, 1, 0);
    if (o < 0)
        return -1;
    if (CHECK && rq->native)
        return sc_cont_valid(rq);
    if (sc_valid(rq) < 0)
        return -1;
    char v[64];
    via(o, v);
    if (truncate(v, (off_t)(int64_t)length) < 0)
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

static int x_utimensat(sc_req *rq, int d, uint64_t p, uint64_t tp,
                       uint64_t fl)
{
    int o;
    if (p)
        o = sc_pin_path(rq, d, p, !(fl & AT_SYMLINK_NOFOLLOW),
                        (fl & AT_EMPTY_PATH) != 0);
    else
        o = sc_pin_fd(rq, d);
    if (o < 0)
        return -1;
    struct timespec times[2];
    if (tp && sc_mem(rq, tp, times, sizeof(times)) < 0)
        return -1;
    if (CHECK)
        return sc_cont_valid(rq);
    if (sc_valid(rq) < 0)
        return -1;
    if (syscall(SYS_utimensat, o, "", tp ? times : NULL, AT_EMPTY_PATH))
        return sc_oserr(rq);
    return sc_ok(rq, 0);
}

/* Calls with no emulation here (xattrs, old utime forms): check the
 * object, then let the kernel run the call. */
static int x_fallback_path(sc_req *rq, int d, uint64_t p)
{
    char name[PATH_MAX], t[PATH_MAX];
    int pfd = sc_at(rq, d, p, name);
    if (pfd < 0 || sc_entry(rq, pfd, name, t) < 0 || sc_check(rq, t) < 0 ||
        sc_valid(rq) < 0)
        return -1;
    sc_cont(rq);
    return OC_FALLBACK;
}

static int x_fallback_fd(sc_req *rq, int fd)
{
    if (sc_pin_fd(rq, fd) < 0 || sc_valid(rq) < 0)
        return -1;
    sc_cont(rq);
    return OC_FALLBACK;
}

/* ---- exec ---- */

/* argv of the new program as a JSON array (at most 16 entries of 512
 * bytes) for the prompt; an unreadable vector just ends the list. */
static char *read_argv(sc_req *rq, uint64_t addr)
{
    sbuf b = {0};
    char s[PATH_MAX];
    sb_putc(&b, '[');
    for (int i = 0; i < 16; i++) {
        uint64_t p;
        if (sc_mem(rq, addr + 8 * (uint64_t)i, &p, 8) < 0 || !p)
            break;
        int n = sc_cstr(rq, p, s);
        if (n < 0)
            break;
        if (i)
            sb_puts(&b, ", ");
        sb_json_strn(&b, s, n > 512 ? 512 : (size_t)n);
    }
    sb_putc(&b, ']');
    rq->ek = EK_NONE;
    rq->eno = 0;
    return sb_take(&b);
}

static int exec_kernel_fails(int e)
{
    return e == ENOENT || e == ENOTDIR || e == ELOOP || e == ENAMETOOLONG ||
           e == EBADF || e == EFAULT;
}

/* R1: what FUSE serves, it decides to run on the kernel's own open of the
 * file, which no path trick can race; asking here too would ask twice.
 * A native dir mounted inside a gate is not served: the trap decides. */
static int fuse_decides(const char *t)
{
    if (sv_has(&SUP.exec_files, t))
        return 1;
    for (size_t i = 0; i < SUP.native_exec.n; i++)
        if (!strncmp(t, SUP.native_exec.v[i], strlen(SUP.native_exec.v[i])))
            return 0;
    for (size_t i = 0; i < SUP.fuse_exec.n; i++)
        if (!strncmp(t, SUP.fuse_exec.v[i], strlen(SUP.fuse_exec.v[i])))
            return 1;
    return 0;
}

static int h_exec(sc_req *rq)
{
    uint64_t *a = rq->a;
    int at = rq->nr == SYS_execveat;
    char name[PATH_MAX], t[PATH_MAX];
    struct stat st;
    int o = -1;
    rq->ek = EK_NONE;
    if (at && (a[4] & AT_EMPTY_PATH)) {
        int n = sc_cstr(rq, a[1], name);
        if (n == 0) {
            char magic[64];
            snprintf(magic, sizeof(magic), "/proc/%d/fd/%d", rq->tid,
                     s32(a[0]));
            o = sc_pinned(rq, AT_FDCWD, magic, O_PATH);
            if (o >= 0 && SUP.host_paths && fstat(o, &st) < 0) {
                /* on the target's FUSE view */
                char host[PATH_MAX];
                if (sc_host_path(rq, magic, host) < 0)
                    goto failed;
                o = sc_pinned(rq, AT_FDCWD, host, O_PATH);
            }
            goto pinned;
        }
        if (n < 0)
            goto failed;
    }
    {
        int pfd = sc_at(rq, at ? s32(a[0]) : AT_FDCWD, at ? a[1] : a[0],
                        name);
        if (pfd < 0)
            goto failed;
        int follow = !(at && (a[4] & AT_SYMLINK_NOFOLLOW));
        o = sc_pin(rq, pfd, name, follow);
    }
pinned:
    if (o < 0)
        goto failed;
    if (sc_realpath(rq, o, t) < 0)
        goto failed;
    if (fstat(o, &st) < 0) {
        sc_oserr(rq);
        goto failed;
    }
    if (fuse_decides(t))
        return sc_cont_valid(rq);
    rq->argv = read_argv(rq, at ? a[2] : a[1]);
    int ok = sc_gate(rq, K_EXEC, t, sc_fresh(&st));
    free((char *)rq->argv);
    rq->argv = NULL;
    if (ok != 1)
        return sc_fail(rq, EACCES, OC_DENY);
    return sc_cont_valid(rq);
failed:
    if (rq->ek == EK_GONE)
        return -1;
    {
        int code = rq->eno ? rq->eno : EIO;
        rq->ek = EK_NONE;
        if (exec_kernel_fails(code))
            return sc_cont(rq);
        if (getenv("LVSB_DEBUG"))
            fbx_warn("exec: cannot inspect target (%s); refused",
                     strerror(code));
        return sc_fail(rq, EACCES, OC_DENY);
    }
}

/* ---- dispatch table (HANDLERS in seccomp.py) ---- */

#define A rq->a
static int h_openat(sc_req *rq) { return x_openat(rq, s32(A[0]), A[1], A[2], A[3]); }
static int h_open(sc_req *rq) { return x_openat(rq, AT_FDCWD, A[0], A[1], A[2]); }
static int h_creat(sc_req *rq)
{
    return open_(rq, AT_FDCWD, A[0], O_CREAT | O_WRONLY | O_TRUNC,
                 (int)(A[1] & 07777));
}
static int h_mkdirat(sc_req *rq) { return x_mkdirat(rq, s32(A[0]), A[1], A[2]); }
static int h_mkdir(sc_req *rq) { return x_mkdirat(rq, AT_FDCWD, A[0], A[1]); }
static int h_mknodat(sc_req *rq) { return x_mknodat(rq, s32(A[0]), A[1], A[2], A[3]); }
static int h_mknod(sc_req *rq) { return x_mknodat(rq, AT_FDCWD, A[0], A[1], A[2]); }
static int h_unlinkat(sc_req *rq) { return x_unlinkat(rq, s32(A[0]), A[1], A[2]); }
static int h_unlink(sc_req *rq) { return x_unlinkat(rq, AT_FDCWD, A[0], 0); }
static int h_rmdir(sc_req *rq) { return x_unlinkat(rq, AT_FDCWD, A[0], AT_REMOVEDIR); }
static int h_renameat2(sc_req *rq)
{
    return x_renameat2(rq, s32(A[0]), A[1], s32(A[2]), A[3], A[4]);
}
static int h_renameat(sc_req *rq)
{
    return x_renameat2(rq, s32(A[0]), A[1], s32(A[2]), A[3], 0);
}
static int h_rename(sc_req *rq)
{
    return x_renameat2(rq, AT_FDCWD, A[0], AT_FDCWD, A[1], 0);
}
static int h_symlinkat(sc_req *rq) { return x_symlinkat(rq, A[0], s32(A[1]), A[2]); }
static int h_symlink(sc_req *rq) { return x_symlinkat(rq, A[0], AT_FDCWD, A[1]); }
static int h_linkat(sc_req *rq)
{
    return x_linkat(rq, s32(A[0]), A[1], s32(A[2]), A[3], A[4]);
}
static int h_link(sc_req *rq) { return x_linkat(rq, AT_FDCWD, A[0], AT_FDCWD, A[1], 0); }
static int h_fchmodat(sc_req *rq)
{
    return chmod_obj(rq, sc_pin_path(rq, s32(A[0]), A[1], 1, 0), A[2]);
}
static int h_chmod(sc_req *rq)
{
    return chmod_obj(rq, sc_pin_path(rq, AT_FDCWD, A[0], 1, 0), A[1]);
}
static int h_fchmod(sc_req *rq) { return chmod_obj(rq, sc_pin_fd(rq, s32(A[0])), A[1]); }
static int h_fchownat(sc_req *rq)
{
    return x_fchownat(rq, s32(A[0]), A[1], A[2], A[3], A[4]);
}
static int h_chown(sc_req *rq) { return x_fchownat(rq, AT_FDCWD, A[0], A[1], A[2], 0); }
static int h_lchown(sc_req *rq)
{
    return x_fchownat(rq, AT_FDCWD, A[0], A[1], A[2], AT_SYMLINK_NOFOLLOW);
}
static int h_fchown(sc_req *rq) { return chown_obj(rq, sc_pin_fd(rq, s32(A[0])), A[1], A[2]); }
static int h_truncate(sc_req *rq) { return x_truncate(rq, A[0], A[1]); }
static int h_utimensat(sc_req *rq) { return x_utimensat(rq, s32(A[0]), A[1], A[2], A[3]); }
static int h_fb_cwd(sc_req *rq) { return x_fallback_path(rq, AT_FDCWD, A[0]); }
static int h_fb_at(sc_req *rq) { return x_fallback_path(rq, s32(A[0]), A[1]); }
static int h_fb_fd(sc_req *rq) { return x_fallback_fd(rq, s32(A[0])); }
#undef A

static void reg(const char *name, sc_handler h)
{
    sc_handlers[sc_sysnr(name)] = h;
}

void sc_register_files(void)
{
    reg("openat", h_openat);
    reg("open", h_open);
    reg("creat", h_creat);
    reg("mkdirat", h_mkdirat);
    reg("mkdir", h_mkdir);
    reg("mknodat", h_mknodat);
    reg("mknod", h_mknod);
    reg("unlinkat", h_unlinkat);
    reg("unlink", h_unlink);
    reg("rmdir", h_rmdir);
    reg("renameat2", h_renameat2);
    reg("renameat", h_renameat);
    reg("rename", h_rename);
    reg("symlinkat", h_symlinkat);
    reg("symlink", h_symlink);
    reg("linkat", h_linkat);
    reg("link", h_link);
    reg("fchmodat", h_fchmodat);
    reg("chmod", h_chmod);
    reg("fchmod", h_fchmod);
    reg("fchownat", h_fchownat);
    reg("chown", h_chown);
    reg("lchown", h_lchown);
    reg("fchown", h_fchown);
    reg("truncate", h_truncate);
    reg("utimensat", h_utimensat);
    reg("utime", h_fb_cwd);
    reg("utimes", h_fb_cwd);
    reg("futimesat", h_fb_at);
    reg("setxattr", h_fb_cwd);
    reg("lsetxattr", h_fb_cwd);
    reg("removexattr", h_fb_cwd);
    reg("lremovexattr", h_fb_cwd);
    reg("fsetxattr", h_fb_fd);
    reg("fremovexattr", h_fb_fd);
    reg("execve", h_exec);
    reg("execveat", h_exec);
}
