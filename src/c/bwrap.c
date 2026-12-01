/* bwrap.c -- R1's view through the system's bubblewrap (bwrap.py, and
 * stub.py as the hidden "_stub" subcommand), where user namespaces are
 * restricted but bwrap is let through: Ubuntu 25.04 and later, whose
 * kernel.apparmor_restrict_unprivileged_userns=1 leaves our own namespace
 * without capabilities while the bwrap-userns-restrict profile lets
 * /usr/bin/bwrap mount.  We cannot mount there, so:
 *
 * - each gate is mounted on the host by the setuid fusermount3, which
 *   hands the /dev/fuse fd back over a socket (_FUSE_COMMFD), in a private
 *   directory under the user's runtime dir;
 * - bwrap builds the view from bind options: / read-only, the gates over
 *   their directories, the scratch dirs native, a /dev of its own;
 * - the stub installs the filter inside and hands over the listener;
 * - once it has, bwrap has bound the gates, and their host paths are
 *   unmounted lazily (fusermount3 -u -z);
 * - the FUSE server answers only callers in the sandbox's mount namespace
 *   (bw_ns): mounted from the host without allow_other, a gate admits any
 *   process of this user, which could reach it under /proc/PID/root.
 *
 * Every run first unmounts the gates of runs that died (sweep). */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "bwrap.h"
#include "fusebox.h"

#define BWRAP "/usr/bin/bwrap"
#define FUSE_OPTS "nosuid,nodev,fsname=fusegate"   /* as in R1's own view */
#define ENV_PATH "PATH=/usr/sbin:/usr/bin:/sbin:/bin"

static const char *const FUSERMOUNTS[] = {
    "/usr/bin/fusermount3", "/bin/fusermount3", "/usr/bin/fusermount",
    "/bin/fusermount", NULL};
/* What bwrap's --dev provides itself; shm is a scratch dir bound natively. */
static const char *const DEV_OWN[] = {
    "null", "zero", "full", "random", "urandom", "tty", "stdin", "stdout",
    "stderr", "fd", "core", "pts", "ptmx", "shm", "console", NULL};

/* str() of Python's OSError(e, msg, path). */
static void oserr(char *buf, size_t n, int e, const char *msg,
                  const char *path)
{
    if (!buf || !n)
        return;
    if (path)
        snprintf(buf, n, "[Errno %d] %s: '%s'", e, msg ? msg : strerror(e),
                 path);
    else
        snprintf(buf, n, "[Errno %d] %s", e, msg ? msg : strerror(e));
}

static void strip(sbuf *b)
{
    while (b->n && (b->p[b->n - 1] == '\n' || b->p[b->n - 1] == ' '
                    || b->p[b->n - 1] == '\t' || b->p[b->n - 1] == '\r'))
        b->p[--b->n] = 0;
    size_t a = 0;
    while (a < b->n && (b->p[a] == ' ' || b->p[a] == '\n'))
        a++;
    if (a) {
        memmove(b->p, b->p + a, b->n - a + 1);
        b->n -= a;
    }
}

/* The real path of path when it, and every directory above it, belongs
 * to root and nobody else can write it, else NULL: a binary the user (or
 * the agent) could replace proves nothing.  Callers run the real path, so
 * no symlink on the way can be swapped. */
static char *root_owned(const char *path)
{
    char *rp = realpath(path, NULL);
    if (!rp)
        return NULL;
    char *p = xstrdup(rp);
    for (;;) {
        struct stat st;
        if (stat(p, &st) != 0 || st.st_uid != 0 || (st.st_mode & 022)) {
            free(p);
            free(rp);
            return NULL;
        }
        if (strcmp(p, "/") == 0) {
            free(p);
            return rp;
        }
        char *d = path_dir(p);
        free(p);
        p = d;
    }
}

static char *find_bwrap(void)
{
    struct stat st;
    if (stat(BWRAP, &st) != 0 || !S_ISREG(st.st_mode))
        return NULL;
    return root_owned(BWRAP);
}

static char *find_fusermount(void)
{
    for (int i = 0; FUSERMOUNTS[i]; i++) {
        struct stat st;
        if (stat(FUSERMOUNTS[i], &st) != 0 || !(st.st_mode & S_ISUID))
            continue;
        char *r = root_owned(FUSERMOUNTS[i]);
        if (r)
            return r;
    }
    return NULL;
}

/* Where gates are mounted until bwrap has bound them: the user's runtime
 * dir (private and local; Ubuntu's fusermount3 profile allows it), else a
 * directory of the user's own in /tmp. */
static char *gate_base(void)
{
    uid_t uid = getuid();
    char rd[64];
    struct stat st;
    snprintf(rd, sizeof rd, "/run/user/%u", (unsigned)uid);
    if (lstat(rd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == uid
        && !(st.st_mode & 077))
        return path_join(rd, "libfusebox");
    return xasprintf("/tmp/libfusebox-gates-%u", (unsigned)uid);
}

/* Create path (0700) unless it exists; refuse one that is not a directory
 * of this user's, and make it one only they can enter. */
static int private_dir(const char *path, char *err, size_t n)
{
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        oserr(err, n, errno, NULL, path);
        return -1;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        oserr(err, n, errno, NULL, path);
        return -1;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != getuid()) {
        oserr(err, n, EPERM, "not a directory of this user's", path);
        return -1;
    }
    if (st.st_mode & 077)
        chmod(path, 0700);
    return 0;
}

/* Hold the gate area while this run has gates mounted on the host: bwrap
 * copies every host mount into its view and remounts each read-only; a
 * gate another run unmounts meanwhile fails that remount (EINVAL) and the
 * sandbox.  Returns the fd; closing it releases. */
static int gate_lock(const char *base, double timeout, char *err, size_t n)
{
    char *p = path_join(base, ".lock");
    int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        oserr(err, n, errno, NULL, p);
        free(p);
        return -1;
    }
    free(p);
    double end = now_mono() + timeout;
    for (;;) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0)
            return fd;
        if (errno != EWOULDBLOCK && errno != EINTR) {
            oserr(err, n, errno, NULL, NULL);
            close(fd);
            return -1;
        }
        if (now_mono() > end) {
            close(fd);
            oserr(err, n, ETIMEDOUT, "gate area busy", base);
            return -1;
        }
        struct timespec ts = {0, 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
}

/* Mount points below top (our paths need no unescaping). */
static void mounted_under(const char *top, strvec *out)
{
    size_t len;
    char *s = read_text("/proc/self/mountinfo", &len);
    if (!s)
        return;
    char *pre = xasprintf("%s/", top);
    size_t np = strlen(pre);
    char *save = NULL;
    for (char *line = strtok_r(s, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *f = line;
        for (int k = 0; k < 4 && f; k++) {
            f = strchr(f, ' ');
            if (f)
                f++;
        }
        if (!f)
            continue;
        char *e = strchr(f, ' ');
        if (e)
            *e = 0;
        if (strncmp(f, pre, np) == 0)
            sv_push(out, f);
    }
    free(pre);
    free(s);
}

static int alive(pid_t pid)
{
    return kill(pid, 0) == 0 || errno != ESRCH;
}

/* Starts argv with stdin and stdout on /dev/null and stderr on a pipe
 * (*errfd); keep, if >= 0, is passed as fd 3 and named by _FUSE_COMMFD.
 * The environment is PATH alone, or ours with inherit_env. */
static pid_t spawn_cmd(char *const argv[], int keep, int inherit_env,
                       int *errfd)
{
    int ep[2];
    int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (dn < 0)
        return -1;
    if (pipe2(ep, O_CLOEXEC) != 0) {
        close(dn);
        return -1;
    }
    char *envp[] = {(char *)ENV_PATH, (char *)"_FUSE_COMMFD=3", NULL};
    if (keep < 0)
        envp[1] = NULL;
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(dn, 0);
        dup2(dn, 1);
        dup2(ep[1], 2);
        if (keep >= 0) {
            if (keep == 3)
                fcntl(3, F_SETFD, 0);
            else
                dup2(keep, 3);
        }
        int from = keep >= 0 ? 4 : 3;
        if (syscall(SYS_close_range, (unsigned)from, ~0U, 0U) != 0)
            for (int i = from; i < 65536; i++)
                close(i);
        signal(SIGPIPE, SIG_DFL);
        if (inherit_env)
            execv(argv[0], argv);
        else
            execve(argv[0], argv, envp);
        _exit(127);
    }
    int e = errno;
    close(dn);
    close(ep[1]);
    if (pid < 0) {
        close(ep[0]);
        errno = e;
        return -1;
    }
    *errfd = ep[0];
    return pid;
}

/* Collects stderr and the status; kills the command after timeout (> 0)
 * seconds, setting *timed_out.  Returns the wait status. */
static int wait_cmd(pid_t pid, int errfd, sbuf *err, double timeout,
                    int *timed_out)
{
    double end = now_mono() + timeout;
    if (timed_out)
        *timed_out = 0;
    for (;;) {
        int ms = -1;
        if (timeout > 0) {
            double left = end - now_mono();
            if (left <= 0) {
                kill(pid, SIGKILL);
                if (timed_out)
                    *timed_out = 1;
                break;
            }
            ms = (int)(left * 1000) + 1;
        }
        struct pollfd pf = {errfd, POLLIN, 0};
        int r = poll(&pf, 1, ms);
        if (r < 0 && errno == EINTR)
            continue;
        if (r == 0)
            continue;
        char buf[4096];
        ssize_t k = read(errfd, buf, sizeof buf);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        if (err)
            sb_add(err, buf, (size_t)k);
    }
    close(errfd);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    return st;
}

/* Python's returncode: the exit status, or minus the signal. */
static int retcode(int st)
{
    return WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
}

/* fusermount3 -u -z: detaches by name from the parent directory, so it
 * sends the gate no request.  0, or -1 with err set. */
static int unmount_gate(const char *fm, const char *path, char *err,
                        size_t n)
{
    char *argv[] = {(char *)fm, (char *)"-u", (char *)"-z", (char *)"--",
                    (char *)path, NULL};
    int efd;
    pid_t pid = spawn_cmd(argv, -1, 0, &efd);
    if (pid < 0) {
        oserr(err, n, errno, NULL, fm);
        return -1;
    }
    sbuf e = {0};
    int st = wait_cmd(pid, efd, &e, 0, NULL);
    int rc = retcode(st);
    if (rc) {
        strip(&e);
        if (e.n)
            snprintf(err, n, "%s", sb_str(&e));
        else
            snprintf(err, n, "exit %d", rc);
        sb_free(&e);
        return -1;
    }
    sb_free(&e);
    return 0;
}

/* Remove the (now empty) gate directories of one run. */
static void remove_top(const char *top)
{
    DIR *d = opendir(top);
    if (!d)
        return;
    struct dirent *de;
    int ok = 1;
    while (ok && (de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        char *p = path_join(top, de->d_name);
        if (rmdir(p) != 0)
            ok = 0;
        free(p);
    }
    closedir(d);
    if (ok)
        rmdir(top);
}

static int all_digits(const char *s)
{
    if (!*s)
        return 0;
    for (; *s; s++)
        if (*s < '0' || *s > '9')
            return 0;
    return 1;
}

/* Unmount and remove the gates of runs that died before they could (a
 * SIGKILL between the mount and bwrap's bind leaves a dead mount). */
static void sweep(const char *base, const char *fm)
{
    DIR *d = opendir(base);
    if (!d)
        return;
    strvec stale = {0};
    struct dirent *de;
    while ((de = readdir(d)))
        if (all_digits(de->d_name) && !alive((pid_t)atol(de->d_name)))
            sv_push(&stale, de->d_name);
    closedir(d);
    if (!stale.n) {
        sv_free(&stale);
        return;
    }
    strvec mounts = {0};
    mounted_under(base, &mounts);
    for (size_t i = 0; i < stale.n; i++) {
        char *top = path_join(base, stale.v[i]);
        size_t nt = strlen(top);
        for (size_t k = 0; k < mounts.n; k++)
            if (strncmp(mounts.v[k], top, nt) == 0 && mounts.v[k][nt] == '/') {
                char e[256];
                unmount_gate(fm, mounts.v[k], e, sizeof e);
            }
        remove_top(top);
        free(top);
    }
    sv_free(&mounts);
    sv_free(&stale);
}

/* Mount an empty FUSE gate at path through fusermount3; returns the
 * /dev/fuse fd (close-on-exec) that serves it, or -1 with err set. */
static int mount_gate(const char *fm, const char *path, char *err, size_t n)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        oserr(err, n, errno, NULL, NULL);
        return -1;
    }
    char *argv[] = {(char *)fm, (char *)"-o", (char *)FUSE_OPTS,
                    (char *)"--", (char *)path, NULL};
    int efd;
    pid_t pid = spawn_cmd(argv, sv[1], 0, &efd);
    close(sv[1]);
    if (pid < 0) {
        oserr(err, n, errno, NULL, fm);
        close(sv[0]);
        return -1;
    }
    int fd = -1;
    char byte;
    struct iovec iov = {&byte, 1};
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr a; } cm;
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cm.buf;
    mh.msg_controllen = sizeof cm.buf;
    ssize_t r;
    while ((r = recvmsg(sv[0], &mh, MSG_CMSG_CLOEXEC)) < 0 && errno == EINTR)
        ;
    if (r > 0) {
        struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
        if (ch && ch->cmsg_level == SOL_SOCKET && ch->cmsg_type == SCM_RIGHTS)
            memcpy(&fd, CMSG_DATA(ch), sizeof fd);
    }
    sbuf e = {0};
    int st = wait_cmd(pid, efd, &e, 0, NULL);
    close(sv[0]);
    int rc = retcode(st);
    if (fd < 0 || rc) {
        if (fd >= 0)
            close(fd);
        strip(&e);
        char msg[600];
        if (e.n)
            snprintf(msg, sizeof msg, "%s: %s", fm, sb_str(&e));
        else
            snprintf(msg, sizeof msg, "%s: exit %d", fm, rc);
        oserr(err, n, EPERM, msg, NULL);
        sb_free(&e);
        return -1;
    }
    sb_free(&e);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

static int name_in(const char *s, const char *const *set)
{
    for (int i = 0; set[i]; i++)
        if (strcmp(s, set[i]) == 0)
            return 1;
    return 0;
}

static int cmp_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* /dev for the view.  The read-only bind of / makes every device node
 * unusable (bwrap adds nodev), so /dev is rebuilt: bwrap's --dev gives a
 * tmpfs with the basic nodes and, with the guard, a devpts of the
 * sandbox's own; every other entry the user can use comes back from the
 * host.  Left out: what the user cannot open, and device nodes the user
 * owns, which a read-write bind would let the command chmod on the host.
 * Directories the user can write (/dev/mqueue) come back read-only. */
static void dev_args(strvec *out, int private_pts)
{
    uid_t uid = getuid();
    sv_push(out, "--dev");
    sv_push(out, "/dev");
    if (!private_pts) {
        sv_push(out, "--dev-bind");
        sv_push(out, "/dev/pts");
        sv_push(out, "/dev/pts");
    }
    strvec names = {0};
    DIR *d = opendir("/dev");
    struct dirent *de;
    while (d && (de = readdir(d)))
        if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
            sv_push(&names, de->d_name);
    if (d)
        closedir(d);
    if (names.n > 1)
        qsort(names.v, names.n, sizeof *names.v, cmp_names);
    for (size_t i = 0; i < names.n; i++) {
        if (name_in(names.v[i], DEV_OWN))
            continue;
        char *p = xasprintf("/dev/%s", names.v[i]);
        struct stat st;
        if (lstat(p, &st) != 0) {
            free(p);
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            char t[PATH_MAX];
            ssize_t k = readlink(p, t, sizeof t - 1);
            if (k >= 0) {
                t[k] = 0;
                sv_push(out, "--symlink");
                sv_push(out, t);
                sv_push(out, p);
            }
        } else if (S_ISDIR(st.st_mode)) {
            if (access(p, X_OK) == 0) {
                sv_push(out, access(p, W_OK) == 0 ? "--ro-bind"
                                                   : "--dev-bind");
                sv_push(out, p);
                sv_push(out, p);
            }
        } else if (st.st_uid != uid
                   && (access(p, R_OK) == 0 || access(p, W_OK) == 0)) {
            sv_push(out, "--dev-bind");
            sv_push(out, p);
            sv_push(out, p);
        }
        free(p);
    }
    sv_free(&names);
}

/* "ok" when R1 can build its view through bwrap here, else why not:
 * runs bwrap once, and mounts and unmounts one gate.  All under the gate
 * area's lock, as a launch is.  The result is malloc'd. */
char *bwrap_check(void)
{
    char *bw = find_bwrap(), *fm = find_fusermount();
    char err[768];
    char *res = NULL;
    if (!bw) {
        free(fm);
        return xstrdup("no root-owned " BWRAP);
    }
    if (!fm) {
        free(bw);
        return xstrdup("no setuid fusermount3");
    }
    const char *tru = access("/bin/true", F_OK) == 0 ? "/bin/true"
                                                     : "/usr/bin/true";
    char *base = gate_base();
    int lk = -1;
    if (private_dir(base, err, sizeof err) != 0
        || (lk = gate_lock(base, 60.0, err, sizeof err)) < 0) {
        res = xasprintf("gate: %s", err);
        goto out;
    }
    char pid[32];
    snprintf(pid, sizeof pid, "%d", (int)getpid());
    char *top = path_join(base, pid);
    sweep(base, fm);
    char *argv[] = {bw, (char *)"--ro-bind", (char *)"/", (char *)"/",
                    (char *)"--dev", (char *)"/dev", (char *)"--",
                    (char *)tru, NULL};
    int efd, tmo;
    pid_t p = spawn_cmd(argv, -1, 1, &efd);
    if (p < 0) {
        oserr(err, sizeof err, errno, NULL, bw);
        res = xasprintf("%s: %s", bw, err);
        goto done;
    }
    sbuf e = {0};
    int rc = retcode(wait_cmd(p, efd, &e, 30.0, &tmo));
    if (tmo) {
        res = xasprintf("%s: Command '%s' timed out after 30 seconds", bw,
                        bw);
        sb_free(&e);
        goto done;
    }
    if (rc) {
        strip(&e);
        res = e.n ? xasprintf("%s: %s", bw, sb_str(&e))
                  : xasprintf("%s: exit %d", bw, rc);
        sb_free(&e);
        goto done;
    }
    sb_free(&e);
    char *g = path_join(top, "probe");
    if (private_dir(top, err, sizeof err) != 0
        || private_dir(g, err, sizeof err) != 0) {
        res = xasprintf("gate: %s", err);
        free(g);
        goto done;
    }
    int fd = mount_gate(fm, g, err, sizeof err);
    if (fd < 0) {
        res = xasprintf("gate: %s", err);
        free(g);
        goto done;
    }
    close(fd);
    if (unmount_gate(fm, g, err, sizeof err) != 0)
        res = xasprintf("fusermount3 -u: %s", err);
    free(g);
done:
    remove_top(top);
    free(top);
    close(lk);
out:
    free(base);
    free(bw);
    free(fm);
    return res ? res : xstrdup("ok");
}

/* ---- one launch ---- */

struct bw_launch {
    char *bwrap, *fm, *base, *top;
    strvec mounts;
    int lockfd;
    char **cmd;
    mode_t umask;
    const strvec *fuse, *natives, *ssh, *exec_files;
    const char *exec_probe;
    int private_pts;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int ns_known, ns_ok;
    dev_t ns_dev;
    ino_t ns_ino;
};

bw_launch *bw_new(char **cmd, mode_t umask, const strvec *fuse,
                  const strvec *natives, int private_pts, const strvec *ssh,
                  const strvec *exec_files, const char *exec_probe)
{
    bw_launch *l = xcalloc(1, sizeof *l);
    l->bwrap = find_bwrap();
    l->fm = find_fusermount();
    l->base = gate_base();
    l->lockfd = -1;
    l->cmd = cmd;
    l->umask = umask;
    l->fuse = fuse;
    l->natives = natives;
    l->ssh = ssh;
    l->exec_files = exec_files;
    l->exec_probe = exec_probe;
    l->private_pts = private_pts;
    pthread_mutex_init(&l->mu, NULL);
    pthread_cond_init(&l->cv, NULL);
    return l;
}

static void ns_set(bw_launch *l, int ok, dev_t dev, ino_t ino)
{
    pthread_mutex_lock(&l->mu);
    l->ns_known = 1;
    l->ns_ok = ok;
    l->ns_dev = dev;
    l->ns_ino = ino;
    pthread_cond_broadcast(&l->cv);
    pthread_mutex_unlock(&l->mu);
}

/* bwrap reports its child before it lets it set up, but the FUSE server
 * may see the first request before we have read the report: wait. */
int bw_ns(bw_launch *l, dev_t *dev, ino_t *ino)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 30;
    pthread_mutex_lock(&l->mu);
    while (!l->ns_known)
        if (pthread_cond_timedwait(&l->cv, &l->mu, &ts) == ETIMEDOUT)
            break;
    int ok = l->ns_known && l->ns_ok;
    *dev = l->ns_dev;
    *ino = l->ns_ino;
    pthread_mutex_unlock(&l->mu);
    return ok;
}

int bw_mount_gates(bw_launch *l, int *fds, char *err, size_t n)
{
    if (!l->bwrap || !l->fm) {
        oserr(err, n, ENOENT, "needs a root-owned " BWRAP " and a setuid "
              "fusermount3", NULL);
        return -1;
    }
    if (private_dir(l->base, err, n) != 0)
        return -1;
    l->lockfd = gate_lock(l->base, 60.0, err, n);
    if (l->lockfd < 0)
        return -1;
    sweep(l->base, l->fm);
    char pid[32];
    snprintf(pid, sizeof pid, "%d", (int)getpid());
    l->top = path_join(l->base, pid);
    size_t got = 0;
    size_t ng = l->fuse->n + (l->exec_files && l->exec_files->n ? 1 : 0);
    if (private_dir(l->top, err, n) != 0)
        goto fail;
    for (size_t i = 0; i < ng; i++) {
        char g[32];
        snprintf(g, sizeof g, "g%zu", i);
        char *p = path_join(l->top, g);
        if (private_dir(p, err, n) != 0) {
            free(p);
            goto fail;
        }
        int fd = mount_gate(l->fm, p, err, n);
        if (fd < 0) {
            free(p);
            goto fail;
        }
        fds[got++] = fd;
        sv_pushn(&l->mounts, p);
    }
    return 0;
fail:
    for (size_t i = 0; i < got; i++)
        close(fds[i]);
    bw_release(l);
    return -1;
}

static void push2(strvec *v, const char *a, const char *b)
{
    sv_push(v, a);
    sv_push(v, b);
}

static void push3(strvec *v, const char *a, const char *b, const char *c)
{
    sv_push(v, a);
    sv_push(v, b);
    sv_push(v, c);
}

/* The filter as hex, eight bytes an instruction, or "-" for none. */
static char *filter_hex(const sc_prog *prog)
{
    if (!prog)
        return xstrdup("-");
    size_t n = (size_t)prog->n * sizeof *prog->insns;
    const unsigned char *b = (const unsigned char *)prog->insns;
    char *s = xmalloc(2 * n + 1);
    for (size_t i = 0; i < n; i++)
        snprintf(s + 2 * i, 3, "%02x", b[i]);
    s[2 * n] = 0;
    return s;
}

static void ns_key(pid_t pid, int *ok, dev_t *dev, ino_t *ino)
{
    char p[64];
    struct stat st;
    memset(&st, 0, sizeof st);
    snprintf(p, sizeof p, "/proc/%d/ns/mnt", (int)pid);
    *ok = stat(p, &st) == 0;
    *dev = st.st_dev;
    *ino = st.st_ino;
}

/* Everything bwrap writes on --info-fd, up to 30 s. */
static int read_all(int fd, sbuf *out)
{
    double end = now_mono() + 30.0;
    for (;;) {
        double left = end - now_mono();
        if (left <= 0)
            return -1;
        struct pollfd pf = {fd, POLLIN, 0};
        int r = poll(&pf, 1, (int)(left * 1000) + 1);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        char buf[4096];
        ssize_t k = read(fd, buf, sizeof buf);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0)
            return -1;
        if (k == 0)
            return 0;
        sb_add(out, buf, (size_t)k);
    }
}

/* sc_start's launch: run the stub under bwrap.  The stub is this binary,
 * run from an fd of its own image so that nothing is read through the
 * gates before the filter is in place.  Returns bwrap's pid once the
 * sandbox's mount namespace is known, or -1 when bwrap could not start. */
pid_t bw_spawn(void *arg, int sock, const sc_prog *prog)
{
    bw_launch *l = arg;
    int info[2], st[2];
    if (pipe2(info, O_CLOEXEC) != 0) {
        fbx_warn("cannot run %s: %s", l->bwrap, strerror(errno));
        ns_set(l, 0, 0, 0);
        return -1;
    }
    if (pipe2(st, O_CLOEXEC) != 0) {
        close(info[0]);
        close(info[1]);
        fbx_warn("cannot run %s: %s", l->bwrap, strerror(errno));
        ns_set(l, 0, 0, 0);
        return -1;
    }
    int exe = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    strvec a = {0};
    int *kfd = xcalloc(4 + (l->ssh ? l->ssh->n : 0), sizeof *kfd);
    int nk = 0;
    kfd[nk++] = info[1];
    kfd[nk++] = sock;
    if (exe >= 0)
        kfd[nk++] = exe;
    char num[32];
    sv_push(&a, l->bwrap);
    sv_push(&a, "--die-with-parent");
    snprintf(num, sizeof num, "%d", info[1]);
    push2(&a, "--info-fd", num);
    push3(&a, "--ro-bind", "/", "/");
    dev_args(&a, l->private_pts);
    for (size_t i = 0; l->ssh && i < l->ssh->n; i++) {
        int fd = open(l->ssh->v[i], O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            continue;
        kfd[nk++] = fd;
        snprintf(num, sizeof num, "%d", fd);
        push3(&a, "--ro-bind-data", num, l->ssh->v[i]);
    }
    for (size_t i = 0; i < l->mounts.n && i < l->fuse->n; i++)
        push3(&a, "--bind", l->mounts.v[i], l->fuse->v[i]);
    for (size_t i = 0; i < l->natives->n; i++)
        push3(&a, "--bind", l->natives->v[i], l->natives->v[i]);
    /* Last: nothing may cover them. */
    for (size_t i = 0; l->exec_files && l->mounts.n > l->fuse->n &&
                       i < l->exec_files->n; i++) {
        char *src = xasprintf("%s/%zu", l->mounts.v[l->fuse->n], i);
        push3(&a, "--ro-bind", src, l->exec_files->v[i]);
        free(src);
    }
    /* Gates other runs mount later would propagate in (/ is a slave);
     * their servers refuse us, but they need not show either. */
    push3(&a, "--tmpfs", l->base, "--remount-ro");
    sv_push(&a, l->base);
    push2(&a, "--remount-ro", "/dev");
    char *cwd = getcwd(NULL, 0);
    push2(&a, "--chdir", cwd ? cwd : "/");
    free(cwd);
    sv_push(&a, "--");
    char *self;
    if (exe >= 0)
        self = xasprintf("/proc/self/fd/%d", exe);
    else
        self = realpath("/proc/self/exe", NULL);
    sv_pushn(&a, self ? self : xstrdup("/proc/self/exe"));
    sv_push(&a, "_stub");
    snprintf(num, sizeof num, "%d", sock);
    sv_push(&a, num);
    sv_pushn(&a, filter_hex(prog));
    unsigned long long nofile;
    if (fbx_nofile_saved(&nofile))
        sv_pushn(&a, xasprintf("%llu", nofile));
    else
        sv_push(&a, "-");
    if (l->exec_probe && l->fuse && l->fuse->n)
        sv_pushn(&a, xasprintf("%s/%s", l->fuse->v[0], l->exec_probe));
    else
        sv_push(&a, "-");
    sv_push(&a, "--");
    for (char **c = l->cmd; *c; c++)
        sv_push(&a, *c);
    sv_pushn(&a, NULL);         /* execv's terminator, not counted */
    a.n--;
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        umask(l->umask);
        close(info[0]);
        close(st[0]);
        /* Every fd but the ones bwrap passes on (and the status pipe,
         * which exec closes) goes, as Popen's close_fds does. */
        for (int fd = 3; fd < 1024; fd++) {
            int keepit = fd == st[1];
            for (int k = 0; k < nk; k++)
                if (kfd[k] == fd)
                    keepit = 2;
            if (keepit == 2)
                fcntl(fd, F_SETFD, 0);
            else if (!keepit)
                close(fd);
        }
        syscall(SYS_close_range, 1024U, ~0U, 0U);
        signal(SIGPIPE, SIG_DFL);
        signal(SIGXFSZ, SIG_DFL);
        execv(a.v[0], a.v);
        int e = errno;
        if (write(st[1], &e, sizeof e) < 0)
            _exit(127);
        _exit(127);
    }
    int fe = errno;
    close(info[1]);
    close(st[1]);
    for (int k = 2; k < nk; k++)
        close(kfd[k]);
    free(kfd);
    sv_free(&a);
    if (pid < 0) {
        close(info[0]);
        close(st[0]);
        fbx_warn("cannot run %s: %s", l->bwrap, strerror(fe));
        ns_set(l, 0, 0, 0);
        return -1;
    }
    int e = 0;
    ssize_t k = read(st[0], &e, sizeof e);
    close(st[0]);
    if (k == sizeof e) {
        close(info[0]);
        int s2;
        while (waitpid(pid, &s2, 0) < 0 && errno == EINTR)
            ;
        fbx_warn("cannot run %s: [Errno %d] %s: '%s'", l->bwrap, e,
                 strerror(e), l->bwrap);
        ns_set(l, 0, 0, 0);
        return -1;
    }
    sbuf out = {0};
    int ok = 0;
    dev_t dev = 0;
    ino_t ino = 0;
    if (read_all(info[0], &out) == 0 && out.n) {
        const char *jerr;
        jval *j = json_parse(out.p, out.n, &jerr);
        jval *cp = j ? json_get(j, "child-pid") : NULL;
        if (cp && cp->t == J_NUM)
            ns_key((pid_t)cp->num, &ok, &dev, &ino);
        json_free(j);
    }
    sb_free(&out);
    close(info[0]);
    if (ok) {
        int ok2;
        dev_t d2;
        ino_t i2;
        ns_key(getpid(), &ok2, &d2, &i2);
        if (ok2 && d2 == dev && i2 == ino)
            ok = 0;     /* not a namespace of its own: serve nobody */
    }
    ns_set(l, ok, dev, ino);
    return pid;
}

/* sc_start's ready, once the stub has reported and before the command
 * runs: bwrap has bound the gates, so their host paths go, where any
 * process of this user could reach them. */
void bw_release(void *arg)
{
    bw_launch *l = arg;
    for (size_t i = 0; i < l->mounts.n; i++) {
        char err[512];
        if (unmount_gate(l->fm, l->mounts.v[i], err, sizeof err) != 0)
            fbx_warn("R1: cannot unmount the gate %s on the host (%s); it "
                     "refuses callers outside the sandbox", l->mounts.v[i],
                     err);
    }
    sv_free(&l->mounts);
    if (l->top) {
        remove_top(l->top);
        free(l->top);
        l->top = NULL;
    }
    if (l->lockfd >= 0) {
        close(l->lockfd);
        l->lockfd = -1;
    }
}

void bw_close(bw_launch *l)
{
    bw_release(l);
    free(l->bwrap);
    free(l->fm);
    free(l->base);
    pthread_mutex_destroy(&l->mu);
    pthread_cond_destroy(&l->cv);
    free(l);
}

/* ---- the stub: the command's first process inside the view ----
 * fusebox _stub SOCK HEX NOFILE [PROBE] -- CMD...: probe PROBE (a
 * sentinel on the first FUSE gate) with a failing execve if given,
 * install the filter the supervisor built, hand over the listener (the
 * supervisor learns our pid from the socket's credentials and takes it
 * with pidfd_getfd), put back the soft fd limit the supervisor raised
 * (NOFILE, or - when it did not) and exec CMD. */
int cmd_stub(int argc, char **argv)
{
    const char *probe = "-";
    char **cmd;
    if (argc >= 5 && strcmp(argv[3], "--") == 0) {
        cmd = argv + 4;
    } else if (argc >= 6 && strcmp(argv[4], "--") == 0) {
        probe = argv[3];
        cmd = argv + 5;
    } else {
        dprintf(2, "libfusebox: cannot start ?: bad stub arguments\n");
        _exit(127);
    }
    const char *nofile = argv[2];
    pid_t parent = getppid();
    int sock = atoi(argv[0]);
    const char *code = argv[1];
    if (strcmp(probe, "-") != 0) {
        char *p = xstrdup(probe);
        char *pa[2] = {p, NULL};
        char *pe[1] = {NULL};
        if (execve(p, pa, pe) != 0) {
            /* always EACCES from the FUSE server */
        }
        free(p);
    }
    if (strcmp(code, "-") != 0) {
        size_t hn = strlen(code);
        size_t n = hn / 2 / sizeof(struct sock_filter);
        struct sock_filter *ins = xcalloc(n ? n : 1, sizeof *ins);
        unsigned char *b = (unsigned char *)ins;
        for (size_t i = 0; i < n * sizeof *ins; i++) {
            unsigned v;
            if (sscanf(code + 2 * i, "%2x", &v) != 1)
                v = 0;
            b[i] = (unsigned char)v;
        }
        struct sock_fprog fp = {(unsigned short)n, ins};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
            int e = errno;
            dprintf(2, "libfusebox: cannot start %s: [Errno %d] "
                    "prctl(NO_NEW_PRIVS): %s\n", cmd[0], e, strerror(e));
            _exit(127);
        }
        int fd = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                              SECCOMP_FILTER_FLAG_NEW_LISTENER, &fp);
        if (fd < 0) {
            int e = errno;
            dprintf(2, "libfusebox: cannot start %s: [Errno %d] "
                    "seccomp(SET_MODE_FILTER): %s\n", cmd[0], e,
                    strerror(e));
            _exit(127);
        }
        char k;
        if (write(sock, &fd, sizeof fd) != sizeof fd
            || read(sock, &k, 1) != 1)
            _exit(127);
        close(fd);
    }
    close(sock);
    if (syscall(SYS_close_range, 3U, ~0U, 0U) != 0)
        for (int i = 3; i < 65536; i++)
            close(i);
    signal(SIGPIPE, SIG_DFL);
    signal(SIGXFSZ, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    /* bwrap's --die-with-parent does not reach us on Ubuntu (the exec
     * into its AppArmor stack clears it); the command dies with bwrap,
     * which dies with the supervisor. */
    prctl(PR_SET_PDEATHSIG, (long)SIGKILL, 0L, 0L, 0L);
    if (getppid() != parent)
        _exit(137);
    if (strcmp(nofile, "-") != 0)
        fbx_nofile_set(strtoull(nofile, NULL, 10));
    execvp(cmd[0], cmd);
    int e = errno;
    dprintf(2, "libfusebox: cannot start %s: [Errno %d] %s\n", cmd[0], e,
            strerror(e));
    _exit(127);
}
