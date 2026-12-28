/* The seccomp rung's supervisor: the worker threads that answer the
 * listener, the launch of the sandboxed command, and the report at its
 * end.  A port of the corresponding part of seccomp.py. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sc.h"

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#ifndef PR_SET_CHILD_SUBREAPER
#define PR_SET_CHILD_SUBREAPER 36
#endif
#ifndef TIOCGDEV
#define TIOCGDEV 0x80045432
#endif

/* ---- workers ---- */

static void *worker_main(void *arg)
{
    sc_worker *w = arg;
    struct seccomp_notif n;
    for (;;) {
        memset(&n, 0, sizeof n);
        if (ioctl(SUP.lfd, SECCOMP_IOCTL_NOTIF_RECV, &n) != 0) {
            int e = errno;
            if (e == EINTR || e == ENOENT)
                continue;
            sc_bug("NOTIF_RECV: %s", strerror(e));
            return NULL;
        }
        double t0 = now_mono();
        sc_req rq;
        memset(&rq, 0, sizeof rq);
        rq.w = w;
        rq.id = n.id;
        rq.tid = (int)n.pid;
        rq.nr = n.data.nr;
        for (int i = 0; i < 6; i++)
            rq.a[i] = n.data.args[i];
        rq.fds = rq.fdbuf;
        rq.capfds = SC_INLINE_FDS;
        rq.native = 1;
        rq.ek = EK_NONE;
        int oc = sc_handle(&rq);
        double dt = now_mono() - t0;
        if (rq.nr >= 0 && rq.nr < SC_NSYS && oc >= 0 && oc < OC_N) {
            w->stats[rq.nr][oc].n++;
            w->stats[rq.nr][oc].t += dt;
        }
    }
}

/* A worker more, started at launch and whenever every worker waits in a
 * call that blocks (sc_park), so the calls that would unblock it are
 * still answered. */
void sc_spawn(void)
{
    sc_worker *w = xcalloc(1, sizeof *w);
    pthread_mutex_lock(&SUP.lock);
    SUP.workers = xrealloc(SUP.workers,
                           (size_t)(SUP.nworkers + 1) * sizeof *SUP.workers);
    SUP.workers[SUP.nworkers++] = w;
    pthread_mutex_unlock(&SUP.lock);
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&w->th, &at, worker_main, w) != 0)
        sc_bug("cannot start a worker thread");
    pthread_attr_destroy(&at);
}

/* ---- supervisor state ---- */

/* The terminals the sandbox starts on, which the supervisor itself holds:
 * its stdio and controlling tty (the descriptor guard lets the sandbox
 * keep using them; R2 grants them).  Returns how many are in out. */
int sc_own_ttys(dev_t *out, int max)
{
    int n = 0;
    for (int fd = 0; fd < 3; fd++) {
        unsigned int d = 0;
        if (ioctl(fd, TIOCGDEV, &d) == 0 && n < max)
            out[n++] = d;
    }
    char buf[1024], *f[8];
    long nr = 0;
    if (sc_stat_fields("/proc/self/stat", f, 8, buf, sizeof buf) > 4)
        nr = strtol(f[4], NULL, 10);
    if (nr && n < max) {
        int seen = 0;
        for (int i = 0; i < n; i++)
            seen |= out[i] == (dev_t)nr;
        if (!seen)
            out[n++] = (dev_t)nr;
    }
    return n;
}

static void own_ttys(void)
{
    SUP.nttys = sc_own_ttys(SUP.ttys, 64);
}

static void sup_init(fbx_opts *o, broker *b)
{
    SUP.mode = o->mode;
    SUP.check = strcmp(o->mode, "check") == 0;
    SUP.cont_mode = strcmp(o->mode, "continue") == 0;
    SUP.trap_read = o->trap_read;
    SUP.gate_reads = o->gate_reads;
    SUP.guard = o->guard;
    SUP.trap_exec = o->trap_exec;
    SUP.host_paths = o->host_paths;
    SUP.kernel_ok = o->kernel_ok;
    pthread_mutex_init(&SUP.lock, NULL);
    own_ttys();
    struct stat st;
    SUP.proc_dev = stat("/proc", &st) == 0 ? st.st_dev : 0;
    SUP.pid = getpid();
    snprintf(SUP.selfdir, sizeof SUP.selfdir, "/proc/%d", (int)SUP.pid);
    SUP.root = 0;
    SUP.b = b;
    SUP.rootfd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    SUP.lfd = -1;
    SUP.ndenied = 0;
    SUP.uid = getuid();
    dis_init(&SUP.written);
    dis_init(&SUP.fuse_inos);
    dis_init(&SUP.bound);
    SUP.has_since = o->fresh_since >= 0;
    SUP.since = o->fresh_since;
    for (size_t i = 0; i < o->fuse_exec_dirs.n; i++) {
        const char *d = o->fuse_exec_dirs.v[i];
        int n = (int)strlen(d);
        while (n > 0 && d[n - 1] == '/')
            n--;
        sv_pushn(&SUP.fuse_exec, xasprintf("%.*s/", n, d));
    }
    for (size_t i = 0; i < o->native_exec_dirs.n; i++) {
        const char *d = o->native_exec_dirs.v[i];
        int n = (int)strlen(d);
        while (n > 0 && d[n - 1] == '/')
            n--;
        sv_pushn(&SUP.native_exec, xasprintf("%.*s/", n, d));
    }
    for (size_t i = 0; i < o->exec_files.n; i++)
        sv_push(&SUP.exec_files, o->exec_files.v[i]);
    sc_register_files();
    sc_register_proc();
}

/* ---- launch ---- */

/* Whether the kernel can answer a call with an fd in one step
 * (SECCOMP_ADDFD_FLAG_SEND): a bogus request fails with EINVAL only
 * where the flag is unknown. */
int sc_addfd_send(int lfd)
{
    if (getenv("LVSB_NO_ADDFD_SEND"))
        return 0;
    struct seccomp_notif_addfd a;
    memset(&a, 0, sizeof a);
    a.flags = SECCOMP_ADDFD_FLAG_SEND;
    a.srcfd = 0xffffffffu;
    if (ioctl(lfd, SECCOMP_IOCTL_NOTIF_ADDFD, &a) >= 0)
        return 1;
    return errno != EINVAL;
}

/* A read that also takes the writer's pid from its credentials
 * (SO_PASSCRED), when one came with it. */
static ssize_t read_cred(int sock, char *buf, size_t n, pid_t *pid)
{
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(sizeof(struct ucred))];
    } u;
    struct iovec iov;
    struct msghdr m;
    iov.iov_base = buf;
    iov.iov_len = n;
    memset(&m, 0, sizeof m);
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.b;
    m.msg_controllen = sizeof u.b;
    ssize_t r = recvmsg(sock, &m, 0);
    struct cmsghdr *c = r > 0 ? CMSG_FIRSTHDR(&m) : NULL;
    if (c && c->cmsg_level == SOL_SOCKET
        && c->cmsg_type == SCM_CREDENTIALS) {
        struct ucred uc;
        memcpy(&uc, CMSG_DATA(c), sizeof uc);
        *pid = uc.pid;
    }
    return r;
}

/* The child's listener fd, copied out of it with pidfd_getfd once it has
 * written the number; "K" lets the child go on.  -2: check refused it
 * and the child was killed.  pid 0: the writer is not our child (bwrap's
 * stub) and the socket's credentials name it.  ready runs after the
 * check, before the child goes on. */
static int take_fd(int sock, pid_t pid, int (*check)(int),
                   void (*ready)(void *), void *rarg)
{
    int num = -1;
    size_t got = 0;
    while (got < sizeof num) {
        ssize_t r = pid > 0
                    ? read(sock, (char *)&num + got, sizeof num - got)
                    : read_cred(sock, (char *)&num + got, sizeof num - got,
                                &pid);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    if (pid <= 0)
        return -1;
    int p = (int)syscall(SYS_pidfd_open, pid, 0);
    if (p < 0)
        return -1;
    int fd = (int)syscall(SYS_pidfd_getfd, p, num, 0);
    close(p);
    if (fd >= 0 && check && !check(fd)) {
        kill(pid, SIGKILL);
        close(fd);
        return -2;
    }
    if (fd < 0) {
        kill(pid, SIGKILL);
        return -1;
    }
    if (ready)
        ready(rarg);
    if (write(sock, "K", 1) != 1)
        fbx_dbg("cannot release the child: %s", strerror(errno));
    return fd;
}

static void child_fail(const char *argv0, const char *what)
{
    int e = errno;
    dprintf(2, "libfusebox: cannot start %s: %s%s[Errno %d] %s\n", argv0,
            what, *what ? ": " : "", e, strerror(e));
    _exit(127);
}

static void child(int sock, int other, const sc_prog *prog, char **argv,
                  void (*prep)(void *), void *arg)
{
    close(other);
    if (prep)
        prep(arg);
    if (prog) {
        struct sock_fprog fp;
        fp.len = (unsigned short)prog->n;
        fp.filter = prog->insns;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0)
            child_fail(argv[0], "prctl(NO_NEW_PRIVS)");
        int fd = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                              SECCOMP_FILTER_FLAG_NEW_LISTENER, &fp);
        if (fd < 0)
            child_fail(argv[0], "seccomp(SET_MODE_FILTER)");
        char k;
        if (write(sock, &fd, sizeof fd) != sizeof fd || read(sock, &k, 1) != 1)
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
    fbx_nofile_restore();
    execvp(argv[0], argv);
    child_fail(argv[0], "");
}

/* Starts the command under the filter and the workers answering it.
 * prep runs in the child before the filter (the fuse rung's mounts).
 * launch, when given, starts the command another way (R1 through bwrap,
 * whose stub does what child does) and returns the pid to reap; ready
 * runs once the listener is ours, before the command does.  launch gets
 * larg and ready gets rarg.  Returns the pid to reap, or -1 when nothing
 * runs. */
pid_t sc_start(fbx_opts *o, broker *b, void (*prep)(void *), void *arg,
               int trap_files, double *t0,
               pid_t (*launch)(void *, int, const sc_prog *), void *larg,
               void (*ready)(void *), void *rarg)
{
    fbx_nofile_raise();
    sup_init(o, b);
    sc_prog prog = {0};
    const sc_prog *pp = NULL;
    *t0 = now_wall();
    if (strcmp(o->mode, "none") != 0) {
        uint32_t action = strcmp(o->mode, "allow") == 0
                              ? SECCOMP_RET_ALLOW : SECCOMP_RET_USER_NOTIF;
        if (sc_build_filter(&prog, action, o->trap_exec, o->trap_read,
                            trap_files) != 0) {
            fbx_warn("cannot build the seccomp filter");
            return -1;
        }
        pp = &prog;
    }
    prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L);
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        fbx_warn("socketpair: %s", strerror(errno));
        free(prog.insns);
        return -1;
    }
    *t0 = now_wall();
    fflush(NULL);
    pid_t pid, stub;
    if (launch) {
        int one = 1;
        setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
        pid = launch(larg, sv[1], pp);
        stub = 0;
    } else {
        pid = stub = fork();
        if (pid == 0)
            child(sv[1], sv[0], pp, o->cmd, prep, arg);
        if (pid < 0)
            fbx_warn("fork: %s", strerror(errno));
    }
    close(sv[1]);
    if (pid < 0) {
        close(sv[0]);
        free(prog.insns);
        return -1;
    }
    SUP.root = pid;
    signal(SIGINT, SIG_IGN);
    if (pp) {
        int emulate = strcmp(o->mode, "emulate") == 0
                      && (trap_files || o->trap_read);
        SUP.lfd = take_fd(sv[0], stub, emulate ? sc_addfd_send : NULL,
                          ready, rarg);
        if (SUP.lfd == -2)
            fbx_warn("this kernel cannot answer a call with an fd in one "
                     "step (SECCOMP_ADDFD_FLAG_SEND, Linux 5.14+), which %s "
                     "needs", trap_files
                     ? "performing the command's file calls"
                     : "gating reads outside the fuse rung's view (home, "
                       "the working directory, --write and --gate trees)");
        if (SUP.lfd < 0) {
            close(sv[0]);
            free(prog.insns);
            int st;
            while (waitpid(-1, &st, 0) > 0 || errno == EINTR)
                ;
            return -1;
        }
        int n = o->threads > 1 ? o->threads : 1;
        for (int i = 0; i < n; i++)
            sc_spawn();
    }
    close(sv[0]);
    free(prog.insns);
    return pid;
}

/* ---- returning when the command does ----
 *
 * A shell returns when its command exits, while what the command started
 * in the background (a server, nohup make &) goes on.  So does a run: a
 * front process, the caller's child, exits with the command's status as
 * soon as the command itself exits; the supervisor, its child, stays to
 * sandbox what is left and ends with it.  FUSEBOX_WAIT=all waits for the
 * whole tree instead. */

static int front_fd = -1;     /* supervisor: the status pipe to the front */
static pid_t front_back;      /* front: the supervisor */

static void front_fwd(int sig)
{
    kill(front_back, sig);
}

/* Called before anything starts (no thread yet): returns in the
 * supervisor; the front never returns. */
void sc_front(void)
{
    const char *w = getenv("FUSEBOX_WAIT");
    if (w && !strcmp(w, "all"))
        return;
    int p[2];
    if (pipe2(p, O_CLOEXEC) != 0)
        return;
    fflush(NULL);
    pid_t front = getpid();
    pid_t back = fork();
    if (back < 0) {
        close(p[0]);
        close(p[1]);
        return;
    }
    if (back == 0) {
        close(p[0]);
        front_fd = p[1];
        /* until the command exits, killing the front kills us, as killing
         * the caller's child did before */
        prctl(PR_SET_PDEATHSIG, (long)SIGKILL, 0L, 0L, 0L);
        if (getppid() != front)
            _exit(137);
        return;
    }
    close(p[1]);
    front_back = back;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = front_fwd;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
    signal(SIGINT, SIG_IGN);     /* as the supervisor: the command gets it */
    unsigned char c;
    ssize_t r;
    while ((r = read(p[0], &c, 1)) < 0 && errno == EINTR)
        ;
    if (r == 1)
        _exit(c);
    int st = 0;
    while (waitpid(back, &st, 0) < 0 && errno == EINTR)
        ;
    _exit(WIFSIGNALED(st) ? 128 + WTERMSIG(st) : WEXITSTATUS(st));
}

/* Hands the code to the front and lets go of the caller's stdio, so the
 * caller sees EOF once the command's own processes close it. */
static void release_front(int code)
{
    fflush(NULL);
    prctl(PR_SET_PDEATHSIG, 0L, 0L, 0L, 0L);
    unsigned char c = (unsigned char)code;
    if (write(front_fd, &c, 1) < 0) {
        /* the front is gone: nobody waits for the code */
    }
    close(front_fd);
    front_fd = -1;
    int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nul < 0)
        return;
    for (int i = 0; i < 3; i++)
        dup2(nul, i);
    close(nul);
}

/* Counters summed over the workers at one moment: per-call stats in a
 * session are the difference between two of these. */
struct sc_snap {
    long n[SC_NSYS][OC_N];
    double t[SC_NSYS][OC_N];
    long denied;
    int nworkers;
};

typedef struct agg { int nr, oc; long n; double t; } agg;

static int agg_cmp(const void *x, const void *y)
{
    const agg *a = x, *b = y;
    if (a->n != b->n)
        return a->n < b->n ? 1 : -1;
    if (a->nr != b->nr)
        return a->nr - b->nr;
    return a->oc - b->oc;
}

static const char *nr_name(int nr, char *tmp, size_t sz)
{
    const char *s = sc_sysname(nr);
    if (s)
        return s;
    snprintf(tmp, sz, "%d", nr);
    return tmp;
}

sc_snap *sc_snap_take(void)
{
    sc_snap *s = xcalloc(1, sizeof *s);
    pthread_mutex_lock(&SUP.lock);
    s->nworkers = SUP.nworkers;
    for (int i = 0; i < SUP.nworkers; i++)
        for (int nr = 0; nr < SC_NSYS; nr++)
            for (int oc = 0; oc < OC_N; oc++) {
                s->n[nr][oc] += SUP.workers[i]->stats[nr][oc].n;
                s->t[nr][oc] += SUP.workers[i]->stats[nr][oc].t;
            }
    s->denied = SUP.ndenied;
    pthread_mutex_unlock(&SUP.lock);
    return s;
}

typedef struct tally {
    agg *ag;
    int na, nw;
    long total, denied;
    double busy;
} tally;

/* What the counters gained since base (since the start without one). */
static void collect(const sc_snap *base, tally *ty)
{
    sc_snap *now = sc_snap_take();
    memset(ty, 0, sizeof *ty);
    ty->nw = now->nworkers;
    for (int nr = 0; nr < SC_NSYS; nr++)
        for (int oc = 0; oc < OC_N; oc++) {
            long n = now->n[nr][oc] - (base ? base->n[nr][oc] : 0);
            double t = now->t[nr][oc] - (base ? base->t[nr][oc] : 0);
            if (n <= 0)
                continue;
            ty->ag = xrealloc(ty->ag, (size_t)(ty->na + 1) * sizeof *ty->ag);
            ty->ag[ty->na].nr = nr;
            ty->ag[ty->na].oc = oc;
            ty->ag[ty->na].n = n;
            ty->ag[ty->na++].t = t;
            ty->total += n;
            ty->busy += t;
        }
    ty->denied = now->denied - (base ? base->denied : 0);
    free(now);
    if (ty->na > 1)
        qsort(ty->ag, (size_t)ty->na, sizeof *ty->ag, agg_cmp);
}

/* The stats file's JSON line; decisions and bugs are the whole run's. */
static void stats_line(const tally *ty, double wall, const char *rung,
                       const char *dec, sbuf *j)
{
    char tmp[16];
    const char *label = getenv("LVSB_LABEL");
    pthread_mutex_lock(&SUP.lock);
    int nbugs = (int)SUP.bugs.n;
    pthread_mutex_unlock(&SUP.lock);
    sb_puts(j, "{\"rung\": ");
    sb_json_str(j, rung);
    sb_puts(j, ", \"mode\": ");
    sb_json_str(j, SUP.mode);
    sb_printf(j, ", \"trap_read\": %s, \"threads\": %d, \"wall\": %.6f, "
              "\"notifications\": %ld, \"handler_s\": %.6f, "
              "\"denied\": %ld, \"bugs\": %d, \"decisions\": ",
              SUP.trap_read ? "true" : "false", ty->nw, wall, ty->total,
              ty->busy, ty->denied, nbugs);
    sb_puts(j, dec && *dec ? dec : "{}");
    sb_puts(j, ", \"per\": {");
    for (int i = 0; i < ty->na; i++) {
        char key[64];
        snprintf(key, sizeof key, "%s/%s",
                 nr_name(ty->ag[i].nr, tmp, sizeof tmp),
                 sc_oc_name[ty->ag[i].oc]);
        if (i)
            sb_puts(j, ", ");
        sb_json_str(j, key);
        sb_printf(j, ": [%ld, %.9f]", ty->ag[i].n, ty->ag[i].t);
    }
    sb_puts(j, "}, \"label\": ");
    sb_json_str(j, label ? label : "");
    sb_puts(j, "}\n");
}

void sc_stats_json(const sc_snap *base, double wall, const char *rung,
                   sbuf *out)
{
    tally ty;
    collect(base, &ty);
    sbuf dec = {0};
    broker_summary(SUP.b, &dec);
    stats_line(&ty, wall, rung, sb_str(&dec), out);
    sb_free(&dec);
    free(ty.ag);
}

static void report(double wall, const char *out, const char *rung)
{
    tally ty;
    collect(NULL, &ty);
    char tmp[16];
    fprintf(stderr, "libfusebox: rung=%s mode=%s%s threads=%d wall=%.3fs "
            "notifications=%ld handler=%.3fs denied=%ld\n", rung, SUP.mode,
            SUP.trap_read ? "+read" : "", ty.nw, wall, ty.total, ty.busy,
            ty.denied);
    for (int i = 0; i < ty.na; i++)
        fprintf(stderr, "libfusebox:   %-12s %-8s %8ld  %7.1f us\n",
                nr_name(ty.ag[i].nr, tmp, sizeof tmp),
                sc_oc_name[ty.ag[i].oc], ty.ag[i].n,
                1e6 * ty.ag[i].t / (double)ty.ag[i].n);
    sbuf dec = {0};
    broker_summary(SUP.b, &dec);
    fprintf(stderr, "libfusebox: decisions %s\n", sb_str(&dec));
    pthread_mutex_lock(&SUP.lock);
    for (size_t i = 0; i < (size_t)SUP.bugs.n; i++)
        fprintf(stderr, "libfusebox: BUG %s\n", SUP.bugs.v[i]);
    pthread_mutex_unlock(&SUP.lock);
    if (out && *out) {
        sbuf j = {0};
        stats_line(&ty, wall, rung, sb_str(&dec), &j);
        FILE *f = fopen(out, "a");
        if (!f) {
            fbx_warn("cannot write %s: %s", out, strerror(errno));
        } else {
            fputs(sb_str(&j), f);
            fclose(f);
        }
        sb_free(&j);
    }
    sb_free(&dec);
    free(ty.ag);
}


static int finish_code(fbx_opts *o, int st, double t0, const char *rung)
{
    double wall = now_wall() - t0;
    if (o->verbose || o->stats)
        report(wall, o->stats_file, rung);
    if (WIFSIGNALED(st))
        return 128 + WTERMSIG(st);
    return WEXITSTATUS(st);
}

/* Waits for every process left in the tree (the supervisor is their
 * subreaper), reports, and turns the command's status into ours
 * (128+signal for a signal, as a shell does).  With a front, the report
 * and the code go out as soon as the command itself exits. */
int sc_finish(fbx_opts *o, pid_t pid, double t0, const char *rung)
{
    umask(0);
    int status = 0, st, code = -1;
    for (;;) {
        pid_t p = waitpid(-1, &st, 0);
        if (p < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (p != pid)
            continue;
        status = st;
        if (front_fd >= 0) {
            code = finish_code(o, status, t0, rung);
            release_front(code);
        }
    }
    return code >= 0 ? code : finish_code(o, status, t0, rung);
}

int sc_run(fbx_opts *o, broker *b)
{
    double t0;
    pid_t pid = sc_start(o, b, NULL, NULL, 1, &t0, NULL, NULL, NULL, NULL);
    if (pid < 0) {
        fbx_warn("sandbox setup failed; nothing ran");
        return 126;
    }
    return sc_finish(o, pid, t0, "seccomp");
}
