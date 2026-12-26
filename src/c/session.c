/* session.c -- fusebox sessions: one R1 view kept for many commands.
 *
 * `session start` forks a daemon that builds the view once, with a zygote
 * (this binary's hidden _zygote) running inside it, and listens on
 * <dir>/<id>.sock.  `session exec` hands the daemon a command with its
 * stdio fds; the zygote starts it in the view and the client exits with
 * its status, so a caller only prefixes its command.  `session stop` kills
 * what is left and reports the session.  Approvals, fresh_since and the
 * directories an exec adds hold for the rest of the session; an exec's
 * --write also forgets the denials answered so far under it.  Should the
 * daemon die, a watchdog kills whatever still runs in the sandbox.
 *
 * A call ends when its whole process tree has (as exec waits for every
 * process left), so background processes do not outlive their call yet.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "fusebox.h"
#include "util.h"

#ifndef PR_SET_CHILD_SUBREAPER
#define PR_SET_CHILD_SUBREAPER 36
#endif

extern char **environ;

#define FR_MAX (16u << 20)       /* largest frame payload */
#define FR_FDS 4                 /* most fds a frame carries */

/* ---- frames: u32 payload length (host order: both ends are this binary
 * on one host), a type byte, the payload; fds ride on the header. ---- */

static int sock_put_all(int fd, const void *p, size_t n)
{
    const char *c = p;
    while (n) {
        ssize_t r = send(fd, c, n, MSG_NOSIGNAL);
        if (r < 0 && errno == ENOTSOCK)
            r = write(fd, c, n);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        c += r;
        n -= (size_t)r;
    }
    return 0;
}

static int read_all(int fd, void *p, size_t n)
{
    char *c = p;
    while (n) {
        ssize_t r = read(fd, c, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            if (!r)
                errno = EPIPE;
            return -1;
        }
        c += r;
        n -= (size_t)r;
    }
    return 0;
}

static int send_frame(int fd, char type, const void *p, size_t n,
                      const int *fds, int nfds)
{
    unsigned char h[5];
    uint32_t len = (uint32_t)n;
    memcpy(h, &len, 4);
    h[4] = (unsigned char)type;
    struct iovec iov;
    iov.iov_base = h;
    iov.iov_len = sizeof h;
    struct msghdr mh;
    union {
        struct cmsghdr c;
        char b[CMSG_SPACE(FR_FDS * sizeof(int))];
    } cm;
    memset(&mh, 0, sizeof mh);
    memset(&cm, 0, sizeof cm);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    if (nfds > 0) {
        mh.msg_control = cm.b;
        mh.msg_controllen = CMSG_SPACE((size_t)nfds * sizeof(int));
        struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN((size_t)nfds * sizeof(int));
        memcpy(CMSG_DATA(c), fds, (size_t)nfds * sizeof(int));
    }
    ssize_t r;
    do
        r = sendmsg(fd, &mh, MSG_NOSIGNAL);
    while (r < 0 && errno == EINTR);
    if (r < 0)
        return -1;
    if ((size_t)r < sizeof h && sock_put_all(fd, h + r, sizeof h - (size_t)r))
        return -1;
    return n ? sock_put_all(fd, p, n) : 0;
}

/* 1 with a frame (*p malloc'd and NUL-terminated), 0 at EOF before one,
 * -1 on an error (a short frame too). */
static int recv_frame(int fd, char *type, char **p, size_t *n, int *fds,
                      int *nfds)
{
    unsigned char h[5];
    size_t got = 0;
    int nf = 0;
    while (got < sizeof h) {
        struct iovec iov;
        iov.iov_base = h + got;
        iov.iov_len = sizeof h - got;
        union {
            struct cmsghdr c;
            char b[CMSG_SPACE(FR_FDS * sizeof(int))];
        } cm;
        struct msghdr mh;
        memset(&mh, 0, sizeof mh);
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = cm.b;
        mh.msg_controllen = sizeof cm.b;
        ssize_t r = recvmsg(fd, &mh, MSG_CMSG_CLOEXEC);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            if (!r && !got && !nf)
                return 0;
            goto fail;
        }
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c;
             c = CMSG_NXTHDR(&mh, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
                continue;
            int k = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            for (int i = 0; i < k; i++) {
                int v;
                memcpy(&v, CMSG_DATA(c) + (size_t)i * sizeof(int), sizeof v);
                if (nf < FR_FDS)
                    fds[nf++] = v;
                else
                    close(v);
            }
        }
        got += (size_t)r;
    }
    uint32_t len;
    memcpy(&len, h, 4);
    if (len > FR_MAX) {
        errno = EMSGSIZE;
        goto fail;
    }
    char *b = xmalloc((size_t)len + 1);
    if (len && read_all(fd, b, len)) {
        free(b);
        goto fail;
    }
    b[len] = 0;
    *type = (char)h[4];
    *p = b;
    *n = len;
    *nfds = nf;
    return 1;
fail:
    for (int i = 0; i < nf; i++)
        close(fds[i]);
    *nfds = 0;
    return -1;
}

/* A payload item: a tag byte, the value, a NUL. */
static void put_item(sbuf *b, char tag, const char *v)
{
    sb_add(b, &tag, 1);
    sb_add(b, v, strlen(v) + 1);
}

/* What an exec asks for: c cwd, u umask (octal), a arg, e env entry,
 * w writable dir, g gated dir. */
typedef struct req {
    const char *cwd;
    mode_t mask;
    char **argv, **envp;
    int nargv, nenvp;
    strvec write, gate;
} req;

static void push_ptr(char ***v, int *n, const char *s)
{
    *v = xrealloc(*v, (size_t)(*n + 2) * sizeof **v);
    (*v)[(*n)++] = (char *)s;
    (*v)[*n] = NULL;
}

/* Items point into p, which must outlive q. */
static void parse_req(const char *p, size_t n, req *q)
{
    memset(q, 0, sizeof *q);
    q->mask = 022;
    push_ptr(&q->argv, &q->nargv, NULL);
    q->nargv = 0;
    push_ptr(&q->envp, &q->nenvp, NULL);
    q->nenvp = 0;
    for (const char *s = p; s < p + n; s += strlen(s) + 1) {
        const char *v = s + 1;
        switch (*s) {
        case 'c': q->cwd = v; break;
        case 'u': q->mask = (mode_t)strtoul(v, NULL, 8) & 0777; break;
        case 'a': push_ptr(&q->argv, &q->nargv, v); break;
        case 'e': push_ptr(&q->envp, &q->nenvp, v); break;
        case 'w': sv_push(&q->write, v); break;
        case 'g': sv_push(&q->gate, v); break;
        default: break;
        }
    }
}

static void free_req(req *q)
{
    free(q->argv);
    free(q->envp);
    sv_free(&q->write);
    sv_free(&q->gate);
}

static void close_from(int lo)
{
    if (syscall(SYS_close_range, (unsigned)lo, ~0U, 0U) != 0)
        for (int fd = lo; fd < 1024; fd++)
            close(fd);
}

/* 1 when pid has anc among its ancestors, 0 when not, -1 when its
 * ancestry cannot be read (it is gone). */
static int descends(pid_t pid, pid_t anc)
{
    for (int depth = 0; depth < 128 && pid > 1; depth++) {
        char path[64], buf[512];
        snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return -1;
        ssize_t r = read(fd, buf, sizeof buf - 1);
        close(fd);
        if (r <= 0)
            return -1;
        buf[r] = 0;
        char *e = strrchr(buf, ')');
        int ppid;
        if (!e || sscanf(e + 1, " %*c %d", &ppid) != 1)
            return -1;
        if (ppid == anc)
            return 1;
        pid = ppid;
    }
    return 0;
}

static int id_ok(const char *id)
{
    size_t n = strlen(id);
    if (!n || n > 64 || id[0] == '.' || id[0] == '-')
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

/* $FUSEBOX_SESSION_DIR, else /tmp/fusebox-<uid>: ours and private. */
static char *session_dir(int create, char *err, size_t n)
{
    const char *e = getenv("FUSEBOX_SESSION_DIR");
    char *d = e && *e ? xstrdup(e)
                      : xasprintf("/tmp/fusebox-%u", (unsigned)getuid());
    if (create && mkdir(d, 0700) != 0 && errno != EEXIST) {
        snprintf(err, n, "%s: %s", d, strerror(errno));
        free(d);
        return NULL;
    }
    struct stat st;
    if (lstat(d, &st) != 0) {
        snprintf(err, n, "%s: %s", d, strerror(errno));
        free(d);
        return NULL;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != getuid() ||
        (st.st_mode & 077)) {
        snprintf(err, n, "%s: not a private directory of ours (want mode "
                 "0700, owner uid %u)", d, (unsigned)getuid());
        free(d);
        return NULL;
    }
    return d;
}

static int sock_connect(const char *path)
{
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof a.sun_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    strcpy(a.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

/* ---- the zygote: inside the view, under the session's seccomp filter ---- */

static const int FWD_SIGS[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGPIPE, 0};

/* One call: the leader (own process group, subreaper of the command's
 * tree) reports its pid, runs the command, reports the command's wait
 * status on fds[3] as soon as the command exits, and stays until every
 * process of the tree is gone (fds[3] closes then): the daemon ends the
 * call at the status, or at the close with FUSEBOX_WAIT=all. */
static _Noreturn void leader(const char *p, size_t n, const int *fds)
{
    int st = fds[3];
    signal(SIGCHLD, SIG_DFL);
    setpgid(0, 0);
    prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L);
    for (int i = 0; FWD_SIGS[i]; i++)
        signal(FWD_SIGS[i], SIG_IGN);
    dprintf(st, "p %d\n", (int)getpid());
    req q;
    parse_req(p, n, &q);
    pid_t c = q.nargv ? fork() : -1;
    if (c == 0) {
        sigset_t none;
        for (int i = 0; FWD_SIGS[i]; i++)
            signal(FWD_SIGS[i], SIG_DFL);
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        for (int i = 0; i < 3; i++)
            if (dup2(fds[i], i) < 0)
                _exit(126);
        close_from(3);
        umask(q.mask);
        if (q.cwd && chdir(q.cwd) != 0) {
            dprintf(2, "fusebox session: cd %s: %s\n", q.cwd,
                    strerror(errno));
            _exit(126);
        }
        environ = q.envp;
        execvp(q.argv[0], q.argv);
        int e = errno;
        dprintf(2, "fusebox session: %s: %s\n", q.argv[0], strerror(e));
        _exit(e == ENOENT ? 127 : 126);
    }
    for (int i = 0; i < 3; i++)
        close(fds[i]);
    close(0);
    int status = 126 << 8, w, told = 0;
    for (;;) {
        pid_t x = waitpid(-1, &w, 0);
        if (x < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (x == c) {
            status = w;
            dprintf(st, "x %d\n", status);
            told = 1;
        }
    }
    if (!told)
        dprintf(st, "x %d\n", status);
    _exit(0);
}

/* Reads calls from fd 0 (the daemon's control socket) and forks a leader
 * for each; exits when the daemon goes. */
int cmd_zygote(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    signal(SIGCHLD, SIG_IGN);    /* the kernel reaps the leaders */
    for (;;) {
        char t, *p;
        size_t n;
        int fds[FR_FDS], nf;
        int k = recv_frame(0, &t, &p, &n, fds, &nf);
        if (k <= 0)
            _exit(0);
        if (t == 'E' && nf == 4) {
            pid_t l = fork();
            if (l == 0)
                leader(p, n, fds);
            if (l < 0)
                dprintf(fds[3], "x %d\n", 126 << 8);
        }
        for (int i = 0; i < nf; i++)
            close(fds[i]);
        free(p);
    }
}

/* ---- the daemon: holds the view, its server and the calls ---- */

typedef struct client {
    int fd;                      /* -1 once the client is gone */
    int running;                 /* an exec in flight */
    int st;                      /* its leader's status pipe */
    pid_t leader;                /* 0 until the leader reports */
    int pend;                    /* signal for the leader once known */
    int gone;                    /* to be freed */
    long nr;
    double t0;
    sc_snap *base;
    sbuf out;                    /* what the leader said */
    char *what;                  /* the command, for the log */
    struct client *next;
} client;

static struct {
    const char *id, *sock;
    fbx_opts *o;
    broker *b;
    r1run *r;
    int lfd, ctl, dead;
    double t0;
    long ncalls;
    client *cl;
    int wait_all;                /* FUSEBOX_WAIT=all: a call ends with its tree */
} S = {NULL, NULL, NULL, NULL, NULL, -1, -1, 0, 0, 0, NULL, 0};

static void slog(const char *fmt, ...) FBX_ATTR_FMT(1, 2);
static void slog(const char *fmt, ...)
{
    char ts[32];
    time_t now = time(NULL);
    struct tm tm;
    strftime(ts, sizeof ts, "%H:%M:%S", localtime_r(&now, &tm));
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%s fusebox session %s: ", ts, S.id ? S.id : "?");
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static void reap_nohang(void)
{
    int st;
    while (waitpid(-1, &st, WNOHANG) > 0)
        ;
}

/* SIGKILLs every process below the daemon until none is left (or 2 s). */
static void kill_tree(void)
{
    pid_t me = getpid();
    for (int round = 0; round < 100; round++) {
        int n = 0;
        DIR *d = opendir("/proc");
        struct dirent *e;
        while (d && (e = readdir(d))) {
            char *end;
            long p = strtol(e->d_name, &end, 10);
            if (*end || p <= 1 || p == me)
                continue;
            if (descends((pid_t)p, me) == 1) {
                kill((pid_t)p, SIGKILL);
                n++;
            }
        }
        if (d)
            closedir(d);
        reap_nohang();
        if (!n)
            return;
        poll(NULL, 0, 20);
    }
}

/* Our uid, and not a process of the session: what runs in it can reach
 * the socket through /proc/<daemon>/root. */
static int peer_ok(int fd)
{
    struct ucred uc;
    socklen_t l = sizeof uc;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc, &l) != 0)
        return 0;
    return uc.uid == getuid() && descends(uc.pid, getpid()) == 0;
}

static void reply(client *c, char type, const char *a, const char *json)
{
    if (c->fd < 0)
        return;
    sbuf pl = {0};
    sb_puts(&pl, a);
    if (json) {
        sb_add(&pl, "", 1);
        sb_puts(&pl, json);
    }
    if (send_frame(c->fd, type, pl.p, pl.n, NULL, 0) != 0)
        slog("cannot answer a client: %s", strerror(errno));
    sb_free(&pl);
}

static void drop(client *c)
{
    if (c->fd >= 0)
        close(c->fd);
    if (c->st >= 0)
        close(c->st);
    c->fd = c->st = -1;
    c->running = 0;
    c->gone = 1;
}

/* The call's process group, once its leader is known to be ours. */
static void signal_call(client *c, int sig)
{
    if (!c->leader) {
        if (!c->pend || sig == SIGKILL)
            c->pend = sig;
        return;
    }
    if (descends(c->leader, getpid()) == 1)
        kill(-c->leader, sig);
}

static void start_call(client *c, const char *p, size_t n, int *fds, int nf)
{
    req q;
    char err[PATH_MAX + 128];
    int ok = 0, sp[2] = {-1, -1};
    parse_req(p, n, &q);
    if (S.dead)
        snprintf(err, sizeof err, "the session's sandbox is gone");
    else if (nf != 3)
        snprintf(err, sizeof err, "no stdio fds came with the call");
    else if (!q.nargv)
        snprintf(err, sizeof err, "no command");
    else
        ok = 1;
    for (size_t i = 0; ok && i < q.gate.n; i++)
        ok = !r1_session_gate(S.r, q.gate.v[i], 0, err, sizeof err);
    for (size_t i = 0; ok && i < q.write.n; i++)
        ok = !r1_session_gate(S.r, q.write.v[i], 1, err, sizeof err);
    /* as exec gates its cwd when it may write there */
    if (ok && q.cwd && strcmp(q.cwd, "/") && access(q.cwd, W_OK) == 0) {
        char e2[PATH_MAX + 128];
        if (r1_session_gate(S.r, q.cwd, 0, e2, sizeof e2))
            slog("cwd left as it is: %s", e2);
    }
    if (ok && pipe2(sp, O_CLOEXEC) != 0) {
        snprintf(err, sizeof err, "pipe: %s", strerror(errno));
        ok = 0;
    }
    if (ok) {
        int f[4] = {fds[0], fds[1], fds[2], sp[1]};
        c->base = sc_snap_take();
        c->t0 = now_wall();
        if (send_frame(S.ctl, 'E', p, n, f, 4) != 0) {
            snprintf(err, sizeof err, "the session's sandbox is gone");
            free(c->base);
            c->base = NULL;
            close(sp[0]);
            ok = 0;
        }
        close(sp[1]);
    }
    for (int i = 0; i < nf; i++)
        close(fds[i]);
    if (ok) {
        c->running = 1;
        c->st = sp[0];
        c->nr = ++S.ncalls;
        c->what = xstrdup(q.argv[0]);
    } else {
        slog("refused a call: %s", err);
        reply(c, '!', err, NULL);
        drop(c);
    }
    free_req(&q);
}

static void finish_call(client *c)
{
    const char *o = sb_str(&c->out);
    const char *x = !strncmp(o, "x ", 2) ? o : strstr(o, "\nx ");
    int code = 137;              /* the leader died without a word */
    if (x) {
        int w = atoi(x + (*x == '\n' ? 3 : 2));
        code = WIFSIGNALED(w) ? 128 + WTERMSIG(w) : WEXITSTATUS(w);
    }
    double wall = now_wall() - c->t0;
    sbuf j = {0};
    sc_stats_json(c->base, wall, "fuse", &j);
    char a[16];
    snprintf(a, sizeof a, "%d", code);
    reply(c, 'X', a, sb_str(&j));
    slog("call %ld: %s -> %d (%.3f s)", c->nr, c->what, code, wall);
    sb_free(&j);
    sb_free(&c->out);
    free(c->base);
    free(c->what);
    c->base = NULL;
    c->what = NULL;
    drop(c);
}

static void read_status(client *c)
{
    char buf[256];
    ssize_t r = read(c->st, buf, sizeof buf);
    if (r < 0 && (errno == EINTR || errno == EAGAIN))
        return;
    if (r <= 0) {
        finish_call(c);
        return;
    }
    sb_add(&c->out, buf, (size_t)r);
    const char *o = sb_str(&c->out);
    if (!c->leader && !strncmp(o, "p ", 2) && strchr(o, '\n')) {
        c->leader = (pid_t)atoi(o + 2);
        if (c->pend) {
            int s = c->pend;
            c->pend = 0;
            signal_call(c, s);
        }
    }
    /* The call ends with its command, as a shell's does; what the command
     * left in the background goes on in the session. */
    const char *x = !strncmp(o, "x ", 2) ? o : strstr(o, "\nx ");
    if (!S.wait_all && x && strchr(x + 1, '\n'))
        finish_call(c);
}

static _Noreturn void shutdown_session(client *who)
{
    slog("stopping%s", who ? "" : ": the sandbox is gone");
    close(S.lfd);
    unlink(S.sock);
    kill_tree();
    sbuf j = {0};
    sc_stats_json(NULL, now_wall() - S.t0, "fuse", &j);
    for (client *c = S.cl; c; c = c->next)
        if (c != who && c->fd >= 0) {
            if (c->running)
                reply(c, 'X', "137", "");
            drop(c);
        }
    if (S.ctl >= 0)
        close(S.ctl);
    r1_session_close(S.r);
    broker_close(S.b);
    if (who)
        reply(who, 'X', "0", sb_str(&j));
    slog("stopped after %ld calls", S.ncalls);
    _exit(0);
}

static void ping(client *c)
{
    int run = 0;
    for (client *k = S.cl; k; k = k->next)
        run += k->running;
    sbuf j = {0};
    sb_puts(&j, "{\"id\": ");
    sb_json_str(&j, S.id);
    sb_printf(&j, ", \"pid\": %d, \"zygote\": %d, \"calls\": %ld, "
              "\"running\": %d, \"dead\": %s, \"age_s\": %.3f}",
              (int)getpid(), (int)r1_session_pid(S.r), S.ncalls, run,
              S.dead ? "true" : "false", now_wall() - S.t0);
    reply(c, 'X', "0", sb_str(&j));
    sb_free(&j);
}

static void client_input(client *c)
{
    char t, *p = NULL;
    size_t n;
    int fds[FR_FDS], nf = 0;
    int k = recv_frame(c->fd, &t, &p, &n, fds, &nf);
    if (k <= 0) {
        if (c->running) {        /* the caller is gone: so is its call */
            close(c->fd);
            c->fd = -1;
            signal_call(c, SIGKILL);
        } else
            drop(c);
        return;
    }
    if (!c->running && t == 'E') {
        start_call(c, p, n, fds, nf);
        free(p);
        return;
    }
    for (int i = 0; i < nf; i++)
        close(fds[i]);
    if (c->running) {
        if (t == 'K')
            signal_call(c, atoi(p));
    } else if (t == 'S') {
        free(p);
        shutdown_session(c);
    } else {
        if (t == 'P')
            ping(c);
        drop(c);
    }
    free(p);
}

static void take_client(void)
{
    int fd = accept4(S.lfd, NULL, NULL, SOCK_CLOEXEC);
    if (fd < 0)
        return;
    if (!peer_ok(fd)) {
        slog("refused a connection (another user, or from the session)");
        close(fd);
        return;
    }
    struct timeval tv = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    client *c = xcalloc(1, sizeof *c);
    c->fd = fd;
    c->st = -1;
    c->next = S.cl;
    S.cl = c;
}

static _Noreturn void daemon_loop(void)
{
    struct pollfd *pf = NULL;
    client **who = NULL;
    size_t cap = 0;
    for (;;) {
        reap_nohang();
        for (client **pp = &S.cl; *pp;) {
            client *c = *pp;
            if (c->gone) {
                *pp = c->next;
                free(c);
            } else
                pp = &c->next;
        }
        size_t n = 2;
        int nrun = 0;
        for (client *c = S.cl; c; c = c->next) {
            n += 2;
            nrun += c->running;
        }
        if (S.dead && !nrun)
            shutdown_session(NULL);
        if (n > cap) {
            cap = n;
            pf = xrealloc(pf, cap * sizeof *pf);
            who = xrealloc(who, cap * sizeof *who);
        }
        size_t k = 0;
        pf[k].fd = S.lfd;
        pf[k].events = POLLIN;
        who[k++] = NULL;
        pf[k].fd = S.ctl;
        pf[k].events = POLLIN;
        who[k++] = NULL;
        for (client *c = S.cl; c; c = c->next) {
            pf[k].fd = c->fd;
            pf[k].events = POLLIN;
            who[k++] = c;
            pf[k].fd = c->running ? c->st : -1;
            pf[k].events = POLLIN;
            who[k++] = c;
        }
        if (poll(pf, (nfds_t)k, 1000) <= 0)
            continue;
        if (S.ctl >= 0 && pf[1].revents) {
            char b[64];
            ssize_t z = read(S.ctl, b, sizeof b);
            if (z == 0 || (z < 0 && errno != EINTR && errno != EAGAIN)) {
                close(S.ctl);
                S.ctl = -1;
                S.dead = 1;
                slog("the zygote is gone: no more calls");
            }
        }
        for (size_t i = 2; i < k; i++) {
            client *c = who[i];
            if (!pf[i].revents || c->gone || pf[i].fd < 0)
                continue;
            if (i % 2 == 0) {
                if (c->fd == pf[i].fd)
                    client_input(c);
            } else if (c->running && c->st == pf[i].fd)
                read_status(c);
        }
        if (pf[0].revents & POLLIN)
            take_client();
    }
}

/* What runs in the sandbox once the daemon is gone, however it went, is
 * killed by a watchdog outside it: the session's filter traps kill(),
 * which fails (ENOSYS) once the daemon's listener is closed, so nothing
 * inside could.  The watchdog is forked before any thread exists and keeps
 * only the read end of a pipe; the daemon sends it the sandbox's user
 * namespace once the zygote runs, and the daemon's exit closes the pipe.
 * The sandbox cannot create user namespaces, so that one names all of
 * it, whatever left the call's process tree. */
static _Noreturn void watchdog(int fd)
{
    char ns[128];
    size_t n = 0;
    for (;;) {
        char c[64];
        ssize_t k = read(fd, c, sizeof c);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        size_t take = (size_t)k < sizeof ns - 1 - n ? (size_t)k
                                                    : sizeof ns - 1 - n;
        memcpy(ns + n, c, take);
        n += take;
    }
    ns[n] = 0;
    char *nl = strchr(ns, '\n');
    if (!nl)
        _exit(0);
    *nl = 0;
    pid_t me = getpid(), seen[1024];
    int nseen = 0;
    for (int round = 0; round < 250; round++) {
        int hit = 0;
        DIR *d = opendir("/proc");
        struct dirent *e;
        while (d && (e = readdir(d))) {
            char *end, path[64], l[128];
            long p = strtol(e->d_name, &end, 10);
            if (*end || p <= 1 || p == me)
                continue;
            snprintf(path, sizeof path, "/proc/%ld/ns/user", p);
            ssize_t m = readlink(path, l, sizeof l - 1);
            if (m <= 0)
                continue;
            l[m] = 0;
            if (strcmp(l, ns))
                continue;
            kill((pid_t)p, SIGKILL);
            hit++;
            int i = 0;
            while (i < nseen && seen[i] != (pid_t)p)
                i++;
            if (i == nseen && nseen < 1024)
                seen[nseen++] = (pid_t)p;
        }
        if (d)
            closedir(d);
        if (!hit)
            break;
        poll(NULL, 0, 20);
    }
    if (nseen)
        slog("the daemon is gone: killed %d process%s left in the sandbox",
             nseen, nseen == 1 ? "" : "es");
    _exit(0);
}

/* The pipe's write end for the daemon, or -1 when no watchdog runs. */
static int watchdog_start(void)
{
    int pp[2];
    if (pipe2(pp, O_CLOEXEC) != 0)
        return -1;
    pid_t w = fork();
    if (w == 0) {
        close(pp[1]);
        if (pp[0] != 3 && dup2(pp[0], 3) < 0)
            _exit(0);
        close_from(4);
        watchdog(3);
    }
    close(pp[0]);
    if (w < 0) {
        close(pp[1]);
        return -1;
    }
    return pp[1];
}

static int daemon_main(fbx_opts *o, const char *dir, const char *logp,
                       int ready)
{
    static char zy[] = "_zygote";
    int lg = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    int nul = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nul >= 0) {
        dup2(nul, 0);
        dup2(nul, 1);
    }
    if (lg >= 0)
        dup2(lg, 2);
    if (nul > 2)
        close(nul);
    if (lg > 2)
        close(lg);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    char cwd[PATH_MAX];
    slog("starting in %s", getcwd(cwd, sizeof cwd) ? cwd : "?");
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strcpy(a.sun_path, S.sock);
    S.lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (S.lfd < 0 || bind(S.lfd, (struct sockaddr *)&a, sizeof a) != 0 ||
        chmod(S.sock, 0600) != 0 || listen(S.lfd, 64) != 0) {
        slog("%s: %s", S.sock, strerror(errno));
        return 126;
    }
    int cs[2];
    char *self = realpath("/proc/self/exe", NULL);
    if (!self || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, cs)) {
        slog("cannot start: %s", strerror(errno));
        unlink(S.sock);
        return 126;
    }
    char *zargv[3] = {self, zy, NULL};
    o->cmd = zargv;
    o->ncmd = 2;
    o->stats = 1;
    S.o = o;
    int wd = watchdog_start();
    if (wd < 0)
        slog("no watchdog: %s", strerror(errno));
    S.b = make_broker(o);
    if (!o->trap_read && o->protect_read.n)
        o->trap_read = 1;
    o->gate_reads = o->trap_read;
    S.r = r1_session_open(o, S.b, cs[1], dir);
    close(cs[1]);
    if (!S.r) {
        slog("the sandbox did not start");
        unlink(S.sock);
        return 126;
    }
    S.ctl = cs[0];
    S.t0 = now_wall();
    const char *wv = getenv("FUSEBOX_WAIT");
    S.wait_all = wv && !strcmp(wv, "all");
    if (wd >= 0) {
        char path[64], l[128];
        snprintf(path, sizeof path, "/proc/%d/ns/user",
                 (int)r1_session_pid(S.r));
        ssize_t m = readlink(path, l, sizeof l - 2);
        if (m > 0) {
            l[m++] = '\n';
            if (write(wd, l, (size_t)m) != m)
                slog("the watchdog is gone");
        } else
            slog("%s: %s", path, strerror(errno));
    }
    slog("ready: daemon %d, zygote %d", (int)getpid(),
         (int)r1_session_pid(S.r));
    if (write(ready, "ok", 2) != 2)
        slog("the starter is gone");
    close(ready);
    daemon_loop();
}

/* ---- the commands ---- */

static void usage(FILE *f, const char *prog)
{
    fprintf(f,
            "usage: %s start [--id ID] [exec options]    (prints the id)\n"
            "       %s exec [--session ID] [--write DIR] [--gate DIR]\n"
            "                    [--stats FILE] -- CMD [ARG...]\n"
            "       %s stop [--session ID] [--stats FILE]\n"
            "       %s list\n"
            "--session defaults to $FUSEBOX_SESSION; sockets and logs are in\n"
            "$FUSEBOX_SESSION_DIR (default /tmp/fusebox-UID).  Directories\n"
            "an exec adds stay gated (--write: and writable) for the rest of\n"
            "the session.\n", prog, prog, prog, prog);
}

static const char *opt_arg(int argc, char **argv, int *i, const char *name)
{
    size_t n = strlen(name);
    if (strncmp(argv[*i], name, n))
        return NULL;
    if (argv[*i][n] == '=')
        return argv[*i] + n + 1;
    if (!argv[*i][n] && *i + 1 < argc)
        return argv[++*i];
    return NULL;
}

static char *abs_dir(const char *d)
{
    char *r = realpath(d, NULL);
    if (r)
        return r;
    if (d[0] == '/')
        return xstrdup(d);
    char cwd[PATH_MAX];
    return xasprintf("%s/%s", getcwd(cwd, sizeof cwd) ? cwd : "", d);
}

static int connect_id(const char *id, const char *pr)
{
    char err[PATH_MAX + 128];
    char *dir = session_dir(0, err, sizeof err);
    if (!dir) {
        fprintf(stderr, "%s: no session %s: %s\n", pr, id, err);
        return -1;
    }
    char *sock = xasprintf("%s/%s.sock", dir, id);
    int fd = sock_connect(sock);
    if (fd < 0)
        fprintf(stderr, "%s: no session %s running (%s: %s)\n", pr, id,
                sock, strerror(errno));
    free(sock);
    free(dir);
    return fd;
}

/* The daemon's answer: 'X' code and JSON (appended to stats), or '!'
 * with the reason nothing ran. */
static int answer(int fd, const char *pr, const char *id, const char *stats)
{
    char t, *p = NULL;
    size_t n;
    int fds[FR_FDS], nf = 0;
    int k = recv_frame(fd, &t, &p, &n, fds, &nf);
    for (int i = 0; i < nf; i++)
        close(fds[i]);
    if (k <= 0) {
        fprintf(stderr, "%s: session %s went away\n", pr, id);
        return 126;
    }
    if (t != 'X') {
        fprintf(stderr, "%s: %s\n", pr, t == '!' ? p : "bad answer");
        free(p);
        return 126;
    }
    int code = atoi(p);
    size_t l = strlen(p);
    const char *json = l < n ? p + l + 1 : "";
    if (stats && *json) {
        FILE *f = fopen(stats, "a");
        if (f) {
            fputs(json, f);
            fclose(f);
        } else
            fprintf(stderr, "%s: %s: %s\n", pr, stats, strerror(errno));
    }
    free(p);
    return code;
}

static int sig_w = -1;

static void on_sig(int sig)
{
    unsigned char b = (unsigned char)sig;
    if (write(sig_w, &b, 1) < 0) {
        /* a full pipe already holds signals to pass on */
    }
}

static int cmd_sexec(int argc, char **argv, const char *prog)
{
    char *pr = xasprintf("%s exec", prog);
    const char *id = getenv("FUSEBOX_SESSION"), *stats = NULL, *v;
    strvec w = {0}, g = {0};
    int i;
    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--")) {
            i++;
            break;
        }
        if (argv[i][0] != '-')
            break;
        if ((v = opt_arg(argc, argv, &i, "--session")))
            id = v;
        else if ((v = opt_arg(argc, argv, &i, "--write")))
            sv_pushn(&w, abs_dir(v));
        else if ((v = opt_arg(argc, argv, &i, "--gate")))
            sv_pushn(&g, abs_dir(v));
        else if ((v = opt_arg(argc, argv, &i, "--stats")))
            stats = v;
        else {
            fprintf(stderr, "%s: bad option %s\n", pr, argv[i]);
            usage(stderr, prog);
            return 2;
        }
    }
    if (i >= argc) {
        fprintf(stderr, "%s: no command given (put it after --)\n", pr);
        return 2;
    }
    if (!id || !*id) {
        fprintf(stderr, "%s: no session: give --session ID or set "
                "FUSEBOX_SESSION\n", pr);
        return 2;
    }
    sbuf pl = {0};
    char cwd[PATH_MAX], ms[8];
    put_item(&pl, 'c', getcwd(cwd, sizeof cwd) ? cwd : "/");
    mode_t m = umask(0);
    umask(m);
    snprintf(ms, sizeof ms, "%03o", (unsigned)m);
    put_item(&pl, 'u', ms);
    for (; i < argc; i++)
        put_item(&pl, 'a', argv[i]);
    for (char **e = environ; *e; e++)
        put_item(&pl, 'e', *e);
    for (size_t k = 0; k < w.n; k++)
        put_item(&pl, 'w', w.v[k]);
    for (size_t k = 0; k < g.n; k++)
        put_item(&pl, 'g', g.v[k]);
    for (int k = 0; k < 3; k++)
        if (fcntl(k, F_GETFD) < 0)
            open("/dev/null", O_RDWR);   /* takes the lowest free fd: k */
    signal(SIGPIPE, SIG_IGN);
    int fd = connect_id(id, pr);
    if (fd < 0)
        return 126;
    int sp[2];
    if (pipe2(sp, O_CLOEXEC | O_NONBLOCK) != 0) {
        fprintf(stderr, "%s: pipe: %s\n", pr, strerror(errno));
        return 126;
    }
    sig_w = sp[1];
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sig;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    for (int k = 0; k < 4; k++)
        sigaction(FWD_SIGS[k], &sa, NULL);
    static const int stdio[3] = {0, 1, 2};
    if (send_frame(fd, 'E', pl.p, pl.n, stdio, 3) != 0) {
        fprintf(stderr, "%s: session %s: %s\n", pr, id, strerror(errno));
        return 126;
    }
    sb_free(&pl);
    for (;;) {
        struct pollfd pf[2];
        pf[0].fd = fd;
        pf[0].events = POLLIN;
        pf[1].fd = sp[0];
        pf[1].events = POLLIN;
        if (poll(pf, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "%s: poll: %s\n", pr, strerror(errno));
            return 126;
        }
        if (pf[1].revents & POLLIN) {
            unsigned char b[16];
            ssize_t r = read(sp[0], b, sizeof b);
            for (ssize_t k = 0; k < r; k++) {
                char s[8];
                snprintf(s, sizeof s, "%d", b[k]);
                send_frame(fd, 'K', s, strlen(s), NULL, 0);
            }
        }
        if (pf[0].revents)
            return answer(fd, pr, id, stats);
    }
}

static int cmd_stop(int argc, char **argv, const char *prog)
{
    char *pr = xasprintf("%s stop", prog);
    const char *id = getenv("FUSEBOX_SESSION"), *stats = NULL, *v;
    for (int i = 0; i < argc; i++) {
        if ((v = opt_arg(argc, argv, &i, "--session")))
            id = v;
        else if ((v = opt_arg(argc, argv, &i, "--stats")))
            stats = v;
        else {
            fprintf(stderr, "%s: bad argument %s\n", pr, argv[i]);
            usage(stderr, prog);
            return 2;
        }
    }
    if (!id || !*id) {
        fprintf(stderr, "%s: no session: give --session ID or set "
                "FUSEBOX_SESSION\n", pr);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int fd = connect_id(id, pr);
    if (fd < 0)
        return 1;
    if (send_frame(fd, 'S', "", 0, NULL, 0) != 0) {
        fprintf(stderr, "%s: session %s: %s\n", pr, id, strerror(errno));
        return 1;
    }
    return answer(fd, pr, id, stats);
}

static int cmd_list(const char *prog)
{
    char err[PATH_MAX + 128];
    char *dir = session_dir(0, err, sizeof err);
    if (!dir) {
        fprintf(stderr, "%s list: %s\n", prog, err);
        return 1;
    }
    DIR *d = opendir(dir);
    struct dirent *e;
    signal(SIGPIPE, SIG_IGN);
    while (d && (e = readdir(d))) {
        size_t l = strlen(e->d_name);
        if (l < 6 || strcmp(e->d_name + l - 5, ".sock"))
            continue;
        char *id = xstrndup(e->d_name, l - 5);
        char *sock = xasprintf("%s/%s", dir, e->d_name);
        int fd = sock_connect(sock);
        char t, *p = NULL;
        size_t n;
        int fds[FR_FDS], nf = 0;
        if (fd < 0)
            printf("%s\tstale\n", id);
        else if (!send_frame(fd, 'P', "", 0, NULL, 0) &&
                 recv_frame(fd, &t, &p, &n, fds, &nf) == 1 && t == 'X') {
            size_t pl = strlen(p);
            printf("%s\trunning\t%s\n", id, pl < n ? p + pl + 1 : "");
        } else
            printf("%s\tnot answering\n", id);
        for (int i = 0; i < nf; i++)
            close(fds[i]);
        if (fd >= 0)
            close(fd);
        free(p);
        free(sock);
        free(id);
    }
    if (d)
        closedir(d);
    free(dir);
    return 0;
}

static int cmd_start(int argc, char **argv, const char *prog)
{
    static fbx_opts o;           /* the daemon keeps using it */
    const char *id = NULL;
    char **rest = xcalloc((size_t)argc + 1, sizeof *rest);
    int nr = 0;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--")) {
            while (i < argc)
                rest[nr++] = argv[i++];
            break;
        }
        if (!strcmp(argv[i], "--id") && i + 1 < argc)
            id = argv[++i];
        else if (!strncmp(argv[i], "--id=", 5))
            id = argv[i] + 5;
        else
            rest[nr++] = argv[i];
    }
    char *pr = xasprintf("%s start", prog);
    opts_init(&o);
    o.rung = "fuse";
    fbx_parse_exec(&o, nr, rest, pr, 0);
    if (o.ncmd > 0) {
        fprintf(stderr, "%s: a session runs no command of its own; pass "
                "them to %s exec\n", pr, prog);
        return 2;
    }
    if (strcmp(o.rung, "fuse") && strcmp(o.rung, "auto")) {
        fprintf(stderr, "%s: sessions run the fuse rung only\n", pr);
        return 2;
    }
    o.rung = "fuse";
    if (fbx_apply_config(&o))
        return 126;
    char err[PATH_MAX + 128];
    char *dir = session_dir(1, err, sizeof err);
    if (!dir) {
        fprintf(stderr, "%s: %s\n", pr, err);
        return 126;
    }
    char gen[32];
    if (!id) {
        unsigned v = 0;
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0 || read(fd, &v, sizeof v) != (ssize_t)sizeof v)
            v = (unsigned)getpid() ^ (unsigned)time(NULL);
        if (fd >= 0)
            close(fd);
        snprintf(gen, sizeof gen, "s%08x", v);
        id = gen;
    } else if (!id_ok(id)) {
        fprintf(stderr, "%s: bad session id %s (letters, digits, '.', "
                "'_', '-'; up to 64)\n", pr, id);
        return 2;
    }
    char *sock = xasprintf("%s/%s.sock", dir, id);
    char *logp = xasprintf("%s/%s.log", dir, id);
    struct sockaddr_un a;
    if (strlen(sock) >= sizeof a.sun_path) {
        fprintf(stderr, "%s: %s: path too long\n", pr, sock);
        return 126;
    }
    int t = sock_connect(sock);
    if (t >= 0) {
        close(t);
        fprintf(stderr, "%s: session %s is already running\n", pr, id);
        return 1;
    }
    unlink(sock);
    S.id = id;
    S.sock = sock;
    int rp[2];
    if (pipe2(rp, O_CLOEXEC) != 0) {
        fprintf(stderr, "%s: pipe: %s\n", pr, strerror(errno));
        return 126;
    }
    fflush(NULL);
    pid_t p = fork();
    if (p < 0) {
        fprintf(stderr, "%s: fork: %s\n", pr, strerror(errno));
        return 126;
    }
    if (p == 0) {
        close(rp[0]);
        setsid();
        pid_t q = fork();
        if (q != 0)
            _exit(q < 0);
        _exit(daemon_main(&o, dir, logp, rp[1]));
    }
    close(rp[1]);
    char buf[2];
    int ok = read_all(rp[0], buf, 2) == 0 && !memcmp(buf, "ok", 2);
    close(rp[0]);
    int st;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR)
        ;
    if (ok) {
        printf("%s\n", id);
        return 0;
    }
    fprintf(stderr, "%s: session %s did not start; its log (%s):\n", pr,
            id, logp);
    FILE *f = fopen(logp, "r");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof line, f))
            fputs(line, stderr);
        fclose(f);
    }
    return 126;
}

int cmd_session(int argc, char **argv, const char *prog)
{
    if (argc < 1 || !strcmp(argv[0], "-h") || !strcmp(argv[0], "--help")) {
        usage(argc < 1 ? stderr : stdout, prog);
        return argc < 1 ? 2 : 0;
    }
    const char *sub = argv[0];
    if (!strcmp(sub, "start"))
        return cmd_start(argc - 1, argv + 1, prog);
    if (!strcmp(sub, "exec"))
        return cmd_sexec(argc - 1, argv + 1, prog);
    if (!strcmp(sub, "stop"))
        return cmd_stop(argc - 1, argv + 1, prog);
    if (!strcmp(sub, "list"))
        return cmd_list(prog);
    fprintf(stderr, "%s: unknown command %s\n", prog, sub);
    usage(stderr, prog);
    return 2;
}

