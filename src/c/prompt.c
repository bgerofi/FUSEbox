/* prompt.c -- port of prompt.py and session.format_request.
 *
 * Client side: prompt_connect hands the fd asker a connection to a
 * prompter, announced with a hello.  Server side: cmd_prompter listens on
 * a unix socket and asks on its own terminal.  Anyone of our uid can
 * connect, so each peer is vetted: a process cannot shed a seccomp filter,
 * so one under more filters than the prompter is inside a sandbox and may
 * not put questions of its own in front of the user. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#include "fusebox.h"

int prompt_connect(const char *path, fbx_opts *o)
{
    struct sockaddr_un sa;
    sbuf b = {0};
    char cwd[4096];
    int s, i;

    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) {
        fbx_warn("no prompter at %s: %s", path, strerror(ENAMETOOLONG));
        exit(126);
    }
    strcpy(sa.sun_path, path);
    s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        fbx_warn("no prompter at %s: %s", path, strerror(errno));
        exit(126);
    }
    if (!getcwd(cwd, sizeof(cwd)))
        strcpy(cwd, "/");
    sb_printf(&b, "{\"t\": \"hello\", \"pid\": %d, \"cwd\": ", (int)getpid());
    sb_json_str(&b, cwd);
    sb_puts(&b, ", \"argv\": [");
    for (i = 0; i < o->ncmd; i++) {
        if (i)
            sb_puts(&b, ", ");
        sb_json_str(&b, o->cmd[i]);
    }
    sb_puts(&b, "]}\n");
    if (write_all(s, b.p, b.n) < 0) {
        fbx_warn("no prompter at %s: %s", path, strerror(errno));
        exit(126);
    }
    sb_free(&b);
    return s;
}

/* ---- the question as a person reads it (session.format_request) ---- */

static const char *const KEYS[][4] = {
    {"y", "allow", "once", "file"},
    {"f", "allow", "cmd", "file"},
    {"d", "allow", "cmd", "dir"},
    {"s", "allow", "session", "dir"},
    {"n", "deny", "once", "file"},
    {"x", "deny", "cmd", "file"},
};

const char *const *prompt_key(int ch)
{
    size_t i;
    for (i = 0; i < sizeof KEYS / sizeof KEYS[0]; i++)
        if (KEYS[i][0][0] == ch) return KEYS[i] + 1;
    return NULL;
}

char *prompt_answer(const jval *q, const char *const *k)
{
    sbuf b = {0};
    char *s;
    sb_puts(&b, "{\"t\": \"answer\", \"id\": ");
    json_dump(&b, json_get(q, "id"));
    sb_printf(&b, ", \"decision\": \"%s\", \"scope\": \"%s\", "
              "\"what\": \"%s\"}\n", k[0], k[1], k[2]);
    s = xstrdup(sb_str(&b));
    sb_free(&b);
    return s;
}

static int truthy(const jval *v)
{
    if (!v) return 0;
    switch (v->t) {
    case J_NULL: return 0;
    case J_BOOL: return v->b;
    case J_NUM: return v->num != 0;
    case J_STR: return v->s[0] != 0;
    default: return v->n != 0;
    }
}

/* Python's "%s" % value */
static void py_str(sbuf *b, const jval *v, const char *dflt)
{
    if (!v) sb_puts(b, dflt);
    else if (v->t == J_STR) sb_puts(b, v->s);
    else py_repr(b, v);
}

static char *joined(const jval *a)
{
    sbuf b = {0};
    char *s;
    size_t i;
    for (i = 0; a->t == J_ARR && i < a->n; i++) {
        if (i) sb_putc(&b, ' ');
        py_str(&b, a->v[i], "");
    }
    s = xstrdup(sb_str(&b));
    sb_free(&b);
    return s;
}

static void put_shown(sbuf *b, const char *s, size_t limit)
{
    char *t = show(s, limit);
    sb_puts(b, t);
    free(t);
}

char *format_request(const jval *q)
{
    const char *kind = json_gets(q, "kind"), *raw = json_gets(q, "path");
    const char *exe = json_gets(q, "exe"), *slash;
    const jval *av, *tmo = json_get(q, "timeout");
    sbuf b = {0};
    char *s, *par;
    if (!kind) kind = "?";
    if (!raw) raw = "";
    sb_puts(&b, "[fusebox] ");
    for (const char *k = kind; *k; k++)
        sb_putc(&b, (*k >= 'a' && *k <= 'z') ? (char)(*k - 32) : *k);
    sb_putc(&b, ' ');
    put_shown(&b, raw, 300);
    sb_puts(&b, "\n  by ");
    put_shown(&b, exe ? exe : "?", 300);
    sb_puts(&b, " (pid ");
    py_str(&b, json_get(q, "pid"), "?");
    sb_puts(&b, ", ");
    py_str(&b, json_get(q, "op"), "?");
    sb_putc(&b, ')');
    av = json_get(q, "new_argv");
    if (truthy(av)) {
        sb_puts(&b, "\n  exec argv: ");
    } else {
        av = json_get(q, "argv");
        if (truthy(av)) sb_puts(&b, "\n  process argv: ");
        else av = NULL;
    }
    if (av) {
        s = joined(av);
        put_shown(&b, s, 200);
        free(s);
    }
    if (truthy(json_get(q, "fresh")))
        sb_puts(&b, "\n  written during this session");
    if (!strcmp(kind, "connect"))
        sb_puts(&b, "\n  a server outside the sandbox: it may run what it "
                "is sent");
    slash = strrchr(raw, '/');
    par = (slash && slash != raw) ? xstrndup(raw, (size_t)(slash - raw))
                                  : xstrdup("/");
    sb_puts(&b, "\n  [y] once  [f] file  [d] dir ");
    put_shown(&b, par, 300);
    free(par);
    sb_puts(&b, "  [s] dir, save  [n] deny  [x] deny file");
    if (tmo && tmo->t == J_NUM && isfinite(tmo->num) && tmo->num > 0)
        sb_printf(&b, "\n  no answer: denies after %gs", tmo->num);
    sb_putc(&b, '\n');
    s = xstrdup(sb_str(&b));
    sb_free(&b);
    return s;
}

/* ---- the prompter (prompt.Prompter) ---- */

typedef struct pconn {
    int fd, pid, hello;
    sbuf buf;
    struct pconn *next;
} pconn;

typedef struct pq {
    pconn *c;
    jval *q;
    struct pq *next;
} pq;

static struct {
    const char *path;
    int kfd, tty, own, ls;
    pconn *conns;
    pq *queue;
    pconn *cur_c;
    jval *cur_q;
    double cur_t;
} P;

static volatile sig_atomic_t p_intr;

static void p_onint(int sig)
{
    (void)sig;
    p_intr = 1;
}

static void say(const char *fmt, ...) FBX_ATTR_FMT(1, 2);
static void say(const char *fmt, ...)
{
    sbuf b = {0}, o = {0};
    va_list ap;
    size_t i;
    va_start(ap, fmt);
    {
        char tmp[1];
        va_list ap2;
        int n;
        va_copy(ap2, ap);
        n = vsnprintf(tmp, sizeof tmp, fmt, ap2);
        va_end(ap2);
        if (n > 0) {
            char *t = xmalloc((size_t)n + 1);
            vsnprintf(t, (size_t)n + 1, fmt, ap);
            sb_add(&b, t, (size_t)n);
            free(t);
        }
    }
    va_end(ap);
    for (i = 0; i < b.n; i++) {
        if (P.tty && b.p[i] == '\n') sb_putc(&o, '\r');
        sb_putc(&o, b.p[i]);
    }
    if (o.n) write_all(1, o.p, o.n);
    sb_free(&b);
    sb_free(&o);
}

/* Seccomp filters a task runs under (mode only before Linux 5.9):
 * -1 unknown, -2 the task is gone. */
static int p_filters(int pid)
{
    char path[64], *txt, *l;
    size_t n;
    int r = -1;
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    if (!(txt = read_text(path, &n))) return -2;
    if ((l = strstr(txt, "\nSeccomp_filters:"))) {
        r = atoi(l + 17);
    } else if ((l = strstr(txt, "\nSeccomp:"))) {
        l += 9;
        while (*l == ' ' || *l == '\t') l++;
        r = (l[0] == '2' && (l[1] == '\n' || !l[1]));
    }
    free(txt);
    return r;
}

static long long p_started(int pid)
{
    char path[64], *txt, *p;
    size_t n;
    long long v = -1;
    int f;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    if (!(txt = read_text(path, &n))) return -1;
    p = strrchr(txt, ')');
    for (f = 0; p && f < 20; f++) {
        p++;
        while (*p == ' ') p++;
        if (!*p) { p = NULL; break; }
        if (f == 19) { v = strtoll(p, NULL, 10); break; }
        p = strchr(p, ' ');
    }
    free(txt);
    return v;
}

static double p_uptime(void)
{
    char *txt;
    size_t n;
    double up = 0;
    if ((txt = read_text("/proc/uptime", &n))) {
        up = strtod(txt, NULL);
        free(txt);
    }
    return up * (double)sysconf(_SC_CLK_TCK);
}

/* NULL when the peer may ask, else why not (prompt.vet). */
static char *p_vet(int fd, int *pid)
{
    struct ucred cr;
    socklen_t len = sizeof cr;
    long long s1, s2;
    double now;
    int n;
    memset(&cr, 0, sizeof cr);
    getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len);
    *pid = (int)cr.pid;
    now = p_uptime();
    if (cr.uid != getuid()) return xasprintf("uid %d", (int)cr.uid);
    s1 = p_started(cr.pid);
    n = p_filters(cr.pid);
    s2 = p_started(cr.pid);
    if (s1 < 0 || s2 < 0 || n == -2) return xstrdup("it is gone");
    if (s1 != s2 || (double)s1 > now + 1)
        return xstrdup("its pid was reused");
    if (n < 0 || P.own < 0) return xstrdup("its seccomp state is unknown");
    if (n > P.own)
        return xasprintf("it runs under %d seccomp filter(s), this prompter "
                         "under %d: it is inside a sandbox", n, P.own);
    return NULL;
}

static void p_accept(void)
{
    int fd = accept4(P.ls, NULL, NULL, SOCK_CLOEXEC), pid = 0;
    char *why;
    pconn *c;
    if (fd < 0) return;
    if ((why = p_vet(fd, &pid))) {
        say("fusebox prompter: refused a connection from pid %d: %s\n",
            pid, why);
        free(why);
        close(fd);
        return;
    }
    c = xcalloc(1, sizeof *c);
    c->fd = fd;
    c->pid = pid;
    c->next = P.conns;
    P.conns = c;
}

static void p_show_next(void)
{
    pq *e = P.queue;
    char *t;
    if (P.cur_q || !e) return;
    P.queue = e->next;
    P.cur_c = e->c;
    P.cur_q = e->q;
    P.cur_t = now_wall();
    free(e);
    if (P.tty) tcflush(P.kfd, TCIFLUSH);
    t = format_request(P.cur_q);
    say("[pid %d] %s", P.cur_c->pid, t);
    free(t);
}

static void p_clear_cur(void)
{
    json_free(P.cur_q);
    P.cur_q = NULL;
    P.cur_c = NULL;
}

int json_same(const jval *a, const jval *b)
{
    sbuf x = {0}, y = {0};
    int r;
    json_dump(&x, a);
    json_dump(&y, b);
    r = !strcmp(sb_str(&x), sb_str(&y));
    sb_free(&x);
    sb_free(&y);
    return r;
}

/* Drop queued questions of c (all of them, or the one with id qid). */
static void p_unqueue(pconn *c, const jval *qid, int all)
{
    pq **pp = &P.queue;
    while (*pp) {
        pq *e = *pp;
        if (e->c == c && (all || json_same(json_get(e->q, "id"), qid))) {
            *pp = e->next;
            json_free(e->q);
            free(e);
        } else {
            pp = &e->next;
        }
    }
}

static void p_drop(pconn *c)
{
    pconn **pp = &P.conns;
    while (*pp && *pp != c) pp = &(*pp)->next;
    if (*pp) *pp = c->next;
    p_unqueue(c, NULL, 1);
    if (P.cur_c == c) {
        say("  (withdrawn: the command ended)\n");
        p_clear_cur();
    }
    close(c->fd);
    say("[pid %d] done\n", c->pid);
    sb_free(&c->buf);
    free(c);
}

static void p_on_msg(pconn *c, jval *m)
{
    const char *t = json_gets(m, "t");
    if (!t) {
        json_free(m);
    } else if (!strcmp(t, "hello") && !c->hello) {
        const jval *av = json_get(m, "argv");
        const char *cwd = json_gets(m, "cwd");
        char *a = truthy(av) ? joined(av) : xstrdup("?");
        char *sa = show(a, 200), *sc = show(cwd ? cwd : "", 300);
        c->hello = 1;
        say("[pid %d] %s  (in %s)\n", c->pid, sa, sc);
        free(a);
        free(sa);
        free(sc);
        json_free(m);
    } else if (!strcmp(t, "ask")) {
        pq **pp = &P.queue, *e = xcalloc(1, sizeof *e);
        e->c = c;
        e->q = m;
        while (*pp) pp = &(*pp)->next;
        *pp = e;
    } else if (!strcmp(t, "cancel")) {
        const jval *qid = json_get(m, "id");
        p_unqueue(c, qid, 0);
        if (P.cur_c == c && json_same(json_get(P.cur_q, "id"), qid)) {
            say("  (withdrawn: timed out or settled)\n");
            p_clear_cur();
        }
        json_free(m);
    } else {
        json_free(m);
    }
}

/* 0 when the peer went away (c is freed). */
static int p_on_conn(pconn *c)
{
    char data[65536];
    ssize_t n = recv(c->fd, data, sizeof data, 0);
    char *nl;
    if (n < 0 && errno == EINTR) return 1;
    if (n <= 0) {
        p_drop(c);
        return 0;
    }
    sb_add(&c->buf, data, (size_t)n);
    while (c->buf.n && (nl = memchr(c->buf.p, '\n', c->buf.n))) {
        size_t len = (size_t)(nl - c->buf.p);
        jval *m = json_parse(c->buf.p, len, NULL);
        memmove(c->buf.p, nl + 1, c->buf.n - len - 1);
        c->buf.n -= len + 1;
        if (m && m->t == J_OBJ) p_on_msg(c, m);
        else json_free(m);
    }
    return 1;
}

/* 0 to quit (Ctrl-C or end of input). */
static int p_on_keys(void)
{
    char data[64];
    ssize_t n = read(P.kfd, data, sizeof data), i;
    if (n < 0 && errno == EINTR) return 1;
    if (n <= 0) return 0;
    for (i = 0; i < n; i++) {
        const char *const *k;
        char *msg;
        if (data[i] == '\x03') return 0;
        if (!P.cur_q || !(k = prompt_key((unsigned char)data[i])))
            continue;       /* nothing typed ahead may answer a question */
        msg = prompt_answer(P.cur_q, k);
        send(P.cur_c->fd, msg, strlen(msg), MSG_NOSIGNAL);
        free(msg);
        say("  -> %s (%s, %s) after %.1fs\n", k[0], k[1], k[2],
            now_wall() - P.cur_t);
        p_clear_cur();
        p_show_next();
    }
    return 1;
}

static void p_loop(void)
{
    for (;;) {
        struct pollfd *fds;
        pconn *c, **cs;
        size_t n = 2, i;
        int r;
        p_show_next();
        for (c = P.conns; c; c = c->next) n++;
        fds = xcalloc(n, sizeof *fds);
        cs = xcalloc(n, sizeof *cs);
        fds[0].fd = P.ls;
        fds[1].fd = P.kfd;
        for (i = 2, c = P.conns; c; c = c->next, i++) {
            fds[i].fd = c->fd;
            cs[i] = c;
        }
        for (i = 0; i < n; i++) fds[i].events = POLLIN;
        r = poll(fds, n, -1);
        if (p_intr) { free(fds); free(cs); return; }
        if (r < 0) {
            free(fds);
            free(cs);
            if (errno == EINTR) continue;
            return;
        }
        if (fds[0].revents) p_accept();
        if (fds[1].revents && !p_on_keys()) { free(fds); free(cs); return; }
        for (i = 2; i < n; i++)
            if (fds[i].revents) p_on_conn(cs[i]);
        free(fds);
        free(cs);
    }
}

static void prompter_usage(FILE *f)
{
    fprintf(f, "usage: fusebox-cli prompter [-h] path\n");
}

int cmd_prompter(int argc, char **argv)
{
    struct sockaddr_un sa;
    struct sigaction act;
    struct termios old, cb;
    const char *path = NULL;
    strvec extra = {0};
    int i, dashdash = 0, have_old = 0;
    mode_t um;
    for (i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!dashdash && !strcmp(a, "--")) { dashdash = 1; continue; }
        if (!dashdash && (!strcmp(a, "-h") || !strcmp(a, "--help") ||
                          (strlen(a) >= 3 && !strncmp("--help", a,
                                                       strlen(a))))) {
            prompter_usage(stdout);
            printf("\npositional arguments:\n"
                   "  path        unix socket to listen on\n\n"
                   "options:\n"
                   "  -h, --help  show this help message and exit\n");
            return 0;
        }
        if (!path && (dashdash || a[0] != '-' || !a[1])) path = a;
        else sv_push(&extra, a);
    }
    if (!path) {
        prompter_usage(stderr);
        fprintf(stderr, "fusebox-cli prompter: error: the following "
                "arguments are required: path\n");
        sv_free(&extra);
        return 2;
    }
    if (extra.n) {
        prompter_usage(stderr);
        fprintf(stderr, "fusebox-cli prompter: error: unrecognized "
                "arguments:");
        for (size_t k = 0; k < extra.n; k++)
            fprintf(stderr, " %s", extra.v[k]);
        fputc('\n', stderr);
        sv_free(&extra);
        return 2;
    }
    memset(&P, 0, sizeof P);
    P.path = path;
    P.kfd = 0;
    P.tty = isatty(0);
    P.own = p_filters(getpid());
    if (P.own < -1) P.own = -1;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) {
        fbx_warn("%s: %s", path, strerror(ENAMETOOLONG));
        return 1;
    }
    strcpy(sa.sun_path, path);
    unlink(path);
    um = umask(077);
    P.ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (P.ls < 0 || bind(P.ls, (struct sockaddr *)&sa, sizeof sa) < 0 ||
        listen(P.ls, 8) < 0) {
        umask(um);
        fbx_warn("%s: %s", path, strerror(errno));
        return 1;
    }
    umask(um);
    if (P.own < 0)
        say("fusebox prompter on %s (seccomp filters here: None); Ctrl-C "
            "quits and denies what is pending\n", path);
    else
        say("fusebox prompter on %s (seccomp filters here: %d); Ctrl-C "
            "quits and denies what is pending\n", path, P.own);
    memset(&act, 0, sizeof act);
    act.sa_handler = p_onint;
    sigemptyset(&act.sa_mask);
    sigaction(SIGINT, &act, NULL);
    if (P.tty && !tcgetattr(0, &old)) {
        have_old = 1;
        cb = old;
        cb.c_lflag &= ~(tcflag_t)(ECHO | ICANON);
        cb.c_cc[VMIN] = 1;
        cb.c_cc[VTIME] = 0;
        tcsetattr(0, TCSAFLUSH, &cb);
    }
    p_loop();
    say("fusebox prompter: quitting; pending questions are denied\n");
    if (have_old) tcsetattr(0, TCSADRAIN, &old);
    while (P.conns) {
        pconn *c = P.conns;
        P.conns = c->next;
        close(c->fd);
        sb_free(&c->buf);
        free(c);
    }
    p_unqueue(NULL, NULL, 1);
    p_clear_cur();
    close(P.ls);
    unlink(path);
    return 0;
}
