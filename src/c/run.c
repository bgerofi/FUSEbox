/* run.c -- port of cli.py's interactive runners: `fusebox-cli CMD` and
 * `run`.  The sandboxed command is this binary's own `exec --ask fd:N`;
 * its questions come back over the socketpair and are asked on the user's
 * terminal.  Output bound for that terminal is held while a question is
 * open so prompts are never scrambled, and typeahead is flushed before
 * each question so buffered keys cannot approve an access.
 *
 * With stdin and stdout on a terminal the command gets an inner pty of
 * its own (it never holds the user's terminal); otherwise it runs in a
 * new session without a controlling terminal and questions go to
 * /dev/tty. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include "fusebox.h"

#define HOLD_CAP (256 * 1024)

#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif

typedef struct tq {
    jval *q;
    struct tq *next;
} tq;

typedef struct {
    int ask, eof;           /* our end of the question channel */
    sbuf in;
    int prompt_fd, key_fd, out_fd;
    const char *eol;
    jval *cur;
    tq *queue;
    sbuf held;
} tprompt;

static volatile sig_atomic_t g_master = -1, g_child;

static void copy_winsz(int src, int dst)
{
    struct winsize ws;
    if (!ioctl(src, TIOCGWINSZ, &ws)) ioctl(dst, TIOCSWINSZ, &ws);
}

static void on_winch(int sig)
{
    int e = errno;
    (void)sig;
    if (g_master >= 0) copy_winsz(1, g_master);
    errno = e;
}

static void on_int(int sig)
{
    int e = errno;
    (void)sig;
    if (g_child > 0) kill(-(pid_t)g_child, SIGINT);
    errno = e;
}

/* ---- the prompter (_TerminalPrompter) ---- */

static void tp_say(tprompt *t, const char *s)
{
    sbuf b = {0};
    for (; *s; s++) {
        if (*s == '\n') sb_puts(&b, t->eol);
        else sb_putc(&b, *s);
    }
    if (b.n) write_all(t->prompt_fd, b.p, b.n);
    sb_free(&b);
}

static void tp_flush_held(tprompt *t)
{
    if (!t->held.n) return;
    write_all(t->out_fd, t->held.p, t->held.n);
    sb_free(&t->held);
}

static void tp_show_next(tprompt *t)
{
    tq *e = t->queue;
    char *txt;
    sbuf b = {0};
    if (t->cur) return;
    if (!e) {
        tp_flush_held(t);
        return;
    }
    t->queue = e->next;
    t->cur = e->q;
    free(e);
    tcflush(t->key_fd, TCIFLUSH);
    txt = format_request(t->cur);
    sb_putc(&b, '\n');
    sb_puts(&b, txt);
    tp_say(t, sb_str(&b));
    sb_free(&b);
    free(txt);
}

static void tp_reply(tprompt *t, const char *const *k)
{
    char *msg = prompt_answer(t->cur, k);
    if (t->ask >= 0) send(t->ask, msg, strlen(msg), MSG_NOSIGNAL);
    free(msg);
    json_free(t->cur);
    t->cur = NULL;
}

static void tp_ask(tprompt *t, jval *m)
{
    const jval *id = json_get(m, "id");
    tq **pp = &t->queue, *e;
    if (t->cur && json_same(json_get(t->cur, "id"), id)) {
        json_free(m);
        return;
    }
    for (; *pp; pp = &(*pp)->next)
        if (json_same(json_get((*pp)->q, "id"), id)) {
            json_free(m);
            return;
        }
    e = xcalloc(1, sizeof *e);
    e->q = m;
    *pp = e;
    tp_show_next(t);
}

static void tp_cancel(tprompt *t, const jval *id)
{
    tq **pp = &t->queue;
    if (t->cur && json_same(json_get(t->cur, "id"), id)) {
        tp_say(t, "\n(withdrawn: timed out or settled)\n");
        json_free(t->cur);
        t->cur = NULL;
        tp_show_next(t);
        return;
    }
    while (*pp) {
        tq *e = *pp;
        if (json_same(json_get(e->q, "id"), id)) {
            *pp = e->next;
            json_free(e->q);
            free(e);
        } else {
            pp = &e->next;
        }
    }
}

static void tp_events(tprompt *t)
{
    char data[65536], *nl;
    ssize_t n;
    if (t->ask < 0 || t->eof) return;
    n = read(t->ask, data, sizeof data);
    if (n < 0 && errno == EINTR) return;
    if (n <= 0) {
        t->eof = 1;
        return;
    }
    sb_add(&t->in, data, (size_t)n);
    while (t->in.n && (nl = memchr(t->in.p, '\n', t->in.n))) {
        size_t len = (size_t)(nl - t->in.p);
        jval *m = json_parse(t->in.p, len, NULL);
        const char *tag;
        memmove(t->in.p, nl + 1, t->in.n - len - 1);
        t->in.n -= len + 1;
        if (!m || m->t != J_OBJ || !json_get(m, "id")) {
            json_free(m);
            continue;
        }
        tag = json_gets(m, "t");
        if (tag && !strcmp(tag, "ask")) {
            tp_ask(t, m);
            continue;
        }
        if (tag && !strcmp(tag, "cancel")) tp_cancel(t, json_get(m, "id"));
        json_free(m);
    }
}

static int tp_holding_full(const tprompt *t)
{
    return t->cur && t->held.n >= HOLD_CAP;
}

static void tp_output(tprompt *t, const char *data, size_t n)
{
    if (!n) return;
    if (t->cur) sb_add(&t->held, data, n);
    else write_all(t->out_fd, data, n);
}

/* Keys typed at the terminal; 1 when a question was aborted by Ctrl-C.
 * With no question open they go to the command (inner pty only). */
static int tp_keys(tprompt *t, const char *data, size_t n, int child_in)
{
    static const char *const DENY[] = {"deny", "once", "file"};
    int aborted = 0;
    size_t i;
    if (!t->cur) {
        if (child_in >= 0) write_all(child_in, data, n);
        return 0;
    }
    for (i = 0; i < n && t->cur; i++) {
        const char *const *k;
        if (data[i] == '\x03') {
            tp_reply(t, DENY);
            tp_say(t, "  -> deny (once, file)\n");
            aborted = 1;
            if (child_in >= 0) write_all(child_in, "\x03", 1);
            tp_show_next(t);
        } else if ((k = prompt_key((unsigned char)data[i]))) {
            char line[64];
            tp_reply(t, k);
            snprintf(line, sizeof line, "  -> %s (%s, %s)\n", k[0], k[1],
                     k[2]);
            tp_say(t, line);
            tp_show_next(t);
        }
    }
    return aborted;
}

static void tp_close(tprompt *t)
{
    if (t->ask >= 0) {
        shutdown(t->ask, SHUT_RDWR);
        close(t->ask);
        t->ask = -1;
    }
    while (t->queue) {
        tq *e = t->queue;
        t->queue = e->next;
        json_free(e->q);
        free(e);
    }
    json_free(t->cur);
    t->cur = NULL;
    sb_free(&t->in);
    sb_free(&t->held);
}

/* ---- the child: this binary's `exec --ask fd:N` ---- */

static void cloexec_from(int lo)
{
    long max, fd;
    if (!syscall(SYS_close_range, (unsigned)lo, ~0U, CLOSE_RANGE_CLOEXEC))
        return;
    max = sysconf(_SC_OPEN_MAX);
    if (max < 0 || max > 65536) max = 65536;
    for (fd = lo; fd < max; fd++) {
        int f = fcntl((int)fd, F_GETFD);
        if (f >= 0) fcntl((int)fd, F_SETFD, f | FD_CLOEXEC);
    }
}

/* Start the command; -1 (after a warning) when it could not be.  slave:
 * the inner pty becomes its controlling terminal and stdio; errw: its
 * stderr.  It always runs in a session of its own. */
static pid_t spawn(fbx_opts *o, char *const *head, int nhead, int *ask,
                   int slave, int errw)
{
    char exe[4096], fdarg[32];
    char **av;
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    int sv[2], i, na = 0;
    pid_t pid;
    if (n < 0) {
        fbx_warn("/proc/self/exe: %s; nothing ran", strerror(errno));
        return -1;
    }
    exe[n] = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) {
        fbx_warn("socketpair: %s; nothing ran", strerror(errno));
        return -1;
    }
    snprintf(fdarg, sizeof fdarg, "fd:%d", sv[1]);
    av = xcalloc((size_t)(nhead + o->ncmd + 8), sizeof *av);
    av[na++] = exe;
    av[na++] = (char *)"exec";
    av[na++] = (char *)"--rung";
    av[na++] = (char *)o->rung;
    av[na++] = (char *)"--ask";
    av[na++] = fdarg;
    for (i = 0; i < nhead; i++) av[na++] = head[i];
    av[na++] = (char *)"--";
    for (i = 0; i < o->ncmd; i++) av[na++] = o->cmd[i];
    av[na] = NULL;
    pid = fork();
    if (pid == 0) {
        setsid();
        if (slave >= 0) {
            ioctl(slave, TIOCSCTTY, 0);
            dup2(slave, 0);
            dup2(slave, 1);
            dup2(slave, 2);
        }
        if (errw >= 0) dup2(errw, 2);
        cloexec_from(3);
        fcntl(sv[1], F_SETFD, 0);
        execv(exe, av);
        fbx_warn("%s: %s; nothing ran", exe, strerror(errno));
        _exit(126);
    }
    free(av);
    close(sv[1]);
    if (pid < 0) {
        fbx_warn("fork: %s; nothing ran", strerror(errno));
        close(sv[0]);
        return -1;
    }
    *ask = sv[0];
    return pid;
}

static int exit_code(int st)
{
    return WIFSIGNALED(st) ? 128 + WTERMSIG(st) : WEXITSTATUS(st);
}

static int reap(pid_t pid, int *st)
{
    return waitpid(pid, st, WNOHANG) == pid;
}

static void drain(tprompt *t, int fd)
{
    char buf[65536];
    struct pollfd p;
    p.fd = fd;
    p.events = POLLIN;
    while (poll(&p, 1, 20) > 0) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n <= 0) break;
        tp_output(t, buf, (size_t)n);
    }
}

/* Wait up to 50 ms for input; a failed poll reports nothing ready. */
static void poll_in(struct pollfd *p, int np)
{
    int k;
    for (k = 0; k < np; k++) {
        p[k].events = POLLIN;
        p[k].revents = 0;
    }
    if (!np) {
        usleep(50000);
        return;
    }
    if (poll(p, (nfds_t)np, 50) < 0)
        for (k = 0; k < np; k++) p[k].revents = 0;
}

int run_inner_pty(fbx_opts *o, char *const *head, int nhead)
{
    tprompt t;
    struct termios old, raw;
    struct sigaction sa, old_winch;
    char name[128], buf[65536];
    int master, slave = -1, st = 0, have_old = 0, in_open = 1, m_open = 1;
    pid_t pid;
    memset(&t, 0, sizeof t);
    t.ask = -1;
    master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0 || grantpt(master) || unlockpt(master) ||
        ptsname_r(master, name, sizeof name) ||
        (slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC)) < 0) {
        fbx_warn("no pty for the command: %s; nothing ran", strerror(errno));
        if (master >= 0) close(master);
        return 126;
    }
    copy_winsz(1, slave);
    pid = spawn(o, head, nhead, &t.ask, slave, -1);
    close(slave);
    if (pid < 0) {
        close(master);
        return 126;
    }
    signal(SIGPIPE, SIG_IGN);
    if (!tcgetattr(0, &old)) {
        have_old = 1;
        raw = old;
        raw.c_iflag &= ~(tcflag_t)(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
        raw.c_oflag &= ~(tcflag_t)OPOST;
        raw.c_cflag &= ~(tcflag_t)(CSIZE | PARENB);
        raw.c_cflag |= CS8;
        raw.c_lflag &= ~(tcflag_t)(ECHO | ICANON | IEXTEN | ISIG);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr(0, TCSAFLUSH, &raw);
    }
    g_master = master;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_winch;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGWINCH, &sa, &old_winch);
    t.prompt_fd = 1;
    t.key_fd = 0;
    t.out_fd = 1;
    t.eol = "\r\n";
    for (;;) {
        struct pollfd p[3];
        int np = 0, ii = -1, ia = -1, im = -1;
        ssize_t n;
        if (in_open) { ii = np; p[np++].fd = 0; }
        if (!t.eof && t.ask >= 0) { ia = np; p[np++].fd = t.ask; }
        if (m_open && !tp_holding_full(&t)) { im = np; p[np++].fd = master; }
        poll_in(p, np);
        if (ia >= 0 && p[ia].revents) tp_events(&t);
        if (ii >= 0 && p[ii].revents) {
            n = read(0, buf, sizeof buf);
            if (n > 0) tp_keys(&t, buf, (size_t)n, master);
            else if (!(n < 0 && errno == EINTR)) in_open = 0;
        }
        if (im >= 0 && p[im].revents) {
            n = read(master, buf, sizeof buf);
            if (n > 0) {
                tp_output(&t, buf, (size_t)n);
                continue;
            }
            if (!(n < 0 && errno == EINTR)) m_open = 0;
        }
        if (reap(pid, &st)) {
            if (m_open) drain(&t, master);
            break;
        }
    }
    sigaction(SIGWINCH, &old_winch, NULL);
    g_master = -1;
    tp_flush_held(&t);
    if (have_old) tcsetattr(0, TCSADRAIN, &old);
    tp_close(&t);
    close(master);
    return exit_code(st);
}

static void cbreak(int fd, int on, int *is_on, struct termios *saved)
{
    struct termios cb;
    if (on && !*is_on) {
        if (tcgetattr(fd, saved)) return;
        cb = *saved;
        cb.c_lflag &= ~(tcflag_t)(ECHO | ICANON);
        cb.c_cc[VMIN] = 1;
        cb.c_cc[VTIME] = 0;
        if (!tcsetattr(fd, TCSAFLUSH, &cb)) *is_on = 1;
    } else if (!on && *is_on) {
        *is_on = 0;
        tcsetattr(fd, TCSADRAIN, saved);
    }
}

int run_dev_tty(fbx_opts *o, char *const *head, int nhead, int tty_fd)
{
    tprompt t;
    struct termios saved;
    struct sigaction sa, old_int;
    char buf[65536];
    int errp[2] = {-1, -1}, pipe_err = isatty(2), st = 0, cb_on = 0;
    int err_open;
    pid_t pid;
    memset(&t, 0, sizeof t);
    t.ask = -1;
    if (pipe_err && pipe2(errp, O_CLOEXEC)) pipe_err = 0;
    pid = spawn(o, head, nhead, &t.ask, -1, pipe_err ? errp[1] : -1);
    if (pipe_err) close(errp[1]);
    if (pid < 0) {
        if (pipe_err) close(errp[0]);
        close(tty_fd);
        return 126;
    }
    signal(SIGPIPE, SIG_IGN);
    g_child = (sig_atomic_t)pid;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_int;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, &old_int);
    t.prompt_fd = tty_fd;
    t.key_fd = tty_fd;
    t.out_fd = pipe_err ? 2 : tty_fd;
    t.eol = "\n";
    err_open = pipe_err;
    for (;;) {
        struct pollfd p[3];
        int np = 0, ia = -1, it = -1, ie = -1;
        ssize_t n;
        cbreak(tty_fd, t.cur != NULL, &cb_on, &saved);
        if (!t.eof && t.ask >= 0) { ia = np; p[np++].fd = t.ask; }
        if (t.cur) { it = np; p[np++].fd = tty_fd; }
        if (err_open && !tp_holding_full(&t)) {
            ie = np;
            p[np++].fd = errp[0];
        }
        poll_in(p, np);
        if (ia >= 0 && p[ia].revents) tp_events(&t);
        if (it >= 0 && p[it].revents && t.cur) {
            n = read(tty_fd, buf, 64);
            if (n > 0 && tp_keys(&t, buf, (size_t)n, -1))
                kill(-pid, SIGINT);
        }
        if (ie >= 0 && p[ie].revents) {
            n = read(errp[0], buf, sizeof buf);
            if (n > 0) {
                tp_output(&t, buf, (size_t)n);
                continue;
            }
            if (!(n < 0 && errno == EINTR)) err_open = 0;
        }
        if (reap(pid, &st)) {
            if (err_open) drain(&t, errp[0]);
            break;
        }
    }
    cbreak(tty_fd, 0, &cb_on, &saved);
    tp_flush_held(&t);
    sigaction(SIGINT, &old_int, NULL);
    g_child = 0;
    if (pipe_err) close(errp[0]);
    tp_close(&t);
    close(tty_fd);
    return exit_code(st);
}
