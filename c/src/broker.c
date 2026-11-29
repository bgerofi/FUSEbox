/* broker.c -- port of core.Broker. One service thread replaces Python's
 * per-question timers and AutoAsker's per-answer threads. */
#include "broker.h"
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void fmt_num(sbuf *s, double v)
{
    if (v == floor(v) && fabs(v) < 1e15) sb_printf(s, "%.1f", v);
    else sb_printf(s, "%.6f", v);
}

void broker_record(broker *b, int kind, const char *path, const char *outcome,
                   const char *op, int pid, const char *exe, double wait)
{
    char key[64];
    int i;
    snprintf(key, sizeof key, "%s/%s", KIND_NAMES[kind], outcome);
    pthread_mutex_lock(&b->loglock);
    for (i = 0; i < b->ncounts; i++)
        if (!strcmp(b->counts[i].key, key)) break;
    if (i == b->ncounts && i < (int)(sizeof b->counts / sizeof b->counts[0])) {
        snprintf(b->counts[i].key, sizeof b->counts[i].key, "%s", key);
        b->counts[i].n = 0;
        b->ncounts++;
    }
    if (i < b->ncounts) b->counts[i].n++;
    if (b->logf) {
        sbuf e = {0};
        sb_printf(&e, "{\"t\": %.6f, \"kind\": ", now_wall());
        sb_json_str(&e, KIND_NAMES[kind]);
        sb_puts(&e, ", \"path\": ");
        sb_json_str(&e, path);
        sb_puts(&e, ", \"outcome\": ");
        sb_json_str(&e, outcome);
        if (op) { sb_puts(&e, ", \"op\": "); sb_json_str(&e, op); }
        if (pid) sb_printf(&e, ", \"pid\": %d", pid);
        if (exe) { sb_puts(&e, ", \"exe\": "); sb_json_str(&e, exe); }
        if (wait >= 0) sb_printf(&e, ", \"wait\": %.6f", wait);
        sb_puts(&e, "}\n");
        fwrite(e.p, 1, e.n, b->logf);
        fflush(b->logf);
        sb_free(&e);
    }
    pthread_mutex_unlock(&b->loglock);
}

static int cmp_counts(const void *a, const void *c)
{
    return strcmp((const char *)a, (const char *)c);
}

void broker_summary(broker *b, sbuf *out)
{
    int i;
    pthread_mutex_lock(&b->loglock);
    qsort(b->counts, (size_t)b->ncounts, sizeof b->counts[0], cmp_counts);
    sb_putc(out, '{');
    for (i = 0; i < b->ncounts; i++) {
        if (i) sb_puts(out, ", ");
        sb_json_str(out, b->counts[i].key);
        sb_printf(out, ": %ld", b->counts[i].n);
    }
    sb_putc(out, '}');
    pthread_mutex_unlock(&b->loglock);
}

static void pend_unref(pending *p)
{
    if (--p->refs) return;
    free(p->path);
    free(p->q);
    free(p->op);
    free(p->exe);
    free(p->cbs);
    free(p);
}

/* Unlink from the pending list; caller holds b->lock. */
static void pend_unlink(broker *b, pending *p)
{
    pending **pp;
    for (pp = &b->pend; *pp; pp = &(*pp)->next)
        if (*pp == p) { *pp = p->next; p->next = NULL; return; }
}

static pending *pend_by_id(broker *b, long id)
{
    pending *p;
    for (p = b->pend; p; p = p->next)
        if (p->id == id) return p;
    return NULL;
}

/* Mark settled and run callbacks; caller holds b->lock, which is dropped
 * around the callbacks and re-taken. Drops the table's reference. */
static void settle_locked(broker *b, pending *p, int allowed)
{
    settle_cb *cbs = p->cbs;
    size_t n = p->ncb, i;
    p->cbs = NULL;
    p->ncb = 0;
    p->done = 1;
    p->result = allowed;
    pthread_cond_broadcast(&b->cond);
    p->refs++;
    pthread_mutex_unlock(&b->lock);
    for (i = 0; i < n; i++) cbs[i].fn(cbs[i].arg, allowed);
    free(cbs);
    pthread_mutex_lock(&b->lock);
    p->refs--;
    pend_unref(p);
}

void broker_resettle(broker *b)
{
    pending *p, *nx;
    pthread_mutex_lock(&b->lock);
again:
    for (p = b->pend; p; p = nx) {
        int d;
        nx = p->next;
        d = policy_decide(b->pol, p->kind, p->path, p->fresh);
        if (d != D_ASK) {
            pend_unlink(b, p);
            pthread_mutex_unlock(&b->lock);
            if (b->ask) b->ask->cancel(b->ask, p->id);
            broker_record(b, p->kind, p->path,
                          d == D_ALLOW ? "allow-rule" : "deny-rule", p->op,
                          p->pid, p->exe, now_wall() - p->t0);
            pthread_mutex_lock(&b->lock);
            settle_locked(b, p, d == D_ALLOW);
            goto again;
        }
    }
    pthread_mutex_unlock(&b->lock);
}

static char *parent_of(const char *path)
{
    const char *s = strrchr(path, '/');
    if (!s || s == path) return xstrdup("/");
    return xstrndup(path, (size_t)(s - path));
}

int broker_answer(broker *b, long id, int dec, const char *scope,
                  const char *what, const char *source)
{
    pending *p;
    char outcome[48];
    pthread_mutex_lock(&b->lock);
    p = pend_by_id(b, id);
    if (!p) { pthread_mutex_unlock(&b->lock); return 0; }
    pend_unlink(b, p);
    pthread_mutex_unlock(&b->lock);
    if (p->path[0] == '@') what = "file";
    if (dec != D_ALLOW && !strcmp(scope, "once")) scope = "cmd";
    if (strcmp(scope, "once")) {
        int file = !strcmp(what, "file");
        char *target = file ? xstrdup(p->path) : parent_of(p->path);
        policy_add(b->pol, p->kind, target, !file, dec,
                   !strcmp(scope, "session"));
        free(target);
    }
    snprintf(outcome, sizeof outcome, "%s-%s", DEC_NAMES[dec], source);
    broker_record(b, p->kind, p->path, outcome, p->op, p->pid, p->exe,
                  now_wall() - p->t0);
    pthread_mutex_lock(&b->lock);
    settle_locked(b, p, dec == D_ALLOW);
    pthread_mutex_unlock(&b->lock);
    if (strcmp(scope, "once")) broker_resettle(b);
    return 1;
}

static void expire(broker *b, long id)
{
    if (broker_answer(b, id, D_DENY, "once", "file", "timeout") && b->ask)
        b->ask->cancel(b->ask, id);
}

static void *svc_main(void *arg)
{
    broker *b = arg;
    pthread_mutex_lock(&b->lock);
    while (!b->svc_stop) {
        pending *p;
        double soonest = 0, now;
        long due = 0;
        if (b->nauto) {
            long id = b->autoq[--b->nauto];
            pthread_mutex_unlock(&b->lock);
            broker_answer(b, id, b->auto_dec, "once", "file", b->auto_src);
            pthread_mutex_lock(&b->lock);
            continue;
        }
        now = now_mono();
        for (p = b->pend; p; p = p->next) {
            if (!p->deadline) continue;
            if (p->deadline <= now) { due = p->id; break; }
            if (!soonest || p->deadline < soonest) soonest = p->deadline;
        }
        if (due) {
            pthread_mutex_unlock(&b->lock);
            expire(b, due);
            pthread_mutex_lock(&b->lock);
            continue;
        }
        if (soonest) {
            struct timespec ts;
            double w = now_wall() + (soonest - now);
            ts.tv_sec = (time_t)w;
            ts.tv_nsec = (long)((w - (double)ts.tv_sec) * 1e9);
            pthread_cond_timedwait(&b->cond, &b->lock, &ts);
        } else {
            pthread_cond_wait(&b->cond, &b->lock);
        }
    }
    pthread_mutex_unlock(&b->lock);
    return NULL;
}

void broker_init(broker *b, policy *pol, asker *a, const char *log,
                 double timeout)
{
    memset(b, 0, sizeof *b);
    b->pol = pol;
    b->ask = a;
    if (a) a->broker = b;
    b->timeout = (isfinite(timeout) && timeout > 0) ? timeout : 0;
    pthread_mutex_init(&b->lock, NULL);
    pthread_mutex_init(&b->loglock, NULL);
    pthread_cond_init(&b->cond, NULL);   /* CLOCK_REALTIME waits */
    b->next_id = 1;
    if (log && !(b->logf = fopen(log, "a")))
        fbx_die("cannot open log %s: %s", log, strerror(errno));
    if (pthread_create(&b->svc, NULL, svc_main, b))
        fbx_die("cannot start broker thread");
    b->svc_started = 1;
}

static char *build_q(broker *b, long id, int kind, const char *path,
                     int fresh, const reqinfo *info)
{
    sbuf q = {0};
    sb_printf(&q, "{\"id\": %ld, \"kind\": ", id);
    sb_json_str(&q, KIND_NAMES[kind]);
    sb_puts(&q, ", \"path\": ");
    sb_json_str(&q, path);
    sb_printf(&q, ", \"fresh\": %s, \"host\": ", fresh ? "true" : "false");
    sb_json_str(&q, HOSTNAME_);
    sb_puts(&q, ", \"home\": ");
    sb_json_str(&q, HOME);
    if (info) {
        if (info->op) { sb_puts(&q, ", \"op\": "); sb_json_str(&q, info->op); }
        if (info->pid) sb_printf(&q, ", \"pid\": %d", info->pid);
        if (info->exe) { sb_puts(&q, ", \"exe\": "); sb_json_str(&q, info->exe); }
        if (info->extra && info->extra[0]) {
            sb_puts(&q, ", ");
            sb_puts(&q, info->extra);
        }
    }
    if (b->timeout) { sb_puts(&q, ", \"timeout\": "); fmt_num(&q, b->timeout); }
    sb_putc(&q, '}');
    return sb_take(&q);
}

/* Returns R_ALLOW/R_DENY, or R_PENDING with *out holding a reference
 * (when out is given) or cb registered. */
static int request(broker *b, int kind, const char *path,
                   const reqinfo *info, settle_fn cb, void *arg, int fresh,
                   pending **out)
{
    int d = policy_decide(b->pol, kind, path, fresh);
    pending *p;
    int isnew = 0;
    if (d == D_ALLOW) return R_ALLOW;
    if (d == D_DENY) {
        broker_record(b, kind, path, "deny-policy", info ? info->op : NULL,
                      info ? info->pid : 0, info ? info->exe : NULL, -1);
        return R_DENY;
    }
    pthread_mutex_lock(&b->lock);
    if (b->closed || !b->ask) {
        pthread_mutex_unlock(&b->lock);
        broker_record(b, kind, path, "deny-noasker", info ? info->op : NULL,
                      info ? info->pid : 0, info ? info->exe : NULL, -1);
        return R_DENY;
    }
    for (p = b->pend; p; p = p->next)
        if (p->kind == kind && !strcmp(p->path, path)) break;
    if (!p) {
        isnew = 1;
        p = xcalloc(1, sizeof *p);
        p->id = b->next_id++;
        p->kind = kind;
        p->path = xstrdup(path);
        p->fresh = fresh;
        p->q = build_q(b, p->id, kind, path, fresh, info);
        if (info && info->op) p->op = xstrdup(info->op);
        if (info && info->exe) p->exe = xstrdup(info->exe);
        p->pid = info ? info->pid : 0;
        p->t0 = now_wall();
        p->refs = 1;
        p->next = b->pend;
        b->pend = p;
    }
    if (cb) {
        p->cbs = xrealloc(p->cbs, (p->ncb + 1) * sizeof *p->cbs);
        p->cbs[p->ncb].fn = cb;
        p->cbs[p->ncb].arg = arg;
        p->ncb++;
    }
    if (out) { p->refs++; *out = p; }
    if (isnew) p->refs++;          /* hold p across submit */
    pthread_mutex_unlock(&b->lock);
    if (isnew) {
        b->ask->submit(b->ask, p);
        pthread_mutex_lock(&b->lock);
        if (b->timeout && !p->done) {
            p->deadline = now_mono() + b->timeout;
            pthread_cond_broadcast(&b->cond);
        }
        pend_unref(p);
        pthread_mutex_unlock(&b->lock);
    }
    return R_PENDING;
}

int broker_request(broker *b, int kind, const char *path, const reqinfo *info,
                   settle_fn cb, void *arg, int fresh)
{
    return request(b, kind, path, info, cb, arg, fresh, NULL);
}

int broker_gate(broker *b, int kind, const char *path, const reqinfo *info,
                int fresh)
{
    pending *p = NULL;
    int r = request(b, kind, path, info, NULL, NULL, fresh, &p);
    if (r != R_PENDING) return r;
    pthread_mutex_lock(&b->lock);
    if (b->timeout && !p->done) {
        struct timespec ts;
        double w = now_wall() + b->timeout;
        ts.tv_sec = (time_t)w;
        ts.tv_nsec = (long)((w - (double)ts.tv_sec) * 1e9);
        while (!p->done) {
            if (pthread_cond_timedwait(&b->cond, &b->lock, &ts) == ETIMEDOUT) {
                long id = p->id;
                pthread_mutex_unlock(&b->lock);
                expire(b, id);
                pthread_mutex_lock(&b->lock);
                break;
            }
        }
    }
    while (!p->done) pthread_cond_wait(&b->cond, &b->lock);
    r = p->result;
    pend_unref(p);
    pthread_mutex_unlock(&b->lock);
    return r;
}

void broker_close(broker *b)
{
    pthread_mutex_lock(&b->lock);
    b->closed = 1;
    while (b->pend) {
        pending *p = b->pend;
        b->pend = p->next;
        p->next = NULL;
        pthread_mutex_unlock(&b->lock);
        broker_record(b, p->kind, p->path, "deny-closed", p->op, p->pid,
                      p->exe, -1);
        pthread_mutex_lock(&b->lock);
        settle_locked(b, p, 0);
    }
    b->svc_stop = 1;
    pthread_cond_broadcast(&b->cond);
    pthread_mutex_unlock(&b->lock);
    if (b->svc_started && !pthread_equal(pthread_self(), b->svc)) {
        pthread_join(b->svc, NULL);
        b->svc_started = 0;
    }
}

/* ---- AutoAsker: answer every question with a fixed decision ---- */

typedef struct { asker a; int dec; char src[8]; } auto_asker_t;

static void auto_submit(asker *a, const pending *p)
{
    auto_asker_t *x = (auto_asker_t *)a;
    broker *b = a->broker;
    pthread_mutex_lock(&b->lock);
    b->auto_dec = x->dec;
    b->auto_src = x->src;
    if (b->nauto == b->capauto) {
        b->capauto = b->capauto ? b->capauto * 2 : 16;
        b->autoq = xrealloc(b->autoq, b->capauto * sizeof *b->autoq);
    }
    b->autoq[b->nauto++] = p->id;
    pthread_cond_broadcast(&b->cond);
    pthread_mutex_unlock(&b->lock);
}

static void auto_cancel(asker *a, long id) { (void)a; (void)id; }

asker *auto_asker(const char *mode)
{
    auto_asker_t *x = xcalloc(1, sizeof *x);
    x->a.submit = auto_submit;
    x->a.cancel = auto_cancel;
    x->dec = strcmp(mode, "deny") ? D_ALLOW : D_DENY;
    snprintf(x->src, sizeof x->src, "%s", mode);
    return &x->a;
}

/* ---- FdAsker: JSON lines over a pair of fds (port of core.FdAsker) ---- */

typedef struct {
    asker a;
    int rfd, wfd;
    pthread_mutex_t wlock;
} fd_asker_t;

static void fd_send(fd_asker_t *x, const char *s, size_t n)
{
    pthread_mutex_lock(&x->wlock);
    write_all(x->wfd, s, n);
    pthread_mutex_unlock(&x->wlock);
}

static void fd_submit(asker *a, const pending *p)
{
    sbuf m = {0};
    sb_puts(&m, "{\"t\": \"ask\", ");
    sb_puts(&m, p->q + 1);
    sb_putc(&m, '\n');
    fd_send((fd_asker_t *)a, m.p, m.n);
    sb_free(&m);
}

static void fd_cancel(asker *a, long id)
{
    char buf[64];
    int n = snprintf(buf, sizeof buf, "{\"t\": \"cancel\", \"id\": %ld}\n", id);
    fd_send((fd_asker_t *)a, buf, (size_t)n);
}

static void fd_line(fd_asker_t *x, const char *line, size_t n)
{
    jval *m = json_parse(line, n, NULL);
    const char *t, *d, *scope, *what, *src;
    jval *jid;
    long id;
    if (!m) return;
    t = json_gets(m, "t");
    jid = json_get(m, "id");
    if (t && !strcmp(t, "answer") && jid) {
        if (jid->t == J_NUM) id = (long)jid->num;
        else if (jid->t == J_STR) id = strtol(jid->s, NULL, 10);
        else id = -1;
        d = json_gets(m, "decision");
        scope = json_gets(m, "scope");
        what = json_gets(m, "what");
        src = json_gets(m, "source");
        if (id >= 0)
            broker_answer(x->a.broker, id,
                          d && !strcmp(d, "allow") ? D_ALLOW : D_DENY,
                          scope ? scope : "once", what ? what : "file",
                          src ? src : "ask");
    }
    json_free(m);
}

static void *fd_reader(void *arg)
{
    fd_asker_t *x = arg;
    sbuf buf = {0};
    char tmp[4096];
    for (;;) {
        ssize_t n = read(x->rfd, tmp, sizeof tmp);
        char *nl;
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        sb_add(&buf, tmp, (size_t)n);
        while (buf.n && (nl = memchr(buf.p, '\n', buf.n))) {
            size_t ln = (size_t)(nl - buf.p);
            fd_line(x, buf.p, ln);
            memmove(buf.p, nl + 1, buf.n - ln - 1);
            buf.n -= ln + 1;
            buf.p[buf.n] = 0;
        }
    }
    sb_free(&buf);
    broker_close(x->a.broker);
    return NULL;
}

asker *fd_asker(int rfd, int wfd)
{
    fd_asker_t *x = xcalloc(1, sizeof *x);
    x->a.submit = fd_submit;
    x->a.cancel = fd_cancel;
    x->rfd = rfd;
    x->wfd = wfd;
    pthread_mutex_init(&x->wlock, NULL);
    return &x->a;
}

void fd_asker_start(asker *a)
{
    pthread_t t;
    if (pthread_create(&t, NULL, fd_reader, a)) fbx_die("cannot start asker");
    pthread_detach(t);
}
