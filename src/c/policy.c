/* policy.c -- port of core.py: rule table, defaults, decisions. */
#include "policy.h"
#include <errno.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

const char *const KIND_NAMES[K_N] = {"read", "write", "exec", "connect"};
const char *const DEC_NAMES[3] = {"allow", "deny", "ask"};

char *HOME;
size_t HOME_LEN;
char HOSTNAME_[256];

const char *const SYSTEM_WRITE[] = {
    "/tmp", "/var/tmp", "/dev/shm", "/dev/pts", NULL};
const char *const SYSTEM_WRITE_EXACT[] = {
    "/dev/null", "/dev/zero", "/dev/full", "/dev/tty", "/dev/ptmx",
    "/dev/random", "/dev/urandom", NULL};
const char *const SECRETS[] = {
    ".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud", ".config/gh",
    ".kube", ".docker", ".netrc", ".git-credentials", ".password-store",
    ".pki", ".local/share/keyrings", ".mozilla", ".config/google-chrome",
    ".config/chromium", ".npmrc", ".pypirc", NULL};

static const char HANDOFF_RE[] =
    "/\\.git/hooks(/|$)|/\\.git/config$|/\\.gitmodules$"
    "|/\\.vscode/(tasks|launch|settings)\\.json$|/\\.claude/|/\\.cursor/"
    "|/\\.envrc$|/\\.github/workflows/|/(\\.?venv|env)/bin/|/\\.pth$";
static const char HOME_HANDOFF_RE[] =
    "(\\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv"
    "|zprofile|zlogin|tcshrc|cshrc|kshrc|inputrc)$"
    "|\\.config/(autostart|systemd/user|fish)/|\\.gitconfig$|\\.ssh/"
    "|\\.local/bin/|bin/)";

int kind_of(const char *s)
{
    int i;
    for (i = 0; i < K_N; i++)
        if (!strcmp(s, KIND_NAMES[i])) return i;
    return -1;
}

int dec_of(const char *s)
{
    int i;
    for (i = 0; i < 3; i++)
        if (!strcmp(s, DEC_NAMES[i])) return i;
    return -1;
}

static char *re_escape(const char *s)
{
    sbuf b = {0};
    for (; *s; s++) {
        if (strchr("\\.^$|?*+()[]{}", *s)) sb_putc(&b, '\\');
        sb_putc(&b, *s);
    }
    return sb_take(&b);
}

void fbx_globals_init(void)
{
    const char *h = home_dir();
    char rp[PATH_MAX];
    if (HOME) return;
    HOME = xstrdup(realpath(h, rp) ? rp : h);
    HOME_LEN = strlen(HOME);
    if (gethostname(HOSTNAME_, sizeof HOSTNAME_ - 1)) strcpy(HOSTNAME_, "?");
}

/* ---- (kind, path) map ---- */

static uint64_t rhash(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) h = (h ^ (unsigned char)*s) * 1099511628211ULL;
    return h;
}

static char *rkey(int kind, const char *path)
{
    size_t n = strlen(path);
    char *k = xmalloc(n + 3);
    k[0] = (char)('0' + kind);
    k[1] = ':';
    memcpy(k + 2, path, n + 1);
    return k;
}

static rslot *rfind(const rmap *m, const char *key)
{
    size_t i;
    if (!m->cap) return NULL;
    i = rhash(key) & (m->cap - 1);
    for (;;) {
        rslot *s = &m->s[i];
        if (!s->key) return (rslot *)s;
        if (s->key != (char *)1 && !strcmp(s->key, key)) return (rslot *)s;
        i = (i + 1) & (m->cap - 1);
    }
}

static void rgrow(rmap *m)
{
    rslot *old = m->s;
    size_t oc = m->cap, i;
    m->cap = oc ? oc * 2 : 64;
    m->s = xcalloc(m->cap, sizeof *m->s);
    m->n = 0;
    for (i = 0; i < oc; i++) {
        if (old[i].key && old[i].key != (char *)1) {
            rslot *s = rfind(m, old[i].key);
            *s = old[i];
            m->n++;
        }
    }
    free(old);
}

int rmap_get(const rmap *m, int kind, const char *path)
{
    char buf[512];
    char *k;
    rslot *s;
    size_t n = strlen(path);
    if (!m->n) return D_NONE;
    if (n + 3 <= sizeof buf) {
        buf[0] = (char)('0' + kind); buf[1] = ':';
        memcpy(buf + 2, path, n + 1);
        k = buf;
    } else k = rkey(kind, path);
    s = rfind(m, k);
    if (k != buf) free(k);
    return s && s->key ? s->dec : D_NONE;
}

void rmap_put(rmap *m, int kind, const char *path, int dec)
{
    char *k = rkey(kind, path);
    rslot *s;
    if ((m->n + 1) * 2 > m->cap) rgrow(m);
    s = rfind(m, k);
    if (s->key) { free(k); s->dec = dec; return; }
    s->key = k;
    s->dec = dec;
    m->n++;
}

/* Deletion rebuilds the table, which keeps lookups tombstone-free; rules
 * are removed only on config edits, never on the hot path. */
int rmap_del(rmap *m, int kind, const char *path)
{
    char *k = rkey(kind, path);
    rslot *s = rfind(m, k);
    size_t i;
    rmap nm = {0};
    int found = s && s->key;
    if (found) {
        free(s->key);
        s->key = (char *)1;
        for (i = 0; i < m->cap; i++) {
            if (m->s[i].key && m->s[i].key != (char *)1) {
                if ((nm.n + 1) * 2 > nm.cap) rgrow(&nm);
                *rfind(&nm, m->s[i].key) = m->s[i];
                nm.n++;
            }
        }
        free(m->s);
        *m = nm;
    }
    free(k);
    return found;
}

/* ---- canon: os.path.realpath (non-strict) + rstrip("/") ---- */

/* Python's non-strict realpath: resolve symlinks of components that exist,
 * keep the rest literally, collapse "." and "..". */
static void canon_into(sbuf *out, const char *path, int depth)
{
    const char *s = path;
    if (depth > 40) { sb_puts(out, path); return; }
    if (*s != '/') {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof cwd)) strcpy(cwd, "/");
        sb_free(out);
        canon_into(out, cwd, depth + 1);
    } else {
        sb_free(out);
    }
    while (*s) {
        const char *e;
        size_t n;
        while (*s == '/') s++;
        if (!*s) break;
        e = strchr(s, '/');
        n = e ? (size_t)(e - s) : strlen(s);
        if (n == 1 && s[0] == '.') { s += n; continue; }
        if (n == 2 && s[0] == '.' && s[1] == '.') {
            char *slash = out->p ? strrchr(out->p, '/') : NULL;
            if (slash) { out->n = (size_t)(slash - out->p); out->p[out->n] = 0; }
            s += n;
            continue;
        }
        {
            size_t keep = out->n;
            char link[PATH_MAX];
            ssize_t ln;
            sb_putc(out, '/');
            sb_add(out, s, n);
            ln = readlink(out->p, link, sizeof link - 1);
            if (ln > 0) {
                sbuf rest = {0};
                link[ln] = 0;
                out->n = keep;
                if (out->p) out->p[keep] = 0;
                if (link[0] == '/') sb_puts(&rest, link);
                else {
                    sb_add(&rest, out->p ? out->p : "", keep);
                    sb_putc(&rest, '/');
                    sb_puts(&rest, link);
                }
                sb_puts(&rest, s + n);
                canon_into(out, rest.p, depth + 1);
                sb_free(&rest);
                return;
            }
        }
        s += n;
    }
}

char *canon(const char *p)
{
    sbuf b = {0};
    canon_into(&b, p, 0);
    while (b.n > 1 && b.p[b.n - 1] == '/') b.p[--b.n] = 0;
    if (!b.n) sb_putc(&b, '/');
    return sb_take(&b);
}

char *show(const char *p, size_t limit)
{
    sbuf b = {0};
    size_t i, n = strlen(p);
    for (i = 0; i < n && i < limit; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c >= 0x20 && c < 0x7f && c != 0x5c) sb_putc(&b, (char)c);
        else sb_printf(&b, "\\x%02x", c);
    }
    if (n > limit) sb_puts(&b, "...");
    return sb_take(&b);
}

/* ---- construction ---- */

void policy_opts_init(policy_opts *o)
{
    memset(o, 0, sizeof *o);
    o->read_default = D_ALLOW;
    o->write_default = D_ASK;
    o->exec_default = D_ALLOW;
    o->connect_default = D_DENY;
    o->handoff = 1;
    o->secrets = 1;
}

static char *home_rel(const char *s)
{
    if (s[0] == '~' && (s[1] == '/' || !s[1])) return xasprintf("%s%s", HOME, s + 1);
    if (s[0] != '/') return xasprintf("%s/%s", HOME, s);
    return xstrdup(s);
}

static void policy_load_store(policy *p, const char *path);

void policy_init(policy *p, const policy_opts *o)
{
    size_t i;
    sbuf re = {0};
    fbx_globals_init();
    memset(p, 0, sizeof *p);
    pthread_mutex_init(&p->lock, NULL);
    p->dflt[K_READ] = o->read_default;
    p->dflt[K_WRITE] = o->write_default;
    p->dflt[K_EXEC] = o->exec_default;
    p->dflt[K_CONNECT] = o->connect_default;
    p->store = o->store ? xstrdup(o->store) : NULL;
    p->save_config = o->save_config ? xstrdup(o->save_config) : NULL;
    for (i = 0; i < o->protect_write.n; i++)
        sv_pushn(&p->protected_, canon(o->protect_write.v[i]));
    for (i = 0; i < o->extra_secrets.n; i++) {
        char *h = home_rel(o->extra_secrets.v[i]);
        sv_pushn(&p->extra_secret, canon(h));
        free(h);
    }
    for (i = 0; SYSTEM_WRITE[i]; i++)
        rmap_put(&p->tree, K_WRITE, SYSTEM_WRITE[i], D_ALLOW);
    for (i = 0; SYSTEM_WRITE_EXACT[i]; i++)
        rmap_put(&p->exact, K_WRITE, SYSTEM_WRITE_EXACT[i], D_ALLOW);
    if (o->secrets) {
        for (i = 0; SECRETS[i]; i++) {
            char *s = xasprintf("%s/%s", HOME, SECRETS[i]);
            rmap_put(&p->tree, K_READ, s, D_ASK);
            rmap_put(&p->tree, K_WRITE, s, D_ASK);
            free(s);
        }
    }
    for (i = 0; i < p->extra_secret.n; i++) {
        rmap_put(&p->tree, K_READ, p->extra_secret.v[i], D_ASK);
        rmap_put(&p->tree, K_WRITE, p->extra_secret.v[i], D_ASK);
    }
#define TREE_CANON(vec, kind, dec) \
    for (i = 0; i < (vec).n; i++) { \
        char *c_ = canon((vec).v[i]); \
        rmap_put(&p->tree, kind, c_, dec); \
        free(c_); \
    }
    TREE_CANON(o->protect_read, K_READ, D_ASK)
    TREE_CANON(o->read_ok, K_READ, D_ALLOW)
    TREE_CANON(o->write, K_WRITE, D_ALLOW)
    TREE_CANON(o->write_native, K_WRITE, D_ALLOW)
#undef TREE_CANON
#define EXACT_CANON(vec, kind, dec) \
    for (i = 0; i < (vec).n; i++) { \
        char *c_ = canon((vec).v[i]); \
        rmap_put(&p->exact, kind, c_, dec); \
        free(c_); \
    }
    EXACT_CANON(o->ask_exec, K_EXEC, D_ASK)
    EXACT_CANON(o->deny_exec, K_EXEC, D_DENY)
#undef EXACT_CANON
    for (i = 0; i < o->connect.n; i++) {
        const char *c = o->connect.v[i];
        if (c[0] == '@') rmap_put(&p->exact, K_CONNECT, c, D_ALLOW);
        else {
            char *cc = canon(c);
            rmap_put(&p->tree, K_CONNECT, cc, D_ALLOW);
            free(cc);
        }
    }
    if (o->handoff) {
        char *eh = re_escape(HOME);
        sb_printf(&re, "%s|%s/%s", HANDOFF_RE, eh, HOME_HANDOFF_RE);
        free(eh);
        if (regcomp(&p->handoff, re.p, REG_EXTENDED | REG_NOSUB))
            fbx_die("cannot compile handoff pattern");
        p->has_handoff = 1;
        sb_free(&re);
    }
    if (p->store && access(p->store, F_OK) == 0) policy_load_store(p, p->store);
}

/* ---- rules from a config file or --rules-b64 (port of load_rules) ---- */

static int host_matches(const jval *hosts)
{
    char short_[256];
    size_t i;
    char *dot;
    snprintf(short_, sizeof short_, "%s", HOSTNAME_);
    if ((dot = strchr(short_, '.'))) *dot = 0;
    for (i = 0; i < hosts->n; i++) {
        const jval *h = hosts->v[i];
        sbuf hs = {0};
        int ok;
        if (h->t == J_STR) sb_puts(&hs, h->s);
        else json_dump(&hs, h);
        ok = !fnmatch(sb_str(&hs), HOSTNAME_, FNM_NOESCAPE) ||
             !fnmatch(sb_str(&hs), short_, FNM_NOESCAPE);
        sb_free(&hs);
        if (ok) return 1;
    }
    return 0;
}

int policy_load_rules(policy *p, const jval *rules)
{
    size_t i;
    int skipped = 0;
    if (!rules || rules->t != J_ARR) return 0;
    for (i = 0; i < rules->n; i++) {
        const jval *r = rules->v[i];
        const jval *jk, *jp, *jd, *jh, *js;
        int kind, dec, sub;
        char *pth;
        if (r->t != J_OBJ) { skipped++; continue; }
        jk = json_get(r, "kind");
        jp = json_get(r, "path");
        jd = json_get(r, "decision");
        jh = json_get(r, "hosts");
        js = json_get(r, "sub");
        if (!jk || !jp || !jd) { skipped++; continue; }
        sub = js ? !(js->t == J_NULL || (js->t == J_BOOL && !js->b) ||
                     (js->t == J_NUM && js->num == 0) ||
                     (js->t == J_STR && !js->s[0]) ||
                     ((js->t == J_ARR || js->t == J_OBJ) && !js->n)) : 0;
        kind = jk->t == J_STR ? kind_of(jk->s) : -1;
        dec = jd->t == J_STR ? dec_of(jd->s) : -1;
        if (kind < 0 || dec < 0 || jp->t != J_STR || !jp->s[0] ||
            (jh && jh->t != J_ARR && jh->t != J_NULL &&
             !(jh->t == J_BOOL && !jh->b) && !(jh->t == J_STR && !jh->s[0]))) {
            skipped++;
            continue;
        }
        if (jh && jh->t == J_ARR && jh->n && !host_matches(jh)) continue;
        if (kind == K_CONNECT && jp->s[0] == '@') {
            pth = xstrdup(jp->s);
            sub = 0;
        } else {
            char *e = jp->s[0] == '~' && (jp->s[1] == '/' || !jp->s[1])
                          ? xasprintf("%s%s", home_dir(), jp->s + 1)
                          : xstrdup(jp->s);
            if (e[0] != '/') { free(e); skipped++; continue; }
            pth = canon(e);
            free(e);
        }
        if (dec == D_ALLOW && !policy_grantable(p, kind, pth, sub)) {
            free(pth);
            skipped++;
            continue;
        }
        policy_put(p, kind, pth, sub, dec);
        if (kind == K_WRITE && sub && dec == D_ALLOW)
            sv_push(&p->rule_write_roots, pth);
        if (kind == K_READ && (dec == D_ASK || dec == D_DENY))
            sv_push(&p->rule_read_roots, pth);
        free(pth);
    }
    return skipped;
}

static void policy_load_store(policy *p, const char *path)
{
    size_t len, i;
    char *txt = read_text(path, &len);
    const char *err = NULL;
    jval *j, *rules;
    if (!txt) return;
    j = json_parse(txt, len, &err);
    free(txt);
    if (!j) fbx_die("%s: bad JSON: %s", path, err ? err : "?");
    rules = json_get(j, "rules");
    for (i = 0; rules && rules->t == J_ARR && i < rules->n; i++) {
        const jval *r = rules->v[i];
        const char *k = json_gets(r, "kind"), *pt = json_gets(r, "path");
        const char *d = json_gets(r, "decision");
        sbuf s = {0};
        if (!k || !pt || !d || kind_of(k) < 0 || dec_of(d) < 0)
            fbx_die("%s: bad rule", path);
        policy_put(p, kind_of(k), pt, json_getb(r, "sub", 1), dec_of(d));
        json_dump(&s, r);
        sv_pushn(&p->persisted, sb_take(&s));
    }
    json_free(j);
}

/* ---- grants ---- */

static int under_or_eq(const char *p, const char *q)
{
    size_t n = strlen(q);
    return !strncmp(p, q, n) && (p[n] == 0 || p[n] == '/');
}

int policy_protected(policy *p, const char *path)
{
    size_t i;
    for (i = 0; i < p->protected_.n; i++)
        if (under_or_eq(path, p->protected_.v[i])) return 1;
    return 0;
}

int policy_grantable(policy *p, int kind, const char *path, int sub)
{
    size_t i;
    if (kind == K_EXEC && !sub) return 0;
    if (sub) {
        size_t n = strlen(path);
        while (n > 0 && path[n - 1] == '/') n--;
        if (!strcmp(path, HOME) ||
            (HOME_LEN > n && !strncmp(HOME, path, n) && HOME[n] == '/'))
            return 0;
    }
    if (kind == K_WRITE && !sub && p->has_handoff &&
        !regexec(&p->handoff, path, 0, NULL, 0))
        return 0;
    for (i = 0; SECRETS[i]; i++) {
        char q[PATH_MAX];
        snprintf(q, sizeof q, "%s/%s", HOME, SECRETS[i]);
        if (under_or_eq(path, q)) return 0;
    }
    for (i = 0; i < p->extra_secret.n; i++)
        if (under_or_eq(path, p->extra_secret.v[i])) return 0;
    return !policy_protected(p, path);
}

void policy_put(policy *p, int kind, const char *path, int sub, int dec)
{
    rmap_put(sub ? &p->tree : &p->exact, kind, path, dec);
}

static void save_store(policy *p)
{
    sbuf s = {0};
    size_t i;
    char *tmp;
    sb_puts(&s, "{\n \"rules\": [");
    for (i = 0; i < p->persisted.n; i++) {
        sb_puts(&s, i ? ",\n  " : "\n  ");
        sb_puts(&s, p->persisted.v[i]);
    }
    sb_puts(&s, "\n ]\n}");
    tmp = xasprintf("%s.tmp", p->store);
    if (write_text(tmp, s.p, 0644) || rename(tmp, p->store))
        fbx_warn("cannot save rules to %s: %s", p->store, strerror(errno));
    free(tmp);
    sb_free(&s);
}

int policy_add(policy *p, int kind, const char *path, int sub, int dec,
               int persist)
{
    pthread_mutex_lock(&p->lock);
    policy_put(p, kind, path, sub, dec);
    if (dec == D_DENY)
        sv_pushn(&p->denied, xasprintf("%c%c%s", sub ? 't' : 'e',
                                       '0' + kind, path));
    if (persist && p->save_config) {
        if (dec != D_ALLOW || policy_grantable(p, kind, path, sub)) {
            sbuf r = {0};
            char *err = NULL;
            sb_puts(&r, "{\"kind\": ");
            sb_json_str(&r, KIND_NAMES[kind]);
            sb_puts(&r, ", \"path\": ");
            sb_json_str(&r, path);
            sb_printf(&r, ", \"sub\": %s, \"decision\": ", sub ? "true" : "false");
            sb_json_str(&r, DEC_NAMES[dec]);
            sb_puts(&r, ", \"hosts\": [");
            sb_json_str(&r, HOSTNAME_);
            sb_puts(&r, "]}");
            if (config_add_rule(p->save_config, r.p, &err)) {
                fbx_warn("cannot save rule to %s: %s", p->save_config,
                         err ? err : "?");
                free(err);
            }
            sb_free(&r);
        } else {
            char *s = show(path, 300);
            fbx_warn("refused to save unsafe rule for %s", s);
            free(s);
        }
    } else if (persist && p->store) {
        sbuf r = {0};
        sb_puts(&r, "{\"kind\": ");
        sb_json_str(&r, KIND_NAMES[kind]);
        sb_puts(&r, ", \"path\": ");
        sb_json_str(&r, path);
        sb_printf(&r, ", \"sub\": %s, \"decision\": ", sub ? "true" : "false");
        sb_json_str(&r, DEC_NAMES[dec]);
        sb_putc(&r, '}');
        sv_pushn(&p->persisted, sb_take(&r));
        save_store(p);
    }
    pthread_mutex_unlock(&p->lock);
    return 0;
}

/* Forgets the denials answered so far for kind at or under dir, so that an
 * explicit grant (session exec --write) beats an earlier answer for one of
 * its files; rules from options and config stay.  Returns how many. */
int policy_clear_denials(policy *p, int kind, const char *dir)
{
    size_t i, j = 0;
    int n = 0;
    pthread_mutex_lock(&p->lock);
    for (i = 0; i < p->denied.n; i++) {
        char *e = p->denied.v[i];
        if (e[1] - '0' == kind && under_or_eq(e + 2, dir)) {
            rmap *m = e[0] == 't' ? &p->tree : &p->exact;
            if (rmap_get(m, kind, e + 2) == D_DENY &&
                rmap_del(m, kind, e + 2))
                n++;
            free(e);
        } else
            p->denied.v[j++] = e;
    }
    p->denied.n = j;
    pthread_mutex_unlock(&p->lock);
    return n;
}

/* ---- decisions ---- */

static int tree_rule(policy *p, int kind, const char *path)
{
    char buf[PATH_MAX];
    size_t n = strlen(path);
    if (n >= sizeof buf) n = sizeof buf - 1;
    memcpy(buf, path, n);
    buf[n] = 0;
    for (;;) {
        int r = rmap_get(&p->tree, kind, buf);
        char *slash;
        if (r != D_NONE || !strcmp(buf, "/")) return r;
        slash = strrchr(buf, '/');
        if (!slash) return D_NONE;
        if (slash == buf) buf[1] = 0;
        else *slash = 0;
    }
}

int policy_handoff(policy *p, const char *path)
{
    return p->has_handoff && !regexec(&p->handoff, path, 0, NULL, 0);
}

static int decide_locked(policy *p, int kind, const char *path, int fresh)
{
    int r;
    if (kind == K_WRITE && policy_protected(p, path)) return D_DENY;
    r = rmap_get(&p->exact, kind, path);
    if (r != D_NONE) return r;
    if (kind == K_CONNECT && path[0] == '@') return p->dflt[kind];
    r = tree_rule(p, kind, path);
    if (r == D_DENY) return r;
    if (kind == K_EXEC && fresh) return D_ASK;
    if (kind == K_WRITE && policy_handoff(p, path)) return D_ASK;
    return r == D_NONE ? p->dflt[kind] : r;
}

int policy_decide(policy *p, int kind, const char *path, int fresh)
{
    int r;
    pthread_mutex_lock(&p->lock);
    r = decide_locked(p, kind, path, fresh);
    pthread_mutex_unlock(&p->lock);
    return r;
}

int is_loader(const char *name)
{
    static const char re_s[] = "^ld(64)?([-.][^/]*)?\\.so(\\.[0-9]+)*$";
    regex_t re;
    int r;
    if (regcomp(&re, re_s, REG_EXTENDED | REG_NOSUB))
        fbx_die("cannot compile loader pattern");
    r = !regexec(&re, name, 0, NULL, 0);
    regfree(&re);
    return r;
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Not a loader: the kernel opens it the same way to run every dynamic
 * program, so its rule stays with the exec trap. */
void policy_exec_only(policy *p, strvec *out)
{
    strvec all = {0};
    size_t i, n0 = out->n;
    pthread_mutex_lock(&p->lock);
    for (i = 0; i < p->exact.cap; i++) {
        const rslot *s = &p->exact.s[i];
        if (!s->key || s->key == (char *)1) continue;
        if (s->key[0] == '0' + K_EXEC && s->dec != D_ALLOW)
            sv_push(&all, s->key + 2);
    }
    pthread_mutex_unlock(&p->lock);
    for (i = 0; i < all.n; i++) {
        struct stat st;
        if (stat(all.v[i], &st) == 0 && S_ISREG(st.st_mode)
            && !is_loader(path_base(all.v[i])))
            sv_push(out, all.v[i]);
    }
    sv_free(&all);
    if (out->n > n0)
        qsort(out->v + n0, out->n - n0, sizeof *out->v, cmp_str);
}
