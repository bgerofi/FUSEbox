/* config.c -- port of config.py: load/validate a JSON config, add a saved
 * rule under flock, and apply option presets. */
#include "fusebox.h"
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *const LIST_OPTS[] = {
    "connect", "write", "secret", "protect_read", "read_ok", "gate",
    "protect_write", NULL};
static const char *const BOOL_OPTS[] = {
    "trap_read", "no_handoff", "no_guard", "no_trap_exec", NULL};

static const char *rule_error(const jval *r)
{
    const char *k, *p;
    const jval *s, *h;
    size_t i;
    if (!r || r->t != J_OBJ) return "not an object";
    k = json_gets(r, "kind");
    if (!k || kind_of(k) < 0)
        return "kind must be one of read, write, exec, connect";
    if (!json_gets(r, "decision") || dec_of(json_gets(r, "decision")) < 0)
        return "decision must be one of allow, deny, ask";
    p = json_gets(r, "path");
    if (!p || !*p) return "path must be a non-empty string";
    if (!(p[0] == '/' || p[0] == '~' || (!strcmp(k, "connect") && p[0] == '@')))
        return "path must be absolute or start with ~";
    s = json_get(r, "sub");
    if (s && s->t != J_BOOL) return "sub must be true or false";
    h = json_get(r, "hosts");
    if (h && h->t != J_NULL) {
        if (h->t != J_ARR) return "hosts must be a list of host names";
        for (i = 0; i < h->n; i++)
            if (h->v[i]->t != J_STR || !h->v[i]->s[0])
                return "hosts must be a list of host names";
    }
    return NULL;
}

static int str_list_ok(const jval *v)
{
    size_t i;
    if (v->t == J_STR) return v->s[0] != 0;
    if (v->t != J_ARR) return 0;
    for (i = 0; i < v->n; i++)
        if (v->v[i]->t != J_STR || !v->v[i]->s[0]) return 0;
    return 1;
}

static int one_of(const char *s, const char *const *set)
{
    for (; *set; set++)
        if (!strcmp(s, *set)) return 1;
    return 0;
}

static char *validate(jval *d, const char *path)
{
    static const char *const rungs[] = {"auto", "fuse", "landlock", "seccomp", NULL};
    static const char *const vias[] = {"auto", "fuse", "seccomp", "landlock", NULL};
    static const char *const socks[] = {"deny", "ask", NULL};
    jval *rules, *v;
    size_t i;
    if (d->t != J_OBJ) return xasprintf("%s: not a JSON object", path);
    rules = json_get(d, "rules");
    if (!rules) {
        d->v = xrealloc(d->v, (d->n + 1) * sizeof *d->v);
        d->k = xrealloc(d->k, (d->n + 1) * sizeof *d->k);
        d->k[d->n] = xstrdup("rules");
        d->v[d->n] = xcalloc(1, sizeof(jval));
        d->v[d->n]->t = J_ARR;
        d->n++;
        rules = d->v[d->n - 1];
    }
    if (rules->t != J_ARR) return xasprintf("%s: \"rules\" is not a list", path);
    for (i = 0; i < rules->n; i++) {
        const char *bad = rule_error(rules->v[i]);
        if (bad) return xasprintf("%s: rule %zu: %s", path, i + 1, bad);
    }
#define CHK_ENUM(key, set, msg) \
    if ((v = json_get(d, key)) && v->t != J_NULL && \
        (v->t != J_STR || !one_of(v->s, set))) \
        return xasprintf("%s: " msg, path);
    CHK_ENUM("rung", rungs, "\"rung\" must be one of auto, fuse, landlock, seccomp")
    CHK_ENUM("sockets", socks, "\"sockets\" must be \"deny\" or \"ask\"")
    CHK_ENUM("read_via", vias, "\"read_via\" must be one of auto, fuse, seccomp, landlock")
#undef CHK_ENUM
    if ((v = json_get(d, "timeout")) && v->t != J_NULL &&
        (v->t != J_NUM || !isfinite(v->num) || v->num < 0))
        return xasprintf("%s: \"timeout\" must be a finite number >= 0", path);
    for (i = 0; LIST_OPTS[i]; i++)
        if ((v = json_get(d, LIST_OPTS[i])) && v->t != J_NULL && !str_list_ok(v))
            return xasprintf("%s: '%s' must be a non-empty string or list of "
                             "strings", path, LIST_OPTS[i]);
    for (i = 0; BOOL_OPTS[i]; i++)
        if ((v = json_get(d, BOOL_OPTS[i])) && v->t != J_NULL && v->t != J_BOOL)
            return xasprintf("%s: '%s' must be true or false", path, BOOL_OPTS[i]);
    return NULL;
}

int config_load(const char *path, int missing_ok, jval **doc, char **err)
{
    size_t len;
    const char *jerr = NULL;
    char *txt = read_text(path, &len);
    jval *d;
    *doc = NULL;
    if (!txt) {
        if (missing_ok && errno == ENOENT) {
            *doc = json_parse("{\"rules\": []}", 13, NULL);
            return 0;
        }
        *err = xasprintf("%s: %s", path, strerror(errno));
        return -1;
    }
    d = json_parse(txt, len, &jerr);
    free(txt);
    if (!d) {
        *err = xasprintf("%s: %s", path, jerr ? jerr : "bad JSON");
        return -1;
    }
    if ((*err = validate(d, path))) {
        json_free(d);
        return -1;
    }
    *doc = d;
    return 0;
}

static void dump_indent(sbuf *b, const jval *j, int lvl)
{
    size_t i;
    int k;
    if (j->t != J_ARR && j->t != J_OBJ) { json_dump(b, j); return; }
    if (!j->n) { sb_puts(b, j->t == J_ARR ? "[]" : "{}"); return; }
    sb_putc(b, j->t == J_ARR ? '[' : '{');
    for (i = 0; i < j->n; i++) {
        sb_puts(b, i ? ",\n" : "\n");
        for (k = 0; k <= lvl; k++) sb_putc(b, ' ');
        if (j->t == J_OBJ) { sb_json_str(b, j->k[i]); sb_puts(b, ": "); }
        dump_indent(b, j->v[i], lvl + 1);
    }
    sb_putc(b, '\n');
    for (k = 0; k < lvl; k++) sb_putc(b, ' ');
    sb_putc(b, j->t == J_ARR ? ']' : '}');
}

static int same_rule(const jval *a, const jval *b)
{
    sbuf x = {0}, y = {0};
    const char *f[] = {"kind", "path", "decision"};
    int i, r = 1;
    for (i = 0; i < 3; i++) {
        const char *p = json_gets(a, f[i]), *q = json_gets(b, f[i]);
        if (!p || !q || strcmp(p, q)) return 0;
    }
    if (json_getb(a, "sub", 0) != json_getb(b, "sub", 0)) return 0;
    /* hosts compared as written (the C side always writes one host) */
    json_dump(&x, json_get(a, "hosts"));
    json_dump(&y, json_get(b, "hosts"));
    if (strcmp(sb_str(&x), sb_str(&y))) r = 0;
    sb_free(&x);
    sb_free(&y);
    return r;
}

int config_add_rule(const char *path, const char *rule_json, char **err)
{
    jval *rule = json_parse(rule_json, strlen(rule_json), NULL), *doc = NULL;
    jval *rules;
    const char *bad = rule_error(rule);
    char *dir, *lock, *tmp;
    int fd, ret = 0;
    size_t i;
    if (bad) {
        *err = xasprintf("%s: %s", path, bad);
        json_free(rule);
        return -1;
    }
    dir = path_dir(path);
    mkdir(dir, 0700);
    free(dir);
    lock = xasprintf("%s.lock", path);
    fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    free(lock);
    if (fd < 0 || flock(fd, LOCK_EX)) {
        *err = xasprintf("%s.lock: %s", path, strerror(errno));
        if (fd >= 0) close(fd);
        json_free(rule);
        return -1;
    }
    if (config_load(path, 1, &doc, err)) { ret = -1; goto out; }
    rules = json_get(doc, "rules");
    for (i = 0; i < rules->n; i++)
        if (same_rule(rules->v[i], rule)) goto out;
    {
        char date[16];
        time_t t = time(NULL);
        jval *sv = xcalloc(1, sizeof *sv);
        sbuf b = {0};
        strftime(date, sizeof date, "%Y-%m-%d", localtime(&t));
        sv->t = J_STR;
        sv->s = xstrdup(date);
        rule->v = xrealloc(rule->v, (rule->n + 1) * sizeof *rule->v);
        rule->k = xrealloc(rule->k, (rule->n + 1) * sizeof *rule->k);
        rule->k[rule->n] = xstrdup("saved");
        rule->v[rule->n++] = sv;
        rules->v = xrealloc(rules->v, (rules->n + 1) * sizeof *rules->v);
        rules->v[rules->n++] = rule;
        rule = NULL;
        dump_indent(&b, doc, 0);
        sb_putc(&b, '\n');
        tmp = xasprintf("%s.tmp", path);
        if (write_text(tmp, b.p, 0600) || rename(tmp, path)) {
            *err = xasprintf("%s: %s", path, strerror(errno));
            ret = -1;
        }
        free(tmp);
        sb_free(&b);
    }
out:
    close(fd);
    json_free(rule);
    json_free(doc);
    return ret;
}

static void prepend_list(strvec *dst, const jval *v)
{
    strvec n = {0};
    size_t i;
    if (v->t == J_STR) sv_push(&n, v->s);
    else for (i = 0; i < v->n; i++) sv_push(&n, v->v[i]->s);
    for (i = 0; i < dst->n; i++) sv_push(&n, dst->v[i]);
    sv_free(dst);
    *dst = n;
}

void config_apply(fbx_opts *o, const jval *d)
{
    const jval *v;
    strvec *lists[] = {&o->connect, &o->write, &o->secret, &o->protect_read,
                       &o->read_ok, &o->gate, &o->protect_write};
    static const char *const names[] = {"connect", "write", "secret",
        "protect_read", "read_ok", "gate", "protect_write"};
    size_t i;
    if ((v = json_get(d, "rung")) && v->t == J_STR && !(o->explicit_ & EX_RUNG))
        o->rung = v->s;
    if ((v = json_get(d, "sockets")) && v->t == J_STR &&
        !(o->explicit_ & EX_SOCKETS))
        o->sockets = v->s;
    if ((v = json_get(d, "read_via")) && v->t == J_STR &&
        !(o->explicit_ & EX_READ_VIA))
        o->read_via = v->s;
    if ((v = json_get(d, "timeout")) && v->t == J_NUM &&
        !(o->explicit_ & EX_TIMEOUT))
        o->timeout = v->num;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if ((v = json_get(d, names[i])) && v->t != J_NULL)
            prepend_list(lists[i], v);
    if (json_getb(d, "trap_read", 0) && !(o->explicit_ & EX_TRAP_READ))
        o->trap_read = 1;
    if (json_getb(d, "no_handoff", 0) && !(o->explicit_ & EX_NO_HANDOFF))
        o->no_handoff = 1;
    if (json_getb(d, "no_guard", 0) && !(o->explicit_ & EX_GUARD))
        o->guard = 0;
    if (json_getb(d, "no_trap_exec", 0) && !(o->explicit_ & EX_TRAP_EXEC))
        o->trap_exec = 0;
    o->config_rules = json_get(d, "rules");
}

