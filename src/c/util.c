/* util.c -- buffers, logging, JSON reader, path helpers. */
#include "util.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

int fbx_verbose;

void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p) fbx_die("out of memory");
    return p;
}

void *xcalloc(size_t a, size_t b)
{
    void *p = calloc(a ? a : 1, b ? b : 1);
    if (!p) fbx_die("out of memory");
    return p;
}

void *xrealloc(void *p, size_t n)
{
    p = realloc(p, n ? n : 1);
    if (!p) fbx_die("out of memory");
    return p;
}

char *xstrdup(const char *s) { return xstrndup(s, strlen(s)); }

char *xstrndup(const char *s, size_t n)
{
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

char *xasprintf(const char *fmt, ...)
{
    va_list ap;
    char *s;
    va_start(ap, fmt);
    if (vasprintf(&s, fmt, ap) < 0) fbx_die("out of memory");
    va_end(ap);
    return s;
}

void sb_add(sbuf *b, const void *s, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap : 64;
        while (c < b->n + n + 1) c *= 2;
        b->p = xrealloc(b->p, c);
        b->cap = c;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}

void sb_puts(sbuf *b, const char *s) { sb_add(b, s, strlen(s)); }
void sb_putc(sbuf *b, char c) { sb_add(b, &c, 1); }

void sb_printf(sbuf *b, const char *fmt, ...)
{
    va_list ap;
    char tmp[512];
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n < sizeof tmp) { sb_add(b, tmp, (size_t)n); return; }
    {
        char *big = xmalloc((size_t)n + 1);
        va_start(ap, fmt);
        vsnprintf(big, (size_t)n + 1, fmt, ap);
        va_end(ap);
        sb_add(b, big, (size_t)n);
        free(big);
    }
}

void sb_json_strn(sbuf *b, const char *s, size_t n)
{
    size_t i;
    sb_putc(b, '"');
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') { sb_putc(b, '\\'); sb_putc(b, (char)c); }
        else if (c == '\n') sb_puts(b, "\\n");
        else if (c == '\t') sb_puts(b, "\\t");
        else if (c == '\r') sb_puts(b, "\\r");
        else if (c < 0x20 || c == 0x7f) sb_printf(b, "\\u%04x", c);
        else if (c >= 0x80) {
            /* Pass valid UTF-8 through; escape stray bytes as surrogates
             * the way Python's surrogateescape + json.dumps would. */
            int len = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc0 ? 2 : 0;
            int ok = len && i + (size_t)len <= n;
            int k;
            for (k = 1; ok && k < len; k++)
                if (((unsigned char)s[i + k] & 0xc0) != 0x80) ok = 0;
            if (ok) { sb_add(b, s + i, (size_t)len); i += (size_t)len - 1; }
            else sb_printf(b, "\\udc%02x", c);
        } else sb_putc(b, (char)c);
    }
    sb_putc(b, '"');
}

void sb_json_str(sbuf *b, const char *s)
{
    if (!s) { sb_puts(b, "null"); return; }
    sb_json_strn(b, s, strlen(s));
}

void sb_free(sbuf *b) { free(b->p); b->p = NULL; b->n = b->cap = 0; }

char *sb_take(sbuf *b)
{
    char *p = b->p ? b->p : xstrdup("");
    b->p = NULL;
    b->n = b->cap = 0;
    return p;
}

void sv_pushn(strvec *v, char *s)
{
    if (v->n + 2 > v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->v = xrealloc(v->v, v->cap * sizeof *v->v);
    }
    v->v[v->n++] = s;
    v->v[v->n] = NULL;
}

void sv_push(strvec *v, const char *s) { sv_pushn(v, xstrdup(s)); }

void sv_free(strvec *v)
{
    size_t i;
    for (i = 0; i < v->n; i++) free(v->v[i]);
    free(v->v);
    v->v = NULL;
    v->n = v->cap = 0;
}

int sv_has(const strvec *v, const char *s)
{
    size_t i;
    for (i = 0; i < v->n; i++)
        if (!strcmp(v->v[i], s)) return 1;
    return 0;
}

static void vlog(const char *pfx, const char *fmt, va_list ap)
{
    char buf[2048];
    int n = snprintf(buf, sizeof buf, "%s", pfx);
    vsnprintf(buf + n, sizeof buf - (size_t)n - 1, fmt, ap);
    n = (int)strlen(buf);
    buf[n++] = '\n';
    write_all(2, buf, (size_t)n);
}

void fbx_warn(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vlog("libfusebox: ", fmt, ap);
    va_end(ap);
}

void fbx_dbg(const char *fmt, ...)
{
    va_list ap;
    if (!fbx_verbose) return;
    va_start(ap, fmt);
    vlog("fusebox[debug]: ", fmt, ap);
    va_end(ap);
}

void fbx_die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vlog("libfusebox: ", fmt, ap);
    va_end(ap);
    _exit(126);
}

double now_mono(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

double now_wall(void)
{
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static rlim_t nofile_cur;
static int nofile_raised;

void fbx_nofile_raise(void)
{
    struct rlimit r;
    if (nofile_raised || getrlimit(RLIMIT_NOFILE, &r) != 0
        || r.rlim_cur >= r.rlim_max)
        return;
    rlim_t cur = r.rlim_cur;
    r.rlim_cur = r.rlim_max;
    if (setrlimit(RLIMIT_NOFILE, &r) != 0) {
        fbx_dbg("cannot raise the fd limit: %s", strerror(errno));
        return;
    }
    nofile_cur = cur;
    nofile_raised = 1;
}

int fbx_nofile_saved(unsigned long long *cur)
{
    if (nofile_raised)
        *cur = (unsigned long long)nofile_cur;
    return nofile_raised;
}

void fbx_nofile_set(unsigned long long cur)
{
    struct rlimit r;
    if (getrlimit(RLIMIT_NOFILE, &r) != 0 || (rlim_t)cur > r.rlim_max)
        return;
    r.rlim_cur = (rlim_t)cur;
    setrlimit(RLIMIT_NOFILE, &r);
}

void fbx_nofile_restore(void)
{
    if (nofile_raised)
        fbx_nofile_set((unsigned long long)nofile_cur);
}

/* ---- JSON reader: enough for the ask protocol, config and rules. ---- */

typedef struct { const char *s, *e; const char *err; int depth; } jctx;

static void jws(jctx *c)
{
    while (c->s < c->e && isspace((unsigned char)*c->s)) c->s++;
}

static jval *jnew(jtype t)
{
    jval *j = xcalloc(1, sizeof *j);
    j->t = t;
    return j;
}

static void put_utf8(sbuf *b, unsigned cp)
{
    char o[4];
    if (cp < 0x80) { o[0] = (char)cp; sb_add(b, o, 1); }
    else if (cp < 0x800) {
        o[0] = (char)(0xc0 | (cp >> 6)); o[1] = (char)(0x80 | (cp & 63));
        sb_add(b, o, 2);
    } else if (cp < 0x10000) {
        o[0] = (char)(0xe0 | (cp >> 12));
        o[1] = (char)(0x80 | ((cp >> 6) & 63));
        o[2] = (char)(0x80 | (cp & 63));
        sb_add(b, o, 3);
    } else {
        o[0] = (char)(0xf0 | (cp >> 18));
        o[1] = (char)(0x80 | ((cp >> 12) & 63));
        o[2] = (char)(0x80 | ((cp >> 6) & 63));
        o[3] = (char)(0x80 | (cp & 63));
        sb_add(b, o, 4);
    }
}

static int hex4(const char *s, unsigned *out)
{
    unsigned v = 0;
    int i;
    for (i = 0; i < 4; i++) {
        int c = s[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
        else return -1;
    }
    *out = v;
    return 0;
}

static char *jstr(jctx *c)
{
    sbuf b = {0};
    c->s++;
    while (c->s < c->e && *c->s != '"') {
        char ch = *c->s++;
        if (ch != '\\') { sb_putc(&b, ch); continue; }
        if (c->s >= c->e) break;
        ch = *c->s++;
        switch (ch) {
        case 'n': sb_putc(&b, '\n'); break;
        case 't': sb_putc(&b, '\t'); break;
        case 'r': sb_putc(&b, '\r'); break;
        case 'b': sb_putc(&b, '\b'); break;
        case 'f': sb_putc(&b, '\f'); break;
        case 'u': {
            unsigned cp, lo;
            if (c->e - c->s < 4 || hex4(c->s, &cp)) { c->err = "bad \\u"; goto bad; }
            c->s += 4;
            if (cp >= 0xd800 && cp < 0xdc00 && c->e - c->s >= 6 &&
                c->s[0] == '\\' && c->s[1] == 'u' && !hex4(c->s + 2, &lo) &&
                lo >= 0xdc00 && lo < 0xe000) {
                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                c->s += 6;
            } else if (cp >= 0xdc80 && cp < 0xdd00) {
                char raw = (char)(cp - 0xdc00);   /* surrogateescape byte */
                sb_putc(&b, raw);
                break;
            }
            put_utf8(&b, cp);
            break;
        }
        default: sb_putc(&b, ch);
        }
    }
    if (c->s >= c->e) { c->err = "unterminated string"; goto bad; }
    c->s++;
    return sb_take(&b);
bad:
    sb_free(&b);
    return NULL;
}

static jval *jparse(jctx *c);

static jval *jcontainer(jctx *c, int obj)
{
    jval *j = jnew(obj ? J_OBJ : J_ARR);
    size_t cap = 0;
    if (++c->depth > 64) { c->err = "too deep"; json_free(j); return NULL; }
    c->s++;
    jws(c);
    if (c->s < c->e && *c->s == (obj ? '}' : ']')) { c->s++; c->depth--; return j; }
    for (;;) {
        char *key = NULL;
        jval *v;
        jws(c);
        if (obj) {
            if (c->s >= c->e || *c->s != '"') { c->err = "expected key"; goto bad; }
            if (!(key = jstr(c))) goto bad;
            jws(c);
            if (c->s >= c->e || *c->s != ':') { free(key); c->err = "expected :"; goto bad; }
            c->s++;
        }
        if (!(v = jparse(c))) { free(key); goto bad; }
        if (j->n == cap) {
            cap = cap ? cap * 2 : 4;
            j->v = xrealloc(j->v, cap * sizeof *j->v);
            if (obj) j->k = xrealloc(j->k, cap * sizeof *j->k);
        }
        j->v[j->n] = v;
        if (obj) j->k[j->n] = key;
        j->n++;
        jws(c);
        if (c->s < c->e && *c->s == ',') { c->s++; continue; }
        if (c->s < c->e && *c->s == (obj ? '}' : ']')) { c->s++; break; }
        c->err = "expected , or end";
        goto bad;
    }
    c->depth--;
    return j;
bad:
    json_free(j);
    return NULL;
}

static jval *jparse(jctx *c)
{
    jws(c);
    if (c->s >= c->e) { c->err = "unexpected end"; return NULL; }
    if (*c->s == '{') return jcontainer(c, 1);
    if (*c->s == '[') return jcontainer(c, 0);
    if (*c->s == '"') {
        char *s = jstr(c);
        jval *j;
        if (!s) return NULL;
        j = jnew(J_STR);
        j->s = s;
        return j;
    }
    if (c->e - c->s >= 4 && !strncmp(c->s, "true", 4)) {
        jval *j = jnew(J_BOOL); j->b = 1; c->s += 4; return j;
    }
    if (c->e - c->s >= 5 && !strncmp(c->s, "false", 5)) {
        jval *j = jnew(J_BOOL); c->s += 5; return j;
    }
    if (c->e - c->s >= 4 && !strncmp(c->s, "null", 4)) {
        c->s += 4; return jnew(J_NULL);
    }
    if (*c->s == '-' || isdigit((unsigned char)*c->s)) {
        char tmp[64];
        size_t n = 0;
        jval *j;
        while (c->s < c->e && n < sizeof tmp - 1 &&
               strchr("+-0123456789.eE", *c->s)) tmp[n++] = *c->s++;
        tmp[n] = 0;
        j = jnew(J_NUM);
        j->num = strtod(tmp, NULL);
        j->b = strpbrk(tmp, ".eE") != NULL;     /* a float, to Python */
        return j;
    }
    c->err = "unexpected character";
    return NULL;
}

jval *json_parse(const char *s, size_t len, const char **err)
{
    jctx c;
    jval *j;
    c.s = s; c.e = s + len; c.err = NULL; c.depth = 0;
    j = jparse(&c);
    if (j) {
        jws(&c);
        if (c.s != c.e) { json_free(j); j = NULL; c.err = "trailing data"; }
    }
    if (err) *err = c.err;
    return j;
}

void json_free(jval *j)
{
    size_t i;
    if (!j) return;
    for (i = 0; i < j->n; i++) {
        json_free(j->v[i]);
        if (j->k) free(j->k[i]);
    }
    free(j->v);
    free(j->k);
    free(j->s);
    free(j);
}

jval *json_get(const jval *o, const char *key)
{
    size_t i;
    if (!o || o->t != J_OBJ) return NULL;
    for (i = 0; i < o->n; i++)
        if (!strcmp(o->k[i], key)) return o->v[i];
    return NULL;
}

const char *json_gets(const jval *o, const char *key)
{
    jval *v = json_get(o, key);
    return v && v->t == J_STR ? v->s : NULL;
}

double json_getn(const jval *o, const char *key, double dflt)
{
    jval *v = json_get(o, key);
    return v && v->t == J_NUM ? v->num : dflt;
}

int json_getb(const jval *o, const char *key, int dflt)
{
    jval *v = json_get(o, key);
    return v && v->t == J_BOOL ? v->b : dflt;
}

void json_dump(sbuf *b, const jval *j)
{
    size_t i;
    if (!j) { sb_puts(b, "null"); return; }
    switch (j->t) {
    case J_NULL: sb_puts(b, "null"); break;
    case J_BOOL: sb_puts(b, j->b ? "true" : "false"); break;
    case J_NUM:
        if (j->num == (double)(long long)j->num && j->num < 1e15 && j->num > -1e15)
            sb_printf(b, "%lld", (long long)j->num);
        else sb_printf(b, "%.17g", j->num);
        break;
    case J_STR: sb_json_str(b, j->s); break;
    case J_ARR:
        sb_putc(b, '[');
        for (i = 0; i < j->n; i++) {
            if (i) sb_puts(b, ", ");
            json_dump(b, j->v[i]);
        }
        sb_putc(b, ']');
        break;
    case J_OBJ:
        sb_putc(b, '{');
        for (i = 0; i < j->n; i++) {
            if (i) sb_puts(b, ", ");
            sb_json_str(b, j->k[i]);
            sb_puts(b, ": ");
            json_dump(b, j->v[i]);
        }
        sb_putc(b, '}');
        break;
    }
}

/* ---- paths ---- */

char *path_join(const char *a, const char *b)
{
    size_t n = strlen(a);
    if (b[0] == '/') return xstrdup(b);
    if (n && a[n - 1] == '/') return xasprintf("%s%s", a, b);
    return xasprintf("%s/%s", a, b);
}

/* os.path.normpath for absolute paths: collapse //, ., .. lexically. */
char *path_norm(const char *p)
{
    sbuf b = {0};
    const char *s = p;
    int abs_ = *p == '/';
    while (*s) {
        const char *e;
        size_t n;
        while (*s == '/') s++;
        if (!*s) break;
        e = strchr(s, '/');
        n = e ? (size_t)(e - s) : strlen(s);
        if (n == 1 && *s == '.') { s += n; continue; }
        if (n == 2 && s[0] == '.' && s[1] == '.' && b.n) {
            char *sl = strrchr(b.p, '/');
            b.n = sl ? (size_t)(sl - b.p) : 0;
            b.p[b.n] = 0;
            s += n;
            continue;
        }
        if (n == 2 && s[0] == '.' && s[1] == '.' && abs_) { s += n; continue; }
        if (abs_ || b.n) sb_putc(&b, '/');
        sb_add(&b, s, n);
        s += n;
    }
    if (!b.n) sb_puts(&b, abs_ ? "/" : ".");
    return sb_take(&b);
}

char *path_abs(const char *p)
{
    char cwd[PATH_MAX];
    char *j, *r;
    if (p[0] == '/') return path_norm(p);
    if (!getcwd(cwd, sizeof cwd)) strcpy(cwd, "/");
    j = path_join(cwd, p);
    r = path_norm(j);
    free(j);
    return r;
}

int path_under(const char *p, const char *root)
{
    size_t n = strlen(root);
    if (n == 1 && root[0] == '/') return p[0] == '/';
    return !strncmp(p, root, n) && (p[n] == 0 || p[n] == '/');
}

const char *path_base(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

char *path_dir(const char *p)
{
    const char *s = strrchr(p, '/');
    if (!s) return xstrdup(".");
    if (s == p) return xstrdup("/");
    return xstrndup(p, (size_t)(s - p));
}

char *fd_path(int fd)
{
    char link[64], buf[PATH_MAX];
    ssize_t n;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    n = readlink(link, buf, sizeof buf - 1);
    if (n < 0) return NULL;
    buf[n] = 0;
    return xstrdup(buf);
}

char *read_text(const char *path, size_t *len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    sbuf b = {0};
    char tmp[8192];
    ssize_t n;
    if (fd < 0) return NULL;
    while ((n = read(fd, tmp, sizeof tmp)) != 0) {
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            sb_free(&b);
            return NULL;
        }
        sb_add(&b, tmp, (size_t)n);
    }
    close(fd);
    if (len) *len = b.n;
    return sb_take(&b);
}

int write_all(int fd, const void *buf, size_t n)
{
    const char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

int write_text(const char *path, const char *s, int mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    int r;
    if (fd < 0) return -1;
    r = write_all(fd, s, strlen(s));
    if (close(fd)) r = -1;
    return r;
}

/* Strict base64 (Python's b64decode(validate=True)). */
unsigned char *b64_decode(const char *s, size_t *outlen)
{
    size_t n = strlen(s), i, o = 0;
    unsigned char *out;
    unsigned v = 0;
    int bits = 0, pad = 0;
    if (n % 4) return NULL;
    out = xmalloc(n / 4 * 3 + 1);
    for (i = 0; i < n; i++) {
        int c = (unsigned char)s[i], d;
        if (c == '=') {
            if (i < n - 2) { free(out); return NULL; }
            pad++;
            continue;
        }
        if (pad) { free(out); return NULL; }
        if (c >= 'A' && c <= 'Z') d = c - 'A';
        else if (c >= 'a' && c <= 'z') d = c - 'a' + 26;
        else if (c >= '0' && c <= '9') d = c - '0' + 52;
        else if (c == '+') d = 62;
        else if (c == '/') d = 63;
        else { free(out); return NULL; }
        v = (v << 6) | (unsigned)d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char)(v >> bits);
            v &= (1u << bits) - 1;
        }
    }
    out[o] = 0;
    *outlen = o;
    return out;
}

const char *home_dir(void)
{
    const char *h = getenv("HOME");
    struct passwd *pw;
    if (h && *h) return h;
    pw = getpwuid(getuid());
    return pw && pw->pw_dir ? pw->pw_dir : "/";
}
