/* util.h -- small helpers shared by every part of fusebox: growable
 * buffers, string vectors, logging, a tiny JSON reader and path helpers. */
#ifndef FBX_UTIL_H
#define FBX_UTIL_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include <sys/types.h>

#define FBX_ATTR_FMT(a, b) __attribute__((format(printf, a, b)))

typedef struct { char *p; size_t n, cap; } sbuf;
void sb_add(sbuf *b, const void *s, size_t n);
void sb_puts(sbuf *b, const char *s);
void sb_putc(sbuf *b, char c);
void sb_printf(sbuf *b, const char *fmt, ...) FBX_ATTR_FMT(2, 3);
void sb_json_str(sbuf *b, const char *s);
void sb_json_strn(sbuf *b, const char *s, size_t n);
void sb_free(sbuf *b);
char *sb_take(sbuf *b);
static inline const char *sb_str(sbuf *b) { return b->p ? b->p : ""; }

typedef struct { char **v; size_t n, cap; } strvec;
void sv_push(strvec *v, const char *s);
void sv_pushn(strvec *v, char *s);
void sv_free(strvec *v);
int sv_has(const strvec *v, const char *s);

void *xmalloc(size_t n);
void *xcalloc(size_t a, size_t b);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);
char *xasprintf(const char *fmt, ...) FBX_ATTR_FMT(1, 2);

extern int fbx_verbose;
void fbx_warn(const char *fmt, ...) FBX_ATTR_FMT(1, 2);
void fbx_dbg(const char *fmt, ...) FBX_ATTR_FMT(1, 2);
_Noreturn void fbx_die(const char *fmt, ...) FBX_ATTR_FMT(1, 2);

double now_mono(void);
double now_wall(void);

/* The soft fd limit is raised to the hard one where a sandbox is served
 * (the fuse rung keeps a backing fd per file the command has open) and
 * put back before the command runs, so it starts with the limit it had.
 * fbx_nofile_saved gives the limit to put back, when one was raised. */
void fbx_nofile_raise(void);
int fbx_nofile_saved(unsigned long long *cur);
void fbx_nofile_set(unsigned long long cur);
void fbx_nofile_restore(void);

typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } jtype;
typedef struct jval jval;
struct jval {
    jtype t;
    int b;            /* J_BOOL; J_NUM: written with . or e (a float) */
    double num;
    char *s;          /* J_STR */
    size_t n;         /* items in v (and k for objects) */
    jval **v;
    char **k;
};
jval *json_parse(const char *s, size_t len, const char **err);
void json_dump(sbuf *b, const jval *j);
void json_free(jval *j);
jval *json_get(const jval *o, const char *key);
const char *json_gets(const jval *o, const char *key);
double json_getn(const jval *o, const char *key, double dflt);
int json_getb(const jval *o, const char *key, int dflt);

char *path_join(const char *a, const char *b);
char *path_norm(const char *p);
char *path_abs(const char *p);
int path_under(const char *p, const char *root);
const char *path_base(const char *p);
char *path_dir(const char *p);
char *fd_path(int fd);
char *read_text(const char *path, size_t *len);
int write_all(int fd, const void *b, size_t n);
int write_text(const char *path, const char *s, int mode);
unsigned char *b64_decode(const char *s, size_t *outlen);
const char *home_dir(void);

#endif
