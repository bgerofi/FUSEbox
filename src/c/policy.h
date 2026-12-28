/* policy.h -- the rule table and decision logic (port of core.Policy). */
#ifndef FBX_POLICY_H
#define FBX_POLICY_H
#include "util.h"
#include <pthread.h>
#include <regex.h>

enum { D_NONE = -1, D_ALLOW = 0, D_DENY = 1, D_ASK = 2 };
enum { K_READ = 0, K_WRITE, K_EXEC, K_CONNECT, K_N };
extern const char *const KIND_NAMES[K_N];
extern const char *const DEC_NAMES[3];
int kind_of(const char *s);
int dec_of(const char *s);

#define DEFAULT_TIMEOUT 30.0

/* (kind, path) -> decision, open addressing. */
typedef struct { char *key; int dec; } rslot;
typedef struct { rslot *s; size_t n, cap; } rmap;
int rmap_get(const rmap *m, int kind, const char *path);
void rmap_put(rmap *m, int kind, const char *path, int dec);
int rmap_del(rmap *m, int kind, const char *path);

typedef struct policy {
    pthread_mutex_t lock;
    rmap exact, tree;
    int dflt[K_N];
    char *store;
    char *save_config;
    strvec persisted;          /* JSON text of each persisted rule */
    strvec protected_;
    strvec extra_secret;
    strvec rule_write_roots;
    strvec rule_read_roots;
    strvec denied;             /* answered denials: 'e'|'t', '0'+kind, path */
    regex_t handoff;
    int has_handoff;
} policy;

typedef struct policy_opts {
    strvec write, protect_read, read_ok, connect, protect_write;
    strvec write_native;
    strvec extra_secrets;
    strvec deny_exec, ask_exec;      /* exact exec rules: deny, ask */
    int read_default, write_default, exec_default, connect_default;
    const char *store, *save_config;
    int handoff, secrets;
} policy_opts;

extern char *HOME;
extern size_t HOME_LEN;
extern char HOSTNAME_[256];
extern const char *const SECRETS[];
extern const char *const SYSTEM_WRITE[];
extern const char *const SYSTEM_WRITE_EXACT[];

void fbx_globals_init(void);
void policy_opts_init(policy_opts *o);
void policy_init(policy *p, const policy_opts *o);
char *canon(const char *p);
int policy_load_rules(policy *p, const jval *rules);
int policy_grantable(policy *p, int kind, const char *path, int sub);
int policy_protected(policy *p, const char *path);
void policy_put(policy *p, int kind, const char *path, int sub, int dec);
int policy_add(policy *p, int kind, const char *path, int sub, int dec,
               int persist);
int policy_handoff(policy *p, const char *path);
int policy_clear_denials(policy *p, int kind, const char *dir);
/* Returns D_ALLOW/D_DENY/D_ASK (port of Policy.decide). */
int policy_decide(policy *p, int kind, const char *path, int fresh);
/* The programs a rule keeps from running unasked (deny or ask on one
 * regular file), sorted, loaders left out (Policy.exec_only): the fuse
 * rung serves each of them execute-only.  Appends to out. */
void policy_exec_only(policy *p, strvec *out);
/* Whether a file name is an ELF program interpreter's (core.LOADER). */
int is_loader(const char *name);
int config_add_rule(const char *path, const char *rule_json, char **err);
int policy_is_secret(policy *p, const char *path);
char *show(const char *p, size_t limit);

#endif
