/* broker.h -- approval broker (port of core.Broker). Undecided accesses
 * become pending questions; requests for the same (kind, path) share one. */
#ifndef FBX_BROKER_H
#define FBX_BROKER_H
#include "policy.h"
#include <stdio.h>

typedef struct reqinfo {
    const char *op;
    int pid;                 /* 0: absent */
    const char *exe;
    const char *extra;       /* extra JSON members, e.g. "\"argv\": [..]" */
} reqinfo;

typedef void (*settle_fn)(void *arg, int allowed);
typedef struct { settle_fn fn; void *arg; } settle_cb;

typedef struct pending {
    struct pending *next;
    long id;
    int kind;
    char *path;
    int fresh;
    char *q;                 /* question JSON object text */
    char *op, *exe;
    int pid;
    double t0, deadline;     /* deadline 0: none */
    int done, result, refs;
    settle_cb *cbs;
    size_t ncb;
} pending;

struct broker;
typedef struct asker {
    void (*submit)(struct asker *a, const pending *p);
    void (*cancel)(struct asker *a, long id);
    struct broker *broker;
} asker;

typedef struct broker {
    policy *pol;
    asker *ask;
    double timeout;          /* 0: none */
    pthread_mutex_t lock;
    pthread_cond_t cond;     /* settles, new deadlines, auto answers */
    pending *pend;
    long next_id;
    int closed;
    FILE *logf;
    pthread_mutex_t loglock;
    struct { char key[64]; long n; } counts[96];
    int ncounts;
    pthread_t svc;
    int svc_started, svc_stop;
    long *autoq;             /* AutoAsker answers, served by svc thread */
    size_t nauto, capauto;
    int auto_dec;
    const char *auto_src;
} broker;

enum { R_ALLOW = 1, R_DENY = 0, R_PENDING = 2 };

void broker_init(broker *b, policy *pol, asker *a, const char *log,
                 double timeout);
/* R_ALLOW / R_DENY, or R_PENDING with cb registered (cb may already have
 * run on another thread by the time this returns). */
int broker_request(broker *b, int kind, const char *path, const reqinfo *info,
                   settle_fn cb, void *arg, int fresh);
/* Blocking: 1 allowed, 0 denied. */
int broker_gate(broker *b, int kind, const char *path, const reqinfo *info,
                int fresh);
int broker_answer(broker *b, long id, int dec, const char *scope,
                  const char *what, const char *source);
void broker_record(broker *b, int kind, const char *path, const char *outcome,
                   const char *op, int pid, const char *exe, double wait);
void broker_resettle(broker *b);
void broker_close(broker *b);
void broker_summary(broker *b, sbuf *out);   /* JSON object */

/* AutoAsker: --ask allow|deny|log */
asker *auto_asker(const char *mode);
/* FdAsker: JSON lines; fd_asker_start after broker_init. */
asker *fd_asker(int rfd, int wfd);
void fd_asker_start(asker *a);

#endif
