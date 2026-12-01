/* landlock.c -- R2: Landlock under the R3 seccomp supervisor (port of
 * landlock.py).
 *
 * The supervisor still traps every write and exec and asks about them; in
 * the default emulate mode it performs each allowed write itself, so the
 * command's Landlock domain is granted no write right at all and the
 * kernel refuses any write the filter failed to trap.  What Landlock adds
 * over R3, without a notification: /proc of processes outside the domain
 * is refused by its ptrace scoping; with the guard, /dev/pts is reachable
 * only for the terminals the sandbox starts on; --read-via landlock
 * refuses the protected read paths in the kernel, without a question; on
 * ABI 6+, signals and abstract unix sockets outside the domain.
 *
 * --mode check/allow/none grant the policy's allowed write trees to the
 * domain, so a CONTINUE'd call that races its path can reach only those;
 * check mode CONTINUEs a checked write only where those grants cover it
 * (kernel_ok) and performs any other approved write itself.
 *
 * Landlock only ever allows, so a protected path is cut out by granting
 * the right on each of its siblings along the way from /. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "fusebox.h"
#include "sc.h"

/* The same numbers on every architecture. */
#define NR_CREATE_RULESET 444
#define NR_ADD_RULE 445
#define NR_RESTRICT_SELF 446
#define CREATE_RULESET_VERSION 1u
#define RULE_PATH_BENEATH 1

#define LL_EXECUTE (1ull << 0)
#define LL_WRITE_FILE (1ull << 1)
#define LL_READ_FILE (1ull << 2)
#define LL_READ_DIR (1ull << 3)
#define LL_REMOVE_DIR (1ull << 4)
#define LL_REMOVE_FILE (1ull << 5)
#define LL_MAKE_CHAR (1ull << 6)
#define LL_MAKE_DIR (1ull << 7)
#define LL_MAKE_REG (1ull << 8)
#define LL_MAKE_SOCK (1ull << 9)
#define LL_MAKE_FIFO (1ull << 10)
#define LL_MAKE_BLOCK (1ull << 11)
#define LL_MAKE_SYM (1ull << 12)
#define LL_REFER (1ull << 13)           /* ABI 2 */
#define LL_TRUNCATE (1ull << 14)        /* ABI 3 */
#define SCOPE_ABSTRACT_UNIX_SOCKET 1ull /* ABI 6 */
#define SCOPE_SIGNAL 2ull

#define FILE_RIGHTS (LL_EXECUTE | LL_WRITE_FILE | LL_READ_FILE | LL_TRUNCATE)
#define LL_WRITE (LL_WRITE_FILE | LL_REMOVE_DIR | LL_REMOVE_FILE |          \
                  LL_MAKE_CHAR | LL_MAKE_DIR | LL_MAKE_REG | LL_MAKE_SOCK | \
                  LL_MAKE_FIFO | LL_MAKE_BLOCK | LL_MAKE_SYM | LL_REFER |   \
                  LL_TRUNCATE)

struct ll_attr { uint64_t fs, net, scope; };
struct ll_beneath { uint64_t access; int32_t fd; } __attribute__((packed));

typedef struct ruleset {
    int fd, rules;
    uint64_t fs, scope;
    char err[PATH_MAX + 1600];   /* why the ruleset could not be built */
} ruleset;

/* Check mode's view of the grants; fixed before the command starts. */
static strvec WROOTS, WEXACT;
static const char *ARGV0 = "?";

/* Landlock ABI version, or a negative errno when it is unusable. */
static int ll_abi(void)
{
    long r = syscall(NR_CREATE_RULESET, NULL, (size_t)0,
                     CREATE_RULESET_VERSION);
    return r >= 0 ? (int)r : -errno;
}

static uint64_t fs_rights(int version)
{
    uint64_t m = (1ull << 13) - 1;
    if (version >= 2)
        m |= LL_REFER;
    if (version >= 3)
        m |= LL_TRUNCATE;
    return m;
}

static int rs_open(ruleset *rs, int version, int scoped)
{
    memset(rs, 0, sizeof *rs);
    rs->fd = -1;
    rs->fs = fs_rights(version);
    if (scoped && version >= 6)
        rs->scope = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL;
    /* Trailing fields an older kernel lacks must be zero; they are. */
    struct ll_attr a = {rs->fs, 0, rs->scope};
    long fd = syscall(NR_CREATE_RULESET, &a, sizeof a, 0u);
    if (fd < 0) {
        int e = errno;
        snprintf(rs->err, sizeof rs->err,
                 "[Errno %d] landlock_create_ruleset: %s", e, strerror(e));
        return -1;
    }
    rs->fd = (int)fd;
    return 0;
}

/* Grants access beneath path (or on it, when it is not a directory).
 * 1: a rule was added; 0: skipped (a missing path, nothing to grant);
 * -1: refused, rs->err says why. */
static int rs_allow(ruleset *rs, const char *path, uint64_t access)
{
    int o = open(path, O_PATH | O_CLOEXEC);
    if (o < 0)
        return 0;
    struct stat st;
    if (fstat(o, &st) < 0) {
        int e = errno;
        snprintf(rs->err, sizeof rs->err, "[Errno %d] %s", e, strerror(e));
        close(o);
        return -1;
    }
    if (!S_ISDIR(st.st_mode))
        access &= FILE_RIGHTS;
    access &= rs->fs;
    if (!access) {
        close(o);
        return 0;
    }
    struct ll_beneath b = {access, o};
    if (syscall(NR_ADD_RULE, rs->fd, RULE_PATH_BENEATH, &b, 0u) < 0) {
        int e = errno;
        char *s = show(path, 300);
        snprintf(rs->err, sizeof rs->err,
                 "[Errno %d] landlock_add_rule %s: %s", e, s, strerror(e));
        free(s);
        close(o);
        return -1;
    }
    close(o);
    rs->rules++;
    return 1;
}

static int beneath1(const char *p, const char *r)
{
    size_t n = strlen(r);
    if (!strcmp(p, r))
        return 1;
    while (n && r[n - 1] == '/')
        n--;
    return !strncmp(p, r, n) && p[n] == '/';
}

static int beneath(const char *p, const strvec *roots)
{
    for (size_t i = 0; i < roots->n; i++)
        if (beneath1(p, roots->v[i]))
            return 1;
    return 0;
}

static int by_bytes(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Grants access everywhere except beneath the protected paths, by
 * granting it on every sibling along the way to each of them. */
static int carve(ruleset *rs, const strvec *protected_, uint64_t access)
{
    strvec prot = {0}, anc = {0};
    int r = 0;
    for (size_t i = 0; i < protected_->n; i++) {
        char *c = canon(protected_->v[i]);
        if (sv_has(&prot, c))
            free(c);
        else
            sv_pushn(&prot, c);
    }
    if (!prot.n) {
        sv_free(&prot);
        return rs_allow(rs, "/", access) < 0 ? -1 : 0;
    }
    for (size_t i = 0; i < prot.n; i++) {
        char *q = xstrdup(prot.v[i]);
        while (strcmp(q, "/") != 0) {
            char *d = path_dir(q);
            free(q);
            q = d;
            if (!sv_has(&anc, q))
                sv_push(&anc, q);
        }
        free(q);
    }
    qsort(anc.v, anc.n, sizeof *anc.v, by_bytes);
    for (size_t i = 0; i < anc.n && r == 0; i++) {
        const char *a = anc.v[i];
        if (beneath(a, &prot))
            continue;
        DIR *d = opendir(a);
        if (!d)
            continue;
        struct dirent *de;
        while (r == 0 && (de = readdir(d))) {
            const char *n = de->d_name;
            if (!strcmp(n, ".") || !strcmp(n, ".."))
                continue;
            char *c = strcmp(a, "/") ? xasprintf("%s/%s", a, n)
                                     : xasprintf("/%s", n);
            struct stat st;
            /* a link's target is judged where it lives */
            if (!sv_has(&prot, c) && !sv_has(&anc, c) &&
                !(lstat(c, &st) == 0 && S_ISLNK(st.st_mode)) &&
                rs_allow(rs, c, access) < 0)
                r = -1;
            free(c);
        }
        closedir(d);
    }
    sv_free(&prot);
    sv_free(&anc);
    return r;
}

/* /dev/pts entries of the terminals the sandbox starts on. */
static void own_tty_paths(strvec *out)
{
    dev_t own[64];
    int n = sc_own_ttys(own, 64);
    DIR *d = opendir("/dev/pts");
    if (!d)
        return;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        char *p = xasprintf("/dev/pts/%s", de->d_name);
        struct stat st;
        int mine = 0;
        if (stat(p, &st) == 0 && S_ISCHR(st.st_mode))
            for (int i = 0; i < n; i++)
                mine |= st.st_rdev == own[i];
        if (mine)
            sv_pushn(out, p);
        else
            free(p);
    }
    closedir(d);
}

/* Paths the policy does not simply allow reading, and the allowed trees
 * inside them (e.g. a scratch dir inside a secret tree). */
static void read_protected(policy *pol, strvec *deny, strvec *regrant)
{
    strvec allow = {0};
    const rmap *maps[2] = {&pol->tree, &pol->exact};
    for (int m = 0; m < 2; m++)
        for (size_t i = 0; i < maps[m]->cap; i++) {
            const rslot *s = &maps[m]->s[i];
            if (!s->key || s->key == (char *)1 || s->key[0] - '0' != K_READ)
                continue;
            sv_push(s->dec == D_ALLOW ? &allow : deny, s->key + 2);
        }
    for (size_t i = 0; i < allow.n; i++)
        if (beneath(allow.v[i], deny))
            sv_push(regrant, allow.v[i]);
    sv_free(&allow);
}

/* Adds p to WEXACT once (a set in Python). */
static void exact_add(const char *p)
{
    if (!sv_has(&WEXACT, p))
        sv_push(&WEXACT, p);
}

static int build(fbx_opts *o, policy *pol, int version, const char *via,
                 ruleset *rs)
{
    int guard = o->guard, r = -1, k;
    strvec cut = {0}, regrant = {0}, ttys = {0}, pts = {0};
    if (rs_open(rs, version, guard) < 0)
        return -1;
    if (rs_allow(rs, "/", LL_READ_DIR | LL_EXECUTE) < 0)
        goto out;
    if (strcmp(via, "landlock") == 0)
        read_protected(pol, &cut, &regrant);
    if (guard) {
        sv_push(&cut, "/dev/pts");
        own_tty_paths(&ttys);
    }
    if (carve(rs, &cut, LL_READ_FILE) < 0)
        goto out;
    for (size_t i = 0; i < regrant.n; i++)
        if (rs_allow(rs, regrant.v[i], LL_READ_FILE) < 0)
            goto out;
    for (size_t i = 0; i < ttys.n; i++) {
        if ((k = rs_allow(rs, ttys.v[i], LL_READ_FILE | LL_WRITE_FILE)) < 0)
            goto out;
        if (k)
            exact_add(ttys.v[i]);
    }
    for (size_t i = 0; SYSTEM_WRITE_EXACT[i]; i++) {
        const char *p = SYSTEM_WRITE_EXACT[i];
        if ((k = rs_allow(rs, p, LL_READ_FILE | LL_WRITE_FILE)) < 0)
            goto out;
        if (k)
            exact_add(p);
    }
    if (strcmp(o->mode, "emulate") != 0) {
        sv_push(&pts, "/dev/pts");
        for (size_t i = 0; i < pol->tree.cap; i++) {
            const rslot *s = &pol->tree.s[i];
            if (!s->key || s->key == (char *)1 ||
                s->key[0] - '0' != K_WRITE || s->dec != D_ALLOW)
                continue;
            const char *p = s->key + 2;
            struct stat st;
            if (guard && beneath(p, &pts))
                continue;
            if ((k = rs_allow(rs, p, LL_WRITE)) < 0)
                goto out;
            if (k && stat(p, &st) == 0 && S_ISDIR(st.st_mode))
                sv_push(&WROOTS, p);
            else if (k)
                exact_add(p);
        }
        for (size_t i = 0; i < pol->exact.cap; i++) {
            const rslot *s = &pol->exact.s[i];
            if (!s->key || s->key == (char *)1 ||
                s->key[0] - '0' != K_WRITE || s->dec != D_ALLOW)
                continue;
            if ((k = rs_allow(rs, s->key + 2,
                              LL_WRITE_FILE | LL_TRUNCATE)) < 0)
                goto out;
            if (k)
                exact_add(s->key + 2);
        }
    }
    r = 0;
out:
    sv_free(&cut);
    sv_free(&regrant);
    sv_free(&ttys);
    sv_free(&pts);
    if (r < 0) {
        close(rs->fd);
        rs->fd = -1;
    }
    return r;
}

/* Check mode's test of what Landlock will let the child do itself:
 * making, removing or renaming an entry needs its parent inside a
 * granted tree; writing an object needs the object granted. */
static int native_ok(const char *t, int entry)
{
    if (entry) {
        for (size_t i = 0; i < WROOTS.n; i++)
            if (strcmp(t, WROOTS.v[i]) != 0 && beneath1(t, WROOTS.v[i]))
                return 1;
        return 0;
    }
    return sv_has(&WEXACT, t) || beneath(t, &WROOTS);
}

/* In the child: enter the domain (needs no_new_privs). */
static void ll_restrict(void *arg)
{
    const ruleset *rs = arg;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
        dprintf(2, "libfusebox: cannot start %s: [Errno %d] "
                "prctl(NO_NEW_PRIVS)\n", ARGV0, errno);
        _exit(127);
    }
    if (syscall(NR_RESTRICT_SELF, rs->fd, 0u) < 0) {
        int e = errno;
        dprintf(2, "libfusebox: cannot start %s: [Errno %d] "
                "landlock_restrict_self: %s\n", ARGV0, e, strerror(e));
        _exit(127);
    }
}

/* R2.  Returns the command's exit status, 126 when nothing ran. */
int landlock_run(fbx_opts *o, broker *b)
{
    int version = ll_abi();
    if (version < 1) {
        int e = -version;
        if (e == ENOSYS)
            fbx_warn("R2: the kernel has no Landlock (ENOSYS); nothing ran");
        else if (e == EOPNOTSUPP)
            fbx_warn("R2: Landlock is disabled at boot (EOPNOTSUPP; lsm= "
                     "list); nothing ran");
        else
            fbx_warn("R2: Landlock unusable (%s); nothing ran", strerror(e));
        return 126;
    }
    const char *via = o->read_via ? o->read_via : "auto";
    if (strcmp(via, "fuse") == 0) {
        fbx_warn("R2 has no FUSE view; use --read-via seccomp or landlock; "
                 "nothing ran");
        return 126;
    }
    if (strcmp(via, "auto") == 0)
        via = o->gate_reads ? "seccomp" : "none";
    if (strcmp(via, "landlock") == 0) {
        o->trap_read = 0;            /* the kernel refuses; nothing asked */
        o->gate_reads = 0;
    }
    int check = strcmp(o->mode, "check") == 0;
    if (check && o->fresh_since < 0)
        o->fresh_since = now_wall(); /* CONTINUE'd writes go unrecorded */
    ruleset rs;
    if (build(o, b->pol, version, via, &rs) < 0) {
        fbx_warn("R2: cannot build the Landlock ruleset: %s; nothing ran",
                 rs.err);
        return 126;
    }
    if (check)
        o->kernel_ok = native_ok;
    if (o->verbose) {
        char sc[24] = "-";
        if (rs.scope)
            snprintf(sc, sizeof sc, "%llu", (unsigned long long)rs.scope);
        fbx_warn("R2: Landlock ABI %d, %d rules, reads gated by %s, scope "
                 "%s, writes %s", version, rs.rules, via, sc,
                 strcmp(o->mode, "emulate") == 0
                     ? "emulated" : "granted on allowed trees");
    }
    ARGV0 = o->cmd[0];
    double t0;
    pid_t pid = sc_start(o, b, ll_restrict, &rs, 1, &t0, NULL, NULL,
                         NULL, NULL);
    close(rs.fd);
    if (pid < 0) {
        fbx_warn("sandbox setup failed; nothing ran");
        return 126;
    }
    return sc_finish(o, pid, t0, "landlock");
}
