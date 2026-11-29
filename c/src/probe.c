/* probe.c -- what this host lets an unprivileged user build, and which
 * rung to use (caps.py).  Every check runs the real mechanism, in a
 * throwaway child where it changes process state, rather than reading
 * version numbers: distributions backport and restrict features
 * independently of the kernel version. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fusebox.h"
#include "sc.h"

#define SYS_LANDLOCK_CREATE_RULESET_NR 444  /* same on every architecture */
#define SYS_MOUNT_SETATTR_NR 442            /* likewise */

/* Rungs this port implements; auto picks only these. */
const char *const FBX_IMPLEMENTED[] = {"seccomp", "fuse", "landlock",
                                       NULL};

static char *read_strip(const char *path)
{
    size_t n;
    char *s = read_text(path, &n);
    if (!s)
        return NULL;
    size_t a = 0;
    while (a < n && (s[a] == ' ' || s[a] == '\n' || s[a] == '\t'))
        a++;
    while (n > a && (s[n - 1] == ' ' || s[n - 1] == '\n' || s[n - 1] == '\t'))
        n--;
    char *r = xstrndup(s + a, n - a);
    free(s);
    return r;
}

int probe_seccomp_user_notif(void)
{
    char *s = read_strip("/proc/sys/kernel/seccomp/actions_avail");
    int ok = 0;
    if (s) {
        for (char *t = strtok(s, " \t\n"); t; t = strtok(NULL, " \t\n"))
            if (strcmp(t, "user_notif") == 0)
                ok = 1;
        free(s);
    }
    return ok;
}

/* Asked of a real listener, in a throwaway child, as a filter cannot be
 * removed. */
int probe_addfd_send(void)
{
    if (!probe_seccomp_user_notif())
        return 0;
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0)
        return 0;
    if (pid == 0) {
        struct sock_filter allow =
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        struct sock_fprog fp = {1, &allow};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0)
            _exit(2);
        int fd = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                              SECCOMP_FILTER_FLAG_NEW_LISTENER, &fp);
        if (fd < 0)
            _exit(2);
        _exit(sc_addfd_send(fd) ? 0 : 1);
    }
    int st;
    while (waitpid(pid, &st, 0) < 0)
        if (errno != EINTR)
            return 0;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

int probe_landlock_abi(void)
{
    long r = syscall(SYS_LANDLOCK_CREATE_RULESET_NR, NULL, (size_t)0,
                     (unsigned)1);
    return r > 0 ? (int)r : 0;
}

/* Not a rung condition: R1 builds its read-only view without it, one
 * remount per mount. */
static int probe_mount_setattr(void)
{
    long r = syscall(SYS_MOUNT_SETATTR_NR, -1L, NULL, 0L, NULL, 0L);
    return !(r < 0 && errno == ENOSYS);
}

static int write_file1(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int r = write_all(fd, s, strlen(s));
    close(fd);
    return r;
}

static _Noreturn void userns_child(int want_fuse)
{
    char m[64];
    unsigned uid = (unsigned)getuid(), gid = (unsigned)getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0)
        _exit(10);
    if (write_file1("/proc/self/setgroups", "deny") != 0)
        _exit(11);
    snprintf(m, sizeof m, "0 %u 1", uid);
    if (write_file1("/proc/self/uid_map", m) != 0)
        _exit(11);
    snprintf(m, sizeof m, "0 %u 1", gid);
    if (write_file1("/proc/self/gid_map", m) != 0)
        _exit(11);
    /* Ubuntu's apparmor_restrict_unprivileged_userns leaves no
     * capabilities in the new namespace: unshare works, this mount does
     * not. */
    if (mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
        _exit(12);
    if (want_fuse) {
        int fd = open("/dev/fuse", O_RDWR);
        if (fd < 0)
            _exit(13);
        char o[96];
        snprintf(o, sizeof o, "fd=%d,rootmode=40000,user_id=0,group_id=0",
                 fd);
        /* Nothing touches the mount point afterwards: no server needed. */
        if (mount("lvsbprobe", "/tmp", "fuse", 0, o) != 0)
            _exit(14);
    }
    _exit(0);
}

/* "ok", or the first step that failed in a fresh user namespace. */
const char *probe_userns(int want_fuse)
{
    static char other[2][40];
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0)
        return "fork failed";
    if (pid == 0)
        userns_child(want_fuse);
    int st, code = -1;
    while (waitpid(pid, &st, 0) < 0)
        if (errno != EINTR)
            return "wait failed";
    if (WIFEXITED(st))
        code = WEXITSTATUS(st);
    switch (code) {
    case 0: return "ok";
    case 10: return "unshare";
    case 11: return "id maps";
    case 12: return "mount";
    case 13: return "open /dev/fuse";
    case 14: return "fuse mount";
    }
    snprintf(other[want_fuse != 0], sizeof other[0], "child status %d",
             code);
    return other[want_fuse != 0];
}

/* shutil.which: the first executable regular file NAME on PATH. */
static char *which(const char *name)
{
    const char *path = getenv("PATH");
    if (!path)
        path = "/bin:/usr/bin";
    char *dup = xstrdup(path), *save = NULL;
    for (char *d = strtok_r(dup, ":", &save); d;
         d = strtok_r(NULL, ":", &save)) {
        char *p = path_join(*d ? d : ".", name);
        struct stat st;
        if (stat(p, &st) == 0 && S_ISREG(st.st_mode)
            && access(p, X_OK) == 0) {
            free(dup);
            return p;
        }
        free(p);
    }
    free(dup);
    return NULL;
}

static int forced_bwrap(void)
{
    const char *e = getenv("LVSB_BWRAP");
    return e && strcmp(e, "1") == 0;
}

/* The host setting that most likely stopped the user namespace. */
static const char *userns_hint(const probe_info *pi)
{
    char *aa = pi && pi->apparmor_restrict_userns
                   ? xstrdup(pi->apparmor_restrict_userns)
                   : read_strip(
                       "/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    char *mx = pi && pi->max_user_namespaces
                   ? xstrdup(pi->max_user_namespaces)
                   : read_strip("/proc/sys/user/max_user_namespaces");
    const char *r = "see fusebox-cli probe";
    if (aa && strcmp(aa, "1") == 0)
        r = "kernel.apparmor_restrict_unprivileged_userns=1; on Ubuntu "
            "25.04+ installing bubblewrap lets R1 through";
    else if (mx && strcmp(mx, "0") == 0)
        r = "user.max_user_namespaces=0";
    free(aa);
    free(mx);
    return r;
}

/* How R1 builds its view: "userns" in a user namespace of its own,
 * "bwrap" through the system's bubblewrap where those are restricted but
 * bwrap is let through (Ubuntu 25.04+), NULL when neither works (why
 * says so). */
const char *r1_launcher(const probe_info *pi, char *why, size_t n)
{
    const char *u, *b = "";
    if (!pi) {
        u = "no /dev/fuse";
        if (access("/dev/fuse", R_OK | W_OK) == 0)
            u = probe_userns(1);
    } else {
        u = *pi->userns_fuse ? pi->userns_fuse
            : strcmp(pi->userns, "ok") == 0 ? "no /dev/fuse" : pi->userns;
        b = pi->bwrap ? pi->bwrap : "";
    }
    if (why && n)
        *why = 0;
    if (strcmp(u, "ok") == 0 && !forced_bwrap())
        return "userns";
    char *bc = NULL;
    if (!*b)
        b = bc = bwrap_check();
    if (strcmp(b, "ok") == 0) {
        free(bc);
        return "bwrap";
    }
    if (why && n) {
        if (strcmp(u, "ok") != 0)
            snprintf(why, n, "user namespace: %s (%s); bwrap: %s", u,
                     userns_hint(pi), b);
        else
            snprintf(why, n, "bwrap: %s", b);
    }
    free(bc);
    return NULL;
}

/* Rungs this host supports, strongest first, implemented or not.  R1
 * writes through FUSE, so it does without addfd_send unless reads are
 * gated outside its view; R2 and R3 perform every open. */
static void usable(probe_info *pi)
{
    int notif = pi->seccomp_user_notif, send = pi->addfd_send;
    int view = strcmp(pi->userns_fuse, "ok") == 0
               || (pi->bwrap && strcmp(pi->bwrap, "ok") == 0);
    if (view && notif)
        sv_push(&pi->rungs, "fuse");
    if (pi->landlock_abi >= 1 && notif && send)
        sv_push(&pi->rungs, "landlock");
    if (notif && send)
        sv_push(&pi->rungs, "seccomp");
}

void probe_run(probe_info *pi)
{
    memset(pi, 0, sizeof *pi);
    struct utsname u;
    if (uname(&u) == 0)
        snprintf(pi->kernel, sizeof pi->kernel, "%s", u.release);
    pi->seccomp_user_notif = probe_seccomp_user_notif();
    pi->addfd_send = probe_addfd_send();
    pi->landlock_abi = probe_landlock_abi();
    pi->mount_setattr = probe_mount_setattr();
    pi->userns = probe_userns(0);
    pi->userns_fuse = "";
    pi->dev_fuse = access("/dev/fuse", R_OK | W_OK) == 0;
    pi->fusermount = which("fusermount3");
    if (!pi->fusermount)
        pi->fusermount = which("fusermount");
    if (!pi->fusermount)
        pi->fusermount = xstrdup("");
    pi->apparmor_restrict_userns = read_strip(
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    pi->max_user_namespaces = read_strip("/proc/sys/user/max_user_namespaces");
    pi->io_uring_disabled = read_strip("/proc/sys/kernel/io_uring_disabled");
    if (strcmp(pi->userns, "ok") == 0 && pi->dev_fuse)
        pi->userns_fuse = probe_userns(1);
    if (strcmp(pi->userns_fuse, "ok") != 0 || forced_bwrap())
        pi->bwrap = bwrap_check();
    else
        pi->bwrap = xstrdup("");
    usable(pi);
}

void probe_free(probe_info *pi)
{
    free(pi->fusermount);
    free(pi->apparmor_restrict_userns);
    free(pi->max_user_namespaces);
    free(pi->io_uring_disabled);
    free(pi->bwrap);
    sv_free(&pi->rungs);
}

/* The strongest rung both supported here and implemented, or NULL. */
const char *probe_pick(const probe_info *pi)
{
    for (size_t i = 0; i < pi->rungs.n; i++)
        for (int k = 0; FBX_IMPLEMENTED[k]; k++)
            if (strcmp(pi->rungs.v[i], FBX_IMPLEMENTED[k]) == 0)
                return FBX_IMPLEMENTED[k];
    return NULL;
}

/* ---- printing, as Python's str() and json.dumps(indent=1) do ---- */

enum { V_BOOL, V_INT, V_STR, V_OPT, V_LIST };
typedef struct pval {
    const char *key;
    int t, b;
    const char *s;
    const char *const *list;
    size_t nlist;
} pval;

static void py_list(sbuf *b, const char *const *v, size_t n)
{
    sb_putc(b, '[');
    for (size_t i = 0; i < n; i++)
        sb_printf(b, "%s'%s'", i ? ", " : "", v[i]);
    sb_putc(b, ']');
}

static size_t probe_vals(const probe_info *pi, pval *v)
{
    static size_t nimpl;
    if (!nimpl)
        while (FBX_IMPLEMENTED[nimpl])
            nimpl++;
    size_t n = 0;
#define B(k, x) v[n++] = (pval){k, V_BOOL, (x), NULL, NULL, 0}
#define I(k, x) v[n++] = (pval){k, V_INT, (x), NULL, NULL, 0}
#define S(k, x) v[n++] = (pval){k, V_STR, 0, (x), NULL, 0}
#define O(k, x) v[n++] = (pval){k, V_OPT, 0, (x), NULL, 0}
#define L(k, x, c) v[n++] = (pval){k, V_LIST, 0, NULL, (x), (c)}
    B("addfd_send", pi->addfd_send);
    O("apparmor_restrict_userns", pi->apparmor_restrict_userns);
    S("bwrap", pi->bwrap ? pi->bwrap : "");
    B("dev_fuse", pi->dev_fuse);
    S("fusermount", pi->fusermount ? pi->fusermount : "");
    L("implemented", FBX_IMPLEMENTED, nimpl);
    O("io_uring_disabled", pi->io_uring_disabled);
    S("kernel", pi->kernel);
    I("landlock_abi", pi->landlock_abi);
    O("max_user_namespaces", pi->max_user_namespaces);
    B("mount_setattr", pi->mount_setattr);
    L("rungs", (const char *const *)pi->rungs.v, pi->rungs.n);
    B("seccomp_user_notif", pi->seccomp_user_notif);
    S("strongest", pi->rungs.n ? pi->rungs.v[0] : "");
    S("userns", pi->userns);
    S("userns_fuse", pi->userns_fuse);
#undef B
#undef I
#undef S
#undef O
#undef L
    return n;
}

static void probe_print(const probe_info *pi, int as_json)
{
    pval v[24];
    size_t n = probe_vals(pi, v);
    sbuf b = {0};
    if (as_json)
        sb_puts(&b, "{\n");
    for (size_t i = 0; i < n; i++) {
        if (as_json) {
            sb_puts(&b, " ");
            sb_json_str(&b, v[i].key);
            sb_puts(&b, ": ");
        } else {
            sb_printf(&b, "%-26s ", v[i].key);
        }
        switch (v[i].t) {
        case V_BOOL:
            sb_puts(&b, as_json ? (v[i].b ? "true" : "false")
                                : (v[i].b ? "True" : "False"));
            break;
        case V_INT:
            sb_printf(&b, "%d", v[i].b);
            break;
        case V_OPT:
            if (!v[i].s) {
                sb_puts(&b, as_json ? "null" : "None");
                break;
            }
            /* fall through */
        case V_STR:
            if (as_json)
                sb_json_str(&b, v[i].s);
            else
                sb_puts(&b, v[i].s);
            break;
        case V_LIST:
            if (!as_json) {
                py_list(&b, v[i].list, v[i].nlist);
            } else if (!v[i].nlist) {
                sb_puts(&b, "[]");
            } else {
                sb_puts(&b, "[\n");
                for (size_t k = 0; k < v[i].nlist; k++) {
                    sb_puts(&b, "  ");
                    sb_json_str(&b, v[i].list[k]);
                    sb_puts(&b, k + 1 < v[i].nlist ? ",\n" : "\n");
                }
                sb_puts(&b, " ]");
            }
            break;
        }
        sb_puts(&b, as_json && i + 1 < n ? ",\n" : "\n");
    }
    if (as_json)
        sb_puts(&b, "}\n");
    else
        sb_printf(&b, "auto would use: %s\n",
                  probe_pick(pi) ? probe_pick(pi) : "nothing");
    fputs(sb_str(&b), stdout);
    fflush(stdout);
    sb_free(&b);
}

int cmd_probe(int argc, char **argv, const char *prog)
{
    int as_json = 0;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--json")) {
            as_json = 1;
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            printf("usage: %s [-h] [--json]\n\noptions:\n"
                   "  -h, --help  show this help message and exit\n"
                   "  --json\n", prog);
            return 0;
        } else {
            fprintf(stderr, "usage: %s [-h] [--json]\n%s: error: "
                    "unrecognized arguments: %s\n", prog, prog, argv[i]);
            return 2;
        }
    }
    probe_info pi;
    probe_run(&pi);
    probe_print(&pi, as_json);
    int rc = as_json ? 0 : (pi.rungs.n ? 0 : 1);
    probe_free(&pi);
    return rc;
}
