/* sc_filter.c - syscall tables and the BPF program of the seccomp rung. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#include "sc.h"

static const struct { const char *name; int nr; } SYSCALLS[] = {
    {"open", 2}, {"ioctl", 16}, {"clone", 56}, {"execve", 59},
    {"truncate", 76}, {"rename", 82}, {"mkdir", 83}, {"rmdir", 84},
    {"creat", 85}, {"link", 86}, {"unlink", 87}, {"symlink", 88},
    {"chmod", 90}, {"fchmod", 91}, {"chown", 92}, {"fchown", 93},
    {"lchown", 94}, {"ptrace", 101}, {"utime", 132}, {"mknod", 133},
    {"setxattr", 188}, {"lsetxattr", 189}, {"fsetxattr", 190},
    {"removexattr", 197}, {"lremovexattr", 198}, {"fremovexattr", 199},
    {"utimes", 235}, {"openat", 257}, {"mkdirat", 258}, {"mknodat", 259},
    {"fchownat", 260}, {"futimesat", 261}, {"unlinkat", 263},
    {"renameat", 264}, {"linkat", 265}, {"symlinkat", 266},
    {"fchmodat", 268}, {"unshare", 272}, {"utimensat", 280},
    {"setns", 308}, {"process_vm_writev", 311}, {"renameat2", 316},
    {"execveat", 322}, {"io_uring_setup", 425}, {"io_uring_enter", 426},
    {"io_uring_register", 427}, {"clone3", 435}, {"openat2", 437},
    {"pidfd_getfd", 438},
    {"kill", 62}, {"rt_sigqueueinfo", 129}, {"setpriority", 141},
    {"sched_setparam", 142}, {"sched_setscheduler", 144}, {"tkill", 200},
    {"sched_setaffinity", 203}, {"tgkill", 234}, {"ioprio_set", 251},
    {"migrate_pages", 256}, {"get_robust_list", 274}, {"move_pages", 279},
    {"rt_tgsigqueueinfo", 297}, {"perf_event_open", 298},
    {"prlimit64", 302}, {"process_vm_readv", 310}, {"kcmp", 312},
    {"sched_setattr", 314}, {"pidfd_send_signal", 424},
    {"pidfd_open", 434}, {"process_madvise", 440},
    {"connect", 42}, {"sendto", 44}, {"sendmsg", 46}, {"bind", 49},
    {"sendmmsg", 307},
};
#define NSYSCALLS (sizeof(SYSCALLS) / sizeof(SYSCALLS[0]))

static const char *const NOTIFY_ALWAYS[] = {
    "creat", "truncate", "rename", "mkdir", "rmdir", "link", "unlink",
    "symlink", "chmod", "fchmod", "chown", "fchown", "lchown", "utime",
    "mknod", "setxattr", "lsetxattr", "fsetxattr", "removexattr",
    "lremovexattr", "fremovexattr", "utimes", "mkdirat", "mknodat",
    "fchownat", "futimesat", "unlinkat", "renameat", "linkat", "symlinkat",
    "fchmodat", "utimensat", "renameat2", NULL};
static const char *const DENY_EPERM[] = {
    "ptrace", "process_vm_writev", "setns", "io_uring_setup",
    "io_uring_enter", "io_uring_register", "pidfd_getfd",
    "process_madvise", NULL};
static const char *const DENY_ENOSYS[] = {"openat2", "clone3", NULL};
static const char *const EXEC[] = {"execve", "execveat", NULL};
const char *const SC_PROC_SELF0[] = {
    "prlimit64", "sched_setaffinity", "sched_setparam",
    "sched_setscheduler", "sched_setattr", "get_robust_list",
    "migrate_pages", "move_pages", NULL};
static const char *const PROC_CALLS[] = {
    "kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo",
    "pidfd_send_signal", "setpriority", "ioprio_set", "process_vm_readv",
    "kcmp", "perf_event_open", NULL};
static const char *const NET_CALLS[] = {
    "connect", "bind", "sendmsg", "sendmmsg", NULL};

const char *sc_sysname(int nr)
{
    for (size_t i = 0; i < NSYSCALLS; i++)
        if (SYSCALLS[i].nr == nr)
            return SYSCALLS[i].name;
    return NULL;
}

int sc_sysnr(const char *name)
{
    for (size_t i = 0; i < NSYSCALLS; i++)
        if (!strcmp(SYSCALLS[i].name, name))
            return SYSCALLS[i].nr;
    fbx_die("unknown syscall %s", name);
    return -1;
}

/* A tiny assembler: jumps name labels, resolved once the program is
 * complete, like the Python version's assemble(). */
enum { L_NONE = -1, L_ALLOW, L_NOTIFY, L_EPERM, L_ENOSYS, L_KILL,
       L_SELF0, L_SENDTO, L_OPENAT, L_OPEN, L_IOCTL, L_NS, L_COUNT };

typedef struct { uint16_t code; uint32_t k; int jt, jf; } pins;
typedef struct { pins *v; int n, cap; int lab[L_COUNT]; } pbuf;

static void ins(pbuf *p, uint16_t code, uint32_t k, int jt, int jf)
{
    if (p->n == p->cap) {
        p->cap = p->cap ? 2 * p->cap : 128;
        p->v = xrealloc(p->v, p->cap * sizeof(*p->v));
    }
    p->v[p->n++] = (pins){code, k, jt, jf};
}

static void label(pbuf *p, int l) { p->lab[l] = p->n; }

static void ins_list(pbuf *p, const char *const *names, int to)
{
    for (; *names; names++)
        ins(p, BPF_JMP | BPF_JEQ | BPF_K, sc_sysnr(*names), to, L_NONE);
}

#define LD (BPF_LD | BPF_W | BPF_ABS)
#define JEQ (BPF_JMP | BPF_JEQ | BPF_K)
#define JGE (BPF_JMP | BPF_JGE | BPF_K)
#define JSET (BPF_JMP | BPF_JSET | BPF_K)
#define RET (BPF_RET | BPF_K)
#define ARG_LO(i) (16 + 8 * (i))
#define X32_BIT 0x40000000u
#define O_TMPFILE_BIT 020000000
#define WRMASK (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_TMPFILE_BIT)
#define FBX_TIOCSTI 0x5412
#define FBX_TIOCLINUX 0x541C

int sc_build_filter(sc_prog *out, uint32_t action, int trap_exec,
                    int trap_read, int trap_files)
{
#ifndef __x86_64__
    /* The syscall tables are x86_64 numbers; a filter built from them
       elsewhere would kill the child at its first syscall.
       TODO: aarch64 support (tables, AUDIT_ARCH_AARCH64, *at-only
       handlers); see src/c/README.md. */
    fbx_warn("the seccomp rung supports x86_64 only in this build");
    return -1;
#endif
    pbuf P = {0};
    for (int i = 0; i < L_COUNT; i++)
        P.lab[i] = -1;
    ins(&P, LD, 4, L_NONE, L_NONE);
    ins(&P, JEQ, AUDIT_ARCH_X86_64, L_NONE, L_KILL);
    ins(&P, LD, 0, L_NONE, L_NONE);
    ins(&P, JGE, X32_BIT, L_ENOSYS, L_NONE);
    ins_list(&P, DENY_ENOSYS, L_ENOSYS);
    ins_list(&P, DENY_EPERM, L_EPERM);
    ins(&P, JEQ, sc_sysnr("openat"), L_OPENAT, L_NONE);
    ins(&P, JEQ, sc_sysnr("open"), L_OPEN, L_NONE);
    ins(&P, JEQ, sc_sysnr("ioctl"), L_IOCTL, L_NONE);
    ins(&P, JEQ, sc_sysnr("clone"), L_NS, L_NONE);
    ins(&P, JEQ, sc_sysnr("unshare"), L_NS, L_NONE);
    if (trap_files)
        ins_list(&P, NOTIFY_ALWAYS, L_NOTIFY);
    if (trap_exec)
        ins_list(&P, EXEC, L_NOTIFY);
    ins_list(&P, SC_PROC_SELF0, L_SELF0);
    ins_list(&P, PROC_CALLS, L_NOTIFY);
    ins_list(&P, NET_CALLS, L_NOTIFY);
    ins(&P, JEQ, sc_sysnr("sendto"), L_SENDTO, L_NONE);
    ins(&P, RET, SECCOMP_RET_ALLOW, L_NONE, L_NONE);
    /* self0: arg 0 == 0 means "this process"; sendto: a NULL address */
    static const struct { int lab, arg; } zero[] = {
        {L_SELF0, 0}, {L_SENDTO, 4}};
    for (int i = 0; i < 2; i++) {
        label(&P, zero[i].lab);
        ins(&P, LD, ARG_LO(zero[i].arg), L_NONE, L_NONE);
        ins(&P, JEQ, 0, L_NONE, L_NOTIFY);
        ins(&P, LD, ARG_LO(zero[i].arg) + 4, L_NONE, L_NONE);
        ins(&P, JEQ, 0, L_ALLOW, L_NOTIFY);
    }
    static const struct { int lab, arg; } opens[] = {
        {L_OPENAT, 2}, {L_OPEN, 1}};
    for (int i = 0; i < 2; i++) {
        label(&P, opens[i].lab);
        ins(&P, LD, ARG_LO(opens[i].arg), L_NONE, L_NONE);
        if (!trap_files && !trap_read) {
            ins(&P, RET, SECCOMP_RET_ALLOW, L_NONE, L_NONE);
        } else if (trap_read && !trap_files) {
            ins(&P, JSET, O_PATH, L_ALLOW, L_NONE);
            ins(&P, JSET, WRMASK, L_ALLOW, L_NOTIFY);
        } else if (trap_read) {
            ins(&P, JSET, O_PATH, L_ALLOW, L_NOTIFY);
        } else {
            ins(&P, JSET, O_PATH, L_ALLOW, L_NONE);
            ins(&P, JSET, WRMASK, L_NOTIFY, L_ALLOW);
        }
    }
    label(&P, L_IOCTL);
    ins(&P, LD, ARG_LO(1), L_NONE, L_NONE);
    ins(&P, JEQ, FBX_TIOCSTI, L_EPERM, L_NONE);
    ins(&P, JEQ, FBX_TIOCLINUX, L_EPERM, L_ALLOW);
    label(&P, L_NS);
    ins(&P, LD, ARG_LO(0), L_NONE, L_NONE);
    ins(&P, JSET, CLONE_NEWUSER, L_EPERM, L_ALLOW);
    label(&P, L_ALLOW);
    ins(&P, RET, SECCOMP_RET_ALLOW, L_NONE, L_NONE);
    label(&P, L_NOTIFY);
    ins(&P, RET, action, L_NONE, L_NONE);
    label(&P, L_EPERM);
    ins(&P, RET, SECCOMP_RET_ERRNO | EPERM, L_NONE, L_NONE);
    label(&P, L_ENOSYS);
    ins(&P, RET, SECCOMP_RET_ERRNO | ENOSYS, L_NONE, L_NONE);
    label(&P, L_KILL);
    ins(&P, RET, SECCOMP_RET_KILL_PROCESS, L_NONE, L_NONE);

    out->n = P.n;
    out->insns = xcalloc(P.n, sizeof(*out->insns));
    for (int i = 0; i < P.n; i++) {
        int off[2] = {0, 0}, t[2] = {P.v[i].jt, P.v[i].jf};
        for (int j = 0; j < 2; j++) {
            if (t[j] == L_NONE)
                continue;
            int d = P.lab[t[j]] - (i + 1);
            if (P.lab[t[j]] < 0 || d < 0 || d > 255)
                fbx_die("seccomp filter: bad jump %d at %d", d, i);
            off[j] = d;
        }
        out->insns[i] = (struct sock_filter){P.v[i].code, (uint8_t)off[0],
                                             (uint8_t)off[1], P.v[i].k};
    }
    free(P.v);
    return 0;
}
