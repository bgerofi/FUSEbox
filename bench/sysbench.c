/* sysbench.c - time single file and process operations, for perf.py.
 *
 * Usage: sysbench DIR ITERS [TEST...]
 *
 * DIR must be writable: it is the sandbox's --write directory.  Every
 * test (all of them unless named) makes ITERS / 10 untimed calls, then
 * ITERS timed ones (fork-exec ITERS / 50, at least 2), and prints one
 * line "TEST NS_PER_OPERATION".  The clock is CLOCK_MONOTONIC through
 * the vDSO, which no sandbox traps.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ETC "/etc/passwd"

static char P_FILE[4096], P_W[4096], P_TMP[4096], P_DIR[4096];
static char P_A[4096], P_B[4096];
static int FD_RD = -1, FD_WR = -1;
static char BUF[4096];

static void die(const char *what, const char *path)
{
    fprintf(stderr, "sysbench: %s %s: %s\n", what, path, strerror(errno));
    exit(1);
}

static void t_getpid(void)
{
    syscall(SYS_getpid);
}

static void stat_of(const char *p)
{
    struct stat st;
    if (stat(p, &st))
        die("stat", p);
}

static void open_close(const char *p, int flags)
{
    int fd = open(p, flags | O_CLOEXEC, 0644);
    if (fd < 0)
        die("open", p);
    close(fd);
}

static void t_stat_etc(void) { stat_of(ETC); }
static void t_stat_file(void) { stat_of(P_FILE); }
static void t_open_etc(void) { open_close(ETC, O_RDONLY); }
static void t_open_rd(void) { open_close(P_FILE, O_RDONLY); }
static void t_open_wr(void) { open_close(P_W, O_WRONLY); }

static void t_creat_unlink(void)
{
    open_close(P_TMP, O_WRONLY | O_CREAT | O_EXCL);
    if (unlink(P_TMP))
        die("unlink", P_TMP);
}

static void t_mkdir_rmdir(void)
{
    if (mkdir(P_DIR, 0755))
        die("mkdir", P_DIR);
    if (rmdir(P_DIR))
        die("rmdir", P_DIR);
}

static void t_rename(void)
{
    static int back;
    if (back ? rename(P_B, P_A) : rename(P_A, P_B))
        die("rename", back ? P_B : P_A);
    back = !back;
}

static void t_pread(void)
{
    if (pread(FD_RD, BUF, sizeof(BUF), 0) != (ssize_t)sizeof(BUF))
        die("pread", P_FILE);
}

static void t_pwrite(void)
{
    if (pwrite(FD_WR, BUF, sizeof(BUF), 0) != (ssize_t)sizeof(BUF))
        die("pwrite", P_W);
}

static void t_fork_exec(void)
{
    int st;
    pid_t pid = fork();
    if (pid < 0)
        die("fork", "");
    if (pid == 0) {
        execl("/bin/true", "true", (char *)NULL);
        _exit(127);
    }
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st)
        || WEXITSTATUS(st) != 0)
        die("exec", "/bin/true");
}

static const struct {
    const char *name;
    void (*fn)(void);
    int div;
} TESTS[] = {
    {"getpid", t_getpid, 1},
    {"stat-etc", t_stat_etc, 1},
    {"stat-file", t_stat_file, 1},
    {"open-etc", t_open_etc, 1},
    {"open-rd", t_open_rd, 1},
    {"open-wr", t_open_wr, 1},
    {"creat-unlink", t_creat_unlink, 1},
    {"mkdir-rmdir", t_mkdir_rmdir, 1},
    {"rename", t_rename, 1},
    {"pread-4k", t_pread, 1},
    {"pwrite-4k", t_pwrite, 1},
    {"fork-exec", t_fork_exec, 50},
};
#define NTESTS (sizeof(TESTS) / sizeof(TESTS[0]))

static void setup(const char *dir)
{
    snprintf(P_FILE, sizeof(P_FILE), "%s/file", dir);
    snprintf(P_W, sizeof(P_W), "%s/w", dir);
    snprintf(P_TMP, sizeof(P_TMP), "%s/tmp", dir);
    snprintf(P_DIR, sizeof(P_DIR), "%s/dir", dir);
    snprintf(P_A, sizeof(P_A), "%s/a", dir);
    snprintf(P_B, sizeof(P_B), "%s/b", dir);
    memset(BUF, 'x', sizeof(BUF));
    const char *mk[] = {P_FILE, P_W, P_A};
    for (int i = 0; i < 3; i++) {
        int fd = open(mk[i], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd < 0 || write(fd, BUF, sizeof(BUF)) != (ssize_t)sizeof(BUF))
            die("create", mk[i]);
        close(fd);
    }
    FD_RD = open(P_FILE, O_RDONLY | O_CLOEXEC);
    if (FD_RD < 0)
        die("open", P_FILE);
    FD_WR = open(P_W, O_WRONLY | O_CLOEXEC);
    if (FD_WR < 0)
        die("open", P_W);
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static int wanted(const char *name, int argc, char **argv)
{
    if (argc <= 3)
        return 1;
    for (int i = 3; i < argc; i++)
        if (!strcmp(argv[i], name))
            return 1;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: sysbench DIR ITERS [TEST...]\n");
        return 2;
    }
    long iters = atol(argv[2]);
    if (iters < 1) {
        fprintf(stderr, "sysbench: ITERS must be positive\n");
        return 2;
    }
    for (int i = 3; i < argc; i++) {
        size_t k = 0;
        while (k < NTESTS && strcmp(TESTS[k].name, argv[i]))
            k++;
        if (k == NTESTS) {
            fprintf(stderr, "sysbench: no test %s\n", argv[i]);
            return 2;
        }
    }
    setup(argv[1]);
    for (size_t k = 0; k < NTESTS; k++) {
        if (!wanted(TESTS[k].name, argc, argv))
            continue;
        long n = iters / TESTS[k].div;
        if (n < 2)
            n = 2;
        long warm = n / 10 ? n / 10 : 1;
        for (long i = 0; i < warm; i++)
            TESTS[k].fn();
        double t0 = now();
        for (long i = 0; i < n; i++)
            TESTS[k].fn();
        double t = now() - t0;
        printf("%s %.1f\n", TESTS[k].name, t / n * 1e9);
        fflush(stdout);
    }
    return 0;
}
