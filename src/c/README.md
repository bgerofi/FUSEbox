FUSEbox in C
============

A C port of libFUSEbox, written to measure what the sandbox costs when it
is not written in Python.  It runs the same policy with the same FUSE
operations, Landlock ruleset and syscall handlers as the Python library
and takes the same command lines, so the two can be timed against each
other on identical work and either can stand in for the other.

Status
------

All of libfusebox's command-line surface is ported:

- The policy core (rules, paths, config files, the broker and its
  decisions), the seccomp user-notification filter, every syscall handler
  (files, sockets, processes, ttys, exec), the supervisor with its worker
  threads, and the --stats record.
- All three rungs: seccomp (R3), fuse (R1) and landlock (R2), chosen by
  --rung auto as the Python probe chooses.
- The subcommands exec, run, probe [--json], prompter SOCK and rules
  --config FILE, as `fusebox SUB` (Python's `libfusebox SUB`) and, when
  the binary is called as fusebox-cli (`ln -s fusebox fusebox-cli`), in
  cli.main's form: R1 by default and `fusebox-cli [options] -- CMD`.

The fuse rung (fuse.c) builds the same view as Python's in an unprivileged
user and mount namespace: the gated trees (HOME, the working directory
and every --write grant) are served by a FUSE server thread that speaks
/dev/fuse directly (no libfuse), the scratch dirs (/tmp, /var/tmp,
/dev/shm) stay native and writable, everything else is remounted
read-only, ssh client configs are shadowed and the child gets a private
devpts.  The server implements the operations of Python's fusegate,
including parked requests while a question is open, FUSE interrupts, the
linger after the command exits and the check of which process a request
comes from (outsiders are refused).  Where unprivileged user namespaces
are refused but the system's bubblewrap is let through (Ubuntu 25.04+
under AppArmor), the rung starts through /usr/bin/bwrap instead (bwrap.c);
LVSB_BWRAP=1 forces that launcher, as in Python.  The rung's seccomp side
(exec, sockets, signals, and reads when --read-via seccomp) is the
supervisor above; since the child's cwd and fds name paths in its own
view, that supervisor resolves them through the host's /proc links.

Programs under an exec rule (--deny-exec, --ask-exec, or a config's
exec rules) are served by one more gate, execute-only, and bound over
their own paths, as in Python.  The kernel's open to run one carries
FMODE_EXEC and is decided there, on the very file, so neither a symlink
swap nor a loader (ld.so /usr/bin/ssh) gets past the rule, and any other
open of it (cp, cat) is refused.  The ELF loader itself stays with the
exec trap, since the kernel opens it that way for every dynamic program.
An exec in a gated tree is decided the same way, so a file written in
this session asks there without a race; one in the native scratch dirs
is still checked only by the trap.  At startup the child probes its
first gate with a failing execve to verify FMODE_EXEC arrives, falling
back to seccomp exec checks (with a warning) if it does not.

The landlock rung (landlock.c) builds the same ruleset as landlock.py:
reads are allowed everywhere but beneath the protected paths (carved out
by granting each sibling on the way down), the sandbox's own ttys and the
system's write files are granted, and outside emulate mode so are the
allowed write trees.  The child enters the domain before the seccomp
filter, and the supervisor runs over it; in check mode a write is
CONTINUEd only where those grants cover it.

run asks on the terminal: the command gets an inner pty whose size
follows the outer one, or the questions go to /dev/tty when stdin is not
a terminal.  prompter answers --ask unix:SOCK from another terminal and,
like Python's, refuses a peer under more seccomp filters than itself,
since that peer is inside a sandbox.

Known differences and gaps:

- The landlock rung is untested past its refusal: the development host
  has no Landlock, where both implementations refuse identically.  Its
  ruleset still needs a run on a host with Landlock.
- Usage and -h text is condensed; error lines match argparse's, but the
  usage printed with them is shorter.
- A config file that is not valid JSON is refused with a different
  message than Python's json module gives.
- Paths are quoted as Python's repr quotes them, except that non-ASCII
  characters Python deems unprintable are not escaped.
- TODO: aarch64 support.  The syscall tables are x86_64 only, as in
  libfusebox, so an aarch64 build (make static-arm) compiles and runs the
  subcommands but refuses every rung, since all of them use the seccomp
  filter.  It needs aarch64 syscall numbers and AUDIT_ARCH in
  sc_filter.c, and handlers for the *at-only calls (aarch64 has no open,
  stat, mkdir and the like), then a run on aarch64 hardware.

Building
--------

From the top of the repository (the Makefile is there):

    make                 # build/fusebox, gcc -O2 -g, dynamic glibc
    make static ZIG=...  # build/fusebox-x86_64, static musl via zig cc
    make static-arm ZIG=...  # build/fusebox-aarch64 (no rung yet: TODO)
    make test            # tests/python against both, then tests/c/cmp.sh
                         # and tests/c/session.sh

ZIG is a command that runs zig, for example "python3 -m ziglang" with the
ziglang wheel installed.  All three build without warnings.  Sizes:
fusebox 889,128 bytes (with debug info), fusebox-x86_64 302,440 bytes,
fusebox-aarch64 301,752 bytes.  The source is 12,557 lines of C: 2,545 of
them the fuse rung, 1,074 the bwrap launcher, 452 the landlock rung.

Using it
--------

    build/fusebox exec --rung fuse --write "$PWD" -- make
    build/fusebox exec -v --stats s.jsonl --trap-read --secret ~/.ssh -- sh
    build/fusebox run -- sh                    # asks on this terminal
    build/fusebox prompter /tmp/p.sock         # in another terminal:
    build/fusebox exec --ask unix:/tmp/p.sock -- sh
    build/fusebox probe

The default rung of `fusebox exec` is seccomp, as in libfusebox exec.
FUSEBOX_BIN=/path/fusebox makes the Python libfusebox start this binary
instead of itself, so a Python session or test drives the C sandbox.

FUSEBOX_FUSE, a comma list read when the fuse rung starts, turns on
experimental options of its FUSE server for measuring; none is on by
default.  spin=US has a worker that has just answered a request poll for
the next one for up to US microseconds before it sleeps (the window halves
on each miss, down to a sixteenth, and at most spincap=N workers spin at
once, default 2); rdplus and rdplus_always use READDIRPLUS, cachedir keeps
directory listings cached, ttl=S sets the entry and attribute cache time
(default 1 s), and wb turns on the kernel's writeback cache, which goes
stale when files change outside the sandbox.  pin=0-3+8 puts the gates'
readers one per listed CPU (the command keeps its own affinity), noasync
drops FUSE_ASYNC_READ and bg=N sets max_background (default 64); none
helped a kernel build.  noopen answers OPEN with ENOSYS, so the kernel
sends no OPEN or RELEASE and READ and WRITE open by path with the policy
check there; it is an experiment only (a denial moves from open to the
first read or write, and an open fd's state is lost).  rootrw leaves the root mount
writable and ungated, only to let a measured task create entries in /
(git-multibranch's /git, tesseract's /stdout.txt); it is not a policy.

Run by root (as in a container), the fuse rung's view maps every user and
group id as itself, written by a helper forked before the namespace is
made, so root in it can give files to other users and become them
(useradd, chown, sshd, su); a request from another user than the server's
is served on its thread with that user's file identity and groups, the
kernel checking permissions and owning new files as it would without the
sandbox.  Requests from the server's own user, all of them otherwise,
cost one compare.  A copy of the host's map is one id short (the unused
4294967294), so the view still reads as a user namespace to software that
tells one by its map: pam_loginuid then ignores the read-only
/proc/self/loginuid, as in any container, and sshd sessions open.
FUSEBOX_IDMAP=one keeps the single id, as does a failed map.

Sessions
--------

A session keeps one R1 view for many commands, so a harness that runs a
command per tool call builds the view once: a call to `true` takes about
20 ms instead of about 45 ms with exec.

    id=$(build/fusebox session start --ask allow --write "$PWD")
    build/fusebox session exec --session "$id" -- make
    FUSEBOX_SESSION=$id build/fusebox session exec --write /srv/out -- sh
    build/fusebox session stop --session "$id" --stats s.jsonl
    build/fusebox session list

`start` takes exec's options (the rung is always fuse), prints the id
(`--id NAME` picks it) and returns once the sandbox runs.  `exec` passes
its own stdio fds, cwd, umask and environment, forwards the signals it
gets and exits with the command's status, 126 when the session is gone.
Its `--write DIR` and `--gate DIR` gate DIR in the running sandbox (or
add only the write rule when a gate covers it) for the rest of the
session, and `--write` forgets the denials answered so far under DIR.  A
cwd outside every gate is gated, read-only.  `exec --stats F` appends the
call's stats, `stop --stats F` the session's.  Answers and fresh_since
hold for the whole session; calls in one session and sessions run in
parallel.

A call ends when its command exits, as in a shell: what the command
started in the background goes on in the session, and FUSEBOX_WAIT=all at
start makes every call wait for its whole tree instead.  exec likewise
returns at its command's exit, its supervisor staying to sandbox what is
left.  Each session is a daemon with a socket and a log,
DIR/ID.sock and DIR/ID.log, where DIR is $FUSEBOX_SESSION_DIR or
/tmp/fusebox-UID.  The daemon answers only its own uid and never a
process of its sandbox, in which DIR is masked.  Should the daemon die,
the running and later calls fail with 126, and a watchdog outside the
sandbox kills whatever still runs in it.

Testing
-------

    sh tests/c/cmp.sh    # FBX_C=build/fusebox-x86_64: the static build
    sh tests/c/session.sh
    sh tests/c/background.sh
    sh tests/c/rootrw.sh
    sh tests/c/idmap.sh  # as root
    python3 tests/c/ptycmp.py

cmp.sh runs seventeen cases in each rung of $RUNGS (exit status, death by
signal, writes inside and outside --write, symlink, rename and hard-link
escapes, --protect-read, --secret, --mode check/allow/none, four threads,
kill outside the sandbox, a --config file, a missing command, a tree
built, archived and unpacked again, exec of a freshly written file,
directory renames across the policy boundary, an 8 MiB copy) under both
implementations and compares output, exit status and the resulting tree;
then the rules, probe and prompter subcommands, in both the libfusebox
and the fusebox-cli form.  The scratch tree is under HOME, since the fuse
rung leaves /tmp native.  ptycmp.py drives the terminal side through a
pty in eleven scenarios: each prompter against each exec in both rungs
(questions, y, n, Ctrl-C), the prompter's peer check, run's inner pty
(window size and resize, keys, answers) and its /dev/tty and no-terminal
cases.  session.sh checks sessions in 41 cases (exit codes and stdio,
gates and write rules added by exec, a --write beating an earlier denial,
stats, parallel calls and sessions, the masked socket and the daemon's
peer check, background jobs, signals, nothing left after stop or after
the daemon is killed); it runs with HOME in its scratch tree, so the rest
of the tree is outside every gate.  background.sh checks in ten cases
that exec returns at its command's exit while a background job goes on,
still sandboxed, and the old wait under FUSEBOX_WAIT=all.  idmap.sh, run
as root (skipped otherwise), checks in 18 cases that other users keep
their ids, owners and permission checks in a root-run view (useradd,
chown, a user's own files, sticky dirs) and FUSEBOX_IDMAP=one.

Results on the development host (RHEL 9, kernel 5.14, no Landlock): all
109 cmp.sh cases agree with RUNGS="seccomp fuse landlock" (landlock
refusing in both), with the glibc and with the static musl build; the
fuse cases also agree under LVSB_BWRAP=1; all eleven ptycmp.py scenarios
agree, also with the static build under bwrap.  The Python suite
(tests/python/test_libfusebox.py) passes 16 of 16 with FUSEBOX_BIN set
to the C binary.


Performance
-----------

    python3 bench/perf.py [--reps N] [--runs N] [--rungs R,R] [-o FILE]

measures at two levels and prints a table for each that sets native runs
beside the Python and the C sandbox in each rung (default seccomp and
fuse), every sandboxed cell with its multiple of native.  Syscall level:
bench/sysbench.c (built with cc) times single operations, launched 50
times per variant; mean and standard deviation per operation.  Tasks:
bench.py's workloads below, 10 runs each; mean and standard deviation of
the wall time of the whole launch.  A full run takes 1.5 minutes here.
Trapped opens cost 23 us under Python and 13-15 us under C against 1 us
native, mkdir+rmdir 63 and 41 us against 9 us; what the filter never
traps (getpid, stat, pread, pwrite) stays at native speed, and FUSE adds
8 to 11 us to a 4 KiB pwrite.

    python3 bench/bench.py [-n RUNS] [-t THREADS] [--fuse] [-o FILE.jsonl]

runs each workload bare, under each implementation's seccomp rung with its
default policy (emulate, reads trapped), under --mode allow (filter
installed, nothing trapped) and, with --fuse, under each fuse rung.  Runs
happen under HOME, which the fuse rung serves through FUSE; the *-here
workloads read a copy of /usr/include/linux there, the others read /etc
and /usr, which the fuse rung leaves to the kernel.  Median of 5 runs,
wall time of the whole launch in seconds, one supervisor thread, on a
224-cpu x86_64 host, RHEL 9 kernel 5.14, XFS, Python 3.14, glibc build:

    workload        bare    py     c  py-allow c-allow py-fuse c-fuse
    cat-x200        .123  .319  .195    .185    .125    .204   .136
    cat-here-x200   .124  .316  .192    .182    .125    .214   .142
    write-x500      .008  .086  .023    .065    .009    .112   .032
    find-include    .003  .066  .008    .062    .005    .073   .010
    find-here       .003  .064  .006    .061    .005    .073   .013
    tar-linux-hdrs  .008  .087  .022    .065    .009    .079   .014
    tar-here        .007  .092  .023    .066    .009    .131   .045
    untar-here      .013  .148  .059    .072    .015    .169   .077
    grep-here       .007  .087  .023    .066    .009    .127   .044
    python-x10      .088  .163  .099    .147    .089    .178   .107
    par8-cat-x50    .049  .379  .185    .114    .052    .129   .055

Starting the Python sandbox costs about 58 ms before the command runs
(interpreter and imports; py-allow minus c-allow), the C one 1-2 ms.

Seccomp rung: per notification C takes half the time or a little more
(9-27 us against 18-40 us), not a tenth: the handlers are dominated by
syscalls (an emulated open makes about three ioctls, two fstats, two
readlinks, a process_vm_readv and an openat2, per strace -c), which cost
the same from either language.

Fuse rung: work the rung leaves to the kernel (/etc, /usr, Python
start-up, the parallel cats) runs within a few ms of the floor in C, since
only exec and a few other syscalls are trapped.  Work inside the gated tree
pays a FUSE round trip for every lookup, getattr, open, read, write and
release: past start-up, Python's server adds 60-100 ms to tar, grep and
untar of the 5 MB header tree and C's 35-65 ms, so C serves FUSE in about
60 % of Python's time, the same ratio as the seccomp handlers and for the
same reason.  In the gated tree the C fuse rung is slower than the C
seccomp rung (tar-here .045 against .023), which traps opens only.

Threads: Python cannot use more of them.  With eight shells each running
50 cats (par8-cat-x50), eight supervisor threads give py 0.911 (0.379 with
one), c 0.120, py-fuse 0.143 and c-fuse 0.057: the GIL makes Python slower
with more workers, C scales, and the fuse rung barely traps this work.
Both fuse servers read requests with one thread by default (see
--fuse-threads below); untar-here with eight supervisor threads gives
py-fuse 0.171 and c-fuse 0.078, as with one.

    python3 bench/kbuild.py --src DIR [--out DIR] [--config FILE] [-t N]
        [--jobs 8,32,...] [--runs N] [--variants native,c-fuse,...]

builds a Linux tree out of tree (into --out, emptied before every run)
natively and under each implementation's seccomp and fuse rung with its
default policy, at each -j; a fuse variant may name its FUSE readers,
c-fuse:8 for --fuse-threads 8.  flex, bison and the libelf headers must be
on PATH.  The build runs tools it has just compiled (fixdep, conf, objtool),
and running a file written during the session is always asked, so an
auto-prompter on --ask allows each such exec for its command (19 per
build) and denies anything else.  Besides wall and CPU time it samples
the sandbox process from /proc every 0.5 s: its busiest thread as a share
of one core, and the share of samples in which that thread was 90 % busy
or more.  Linux 7.3-rc7 defconfig, one run per cell, one supervisor
thread, same host (shared, so expect some noise), wall time in seconds:

    -j     native  c-seccomp  c-fuse  py-seccomp  py-fuse
    8       168.1      197.5   195.6       367.6    201.7
    32       67.1      120.1    86.2       364.8    110.4
    112      40.3      101.2    86.3       364.5    121.9
    224      42.5      105.9    87.9       375.5    122.2

Past -j32 the sandboxes gain little or nothing while native goes from 67
to 40 s.  From -j32 on, the C fuse server's one thread is 90 % busy or
more for 56-60 % of each run and c-fuse holds at 86-88 s, which points at
the server.  The seccomp supervisor's busiest thread stays near 55 % of a
core; eight supervisor threads bring c-seccomp at -j224 from 105.9 to
94.0 s while its CPU time rises from 119 to 405 s, so its workers
contend.  Python's seccomp rung takes 365-376 s at any -j: a build traps
9.2 million syscalls (5.1 million emulated opens at about 80 us against
C's 23 us) and the GIL holds the supervisor to about 1.25 cores.  The
launcher holds one fd per file open through FUSE, 3300-3500 at -j224,
which is why the sandbox raises its soft fd limit.  CPU time grows with
-j even natively (SMT siblings share a core, turbo drops): native -j224
takes 3036 s of CPU against 1353 s at -j32, so a sandbox that slows the
build down shows less CPU than native at the same -j.

Two changes since.  The OPEN reply sets FOPEN_NOFLUSH, so close() no
longer sends a FLUSH that the server only acknowledged; that drops a
fifth of all requests.  And --fuse-threads N gives each gate N threads
that read requests, each from an fd of its own on the connection
(FUSE_DEV_IOC_CLONE), while approval stays on one thread: a reader whose
request must wait for an answer parks it and reads on.  The kernel clones
such an fd only for an opener in the user namespace of the first, so the
child, which opened /dev/fuse in its own namespace, clones N-1 after
mounting and passes them along with it.  Two runs per cell, wall time in
seconds:

    -j    native   c:1   c:2   c:4   c:8  c:16  py:1  py:2
    32      68.5  90.3  80.0  81.2  82.2  83.9  96.8   180
    112     40.6  75.7  69.2  58.3  55.3  55.1   102   186
    224     39.9  79.8  64.9  56.8  55.6  57.6   100   186

In C four readers bring -j112 and -j224 from 1.9-2.0x native to 1.4x;
more add CPU and no speed (the server's 46 s at N=1 grow to 165 s at 8
and 335 s at 16, nearly all of it in the kernel).  No reader is then busy
more than 40 % of a core: the limit is the kernel's, as all clones of a
connection share one input queue and every request is a round trip
through it.  At -j32 the build waits on those round trips rather than on
the server (c:1 is 90 % busy in 3 % of samples), and readers do not help.
Python's readers hold the GIL while they decode and answer, so two of them
take 1.9 times as long as one (28 million context switches against 1.9);
its default stays one reader.  c:1 varied by up to 17 s between runs on
this shared host.
