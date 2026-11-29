FUSEbox in C
============

A C port of FUSEbox's fuse rung (R1) and seccomp rung, written to measure
what the sandbox costs when it is not written in Python.  It runs the same
policy with the same FUSE operations and syscall handlers as the Python
libfusebox, so the two can be timed against each other on identical work.
It is a port of two rungs, not a replacement for the library.

Status
------

Ported: the policy core (rules, paths, config files, the broker and its
decisions), the seccomp user-notification filter, every syscall handler of
the seccomp rung (files, sockets, processes, ttys, exec), the supervisor with
its worker threads, the --stats record, and `fusebox exec` with all of
libfusebox's exec options.  Asks are answered by --ask or by a unix-socket
prompter (prompt.c, a client of the Python prompter; untested so far).

The fuse rung (fuse.c) builds the same view as Python's in an unprivileged
user and mount namespace: the gated trees (HOME, the working directory
and every --write grant) are served by a FUSE server thread that speaks
/dev/fuse directly (no libfuse), the scratch dirs (/tmp, /var/tmp,
/dev/shm) stay native and writable, everything else is remounted
read-only, ssh client configs are shadowed and the child gets a private
devpts.  The server implements the operations of Python's fusegate,
including parked requests while a question is open, FUSE interrupts and
the linger after the command exits.  The rung's seccomp side (exec,
sockets, signals, and reads when --read-via seccomp) is the supervisor
above; since the child's cwd and fds name paths in its own view, that
supervisor resolves them through the host's /proc links instead.
--rung auto picks fuse when /dev/fuse and an unprivileged user namespace
are usable, else seccomp.

Not ported: R1's bwrap launcher (for hosts that refuse unprivileged user
namespaces, such as Ubuntu 24.04 under AppArmor), the check of which
process a FUSE request comes from ("outsiders" in the -v summary is always
0), the landlock rung, the probe, and the run, probe, prompter and rules
subcommands; each missing piece says so and exits with status 2 or 126
without running anything.  The syscall tables are x86_64 only: an aarch64
build compiles but refuses both rungs, which share the seccomp filter.

Building
--------

    make                 # ./fusebox, gcc -O2 -g, dynamic glibc
    make static ZIG=...  # ./fusebox-x86_64, static musl via zig cc
    make static-arm ZIG=...  # ./fusebox-aarch64 (see above)

ZIG is a command that runs zig, for example "python3 -m ziglang" with the
ziglang wheel installed.  All three build without warnings.  Sizes:
fusebox 656,816 bytes (with debug info), fusebox-x86_64 245,840 bytes,
fusebox-aarch64 247,112 bytes.  The source is 8,803 lines of C, 2,464 of
them the fuse rung.

Using it
--------

    ./fusebox exec --rung fuse --write "$PWD" -- make
    ./fusebox exec -v --stats s.jsonl --trap-read --secret ~/.ssh -- sh

The default rung of `fusebox exec` is seccomp, as in libfusebox exec.
FUSEBOX_BIN=/path/fusebox makes the Python libfusebox start this binary
instead of itself, so a Python session or test drives the C sandbox.

Testing
-------

    sh tests/cmp.sh      # FBX_C=./fusebox-x86_64 to check the static build

runs seventeen cases in each rung (exit status, death by signal, writes
inside and outside --write, symlink, rename and hard-link escapes,
--protect-read, --secret, --mode check/allow/none, four threads, kill
outside the sandbox, a --config file, a missing command, a tree built,
archived and unpacked again, exec of a freshly written file, directory
renames across the policy boundary, an 8 MiB copy) under both
implementations and compares output, exit status and the resulting tree.
The scratch tree is under HOME, since the fuse rung leaves /tmp native.
All 34 agree, with the glibc and with the static musl build.  The Python
suite (tests/test_libfusebox.py) passes 15 of 15 with FUSEBOX_BIN set to
the C binary.

Performance
-----------

    python3 tests/bench.py [-n RUNS] [-t THREADS] [--fuse] [-o FILE.jsonl]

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
Both fuse servers are one thread; untar-here with eight supervisor threads
gives py-fuse 0.171 and c-fuse 0.078, as with one.
