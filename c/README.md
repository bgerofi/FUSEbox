FUSEbox in C
============

A C port of FUSEbox's seccomp rung, written to measure what the supervisor
costs when it is not written in Python.  It runs the same policy with the
same syscall handlers as the Python libfusebox, so the two can be timed
against each other on identical work.  It is a port of one rung, not a
replacement for the library.

Status
------

Ported: the policy core (rules, paths, config files, the broker and its
decisions), the seccomp user-notification filter, every syscall handler of
the seccomp rung (files, sockets, processes, ttys, exec), the supervisor with
its worker threads, the --stats record, and `fusebox exec` with all of
libfusebox's exec options.  Asks are answered by --ask or by a unix-socket
prompter (prompt.c, a client of the Python prompter; untested so far).

Not ported: the fuse rung (R1), the landlock rung, the probe behind
--rung auto (which here means seccomp), and the run, probe, prompter and
rules subcommands; each says so and exits with status 2 or 126 without
running anything.  The syscall tables are x86_64 only: an aarch64 build
compiles but refuses the seccomp rung.

Building
--------

    make                 # ./fusebox, gcc -O2 -g, dynamic glibc
    make static ZIG=...  # ./fusebox-x86_64, static musl via zig cc
    make static-arm ZIG=...  # ./fusebox-aarch64 (see above)

ZIG is a command that runs zig, for example "python3 -m ziglang" with the
ziglang wheel installed.  All three build without warnings.  Sizes:
fusebox 472,856 bytes (with debug info), fusebox-x86_64 210,872 bytes,
fusebox-aarch64 212,968 bytes.  The source is 6,286 lines of C.

Using it
--------

    ./fusebox exec --write "$PWD" -- make
    ./fusebox exec -v --stats s.jsonl --trap-read --secret ~/.ssh -- sh

The default rung of `fusebox exec` is seccomp.  FUSEBOX_BIN=/path/fusebox
makes the Python libfusebox start this binary instead of itself, so a
Python session or test drives the C supervisor; tests that need the fuse
rung then fail with "not in the C port yet".

Testing
-------

    sh tests/cmp.sh      # FBX_C=./fusebox-x86_64 to check the static build

runs thirteen cases (exit status, death by signal, writes inside and outside
--write, symlink, rename and hard-link escapes, --protect-read, --secret,
--mode check/allow/none, four threads, kill outside the sandbox, a --config
file, a missing command) under both implementations and compares output,
exit status and the resulting tree.  All thirteen agree.

Performance
-----------

    python3 tests/bench.py [-n RUNS] [-t THREADS] [--fuse] [-o FILE.jsonl]

runs each workload bare, under each implementation's default policy
(emulate, reads trapped) and under --mode allow (filter installed, nothing
trapped).  Median of 5 runs, wall time of the whole launch in seconds, on a
224-cpu x86_64 host, RHEL 9 kernel 5.14, Python 3.14, glibc build:

    workload          bare     py      c   py-allow c-allow  notifs
    cat-x200         0.125  0.326  0.199    0.189   0.128     6470
    write-x500       0.009  0.089  0.024    0.067   0.010      569
    find-include     0.003  0.068  0.008    0.063   0.005      187
    tar-linux-hdrs   0.008  0.089  0.023    0.067   0.009      911
    python-x10       0.089  0.166  0.102    0.150   0.092      628

Handler time per notification, Python / C, in microseconds: 19.1 / 9.2,
40.4 / 27.8, 25.0 / 13.9, 24.3 / 14.8, 21.0 / 11.2.

Three things show.  Starting the Python supervisor costs about 58 ms before
the command runs (interpreter and imports; py-allow minus c-allow), the C
one 1-2 ms.  Per notification C takes half the time or a little more, not
a tenth: the handlers are dominated by syscalls (an emulated open makes
about three ioctls, two fstats, two readlinks, a process_vm_readv and an
openat2, per strace -c), which cost the same from either language.  And
Python cannot use more threads: with eight shells each running 50 cats
(par8-cat-x50, bare 0.048 s), one thread gives py 0.386 / c 0.186 and
eight threads give py 0.913 / c 0.117, the GIL making Python slower with
more workers while C scales.

For context, bench.py --fuse adds the Python fuse rung (not ported), which
serves the protected trees from a FUSE mount and traps only exec and a few
other syscalls.  Wall / child seconds: cat-x200 0.207 / 0.147, write-x500
0.077 / 0.021, find-include 0.073 / 0.016, tar-linux-hdrs 0.076 / 0.021,
python-x10 0.178 / 0.120, par8-cat-x50 (one thread) 0.129 / 0.067.  Once
past its 58 ms start-up, the Python fuse rung runs these about as fast as
the C seccomp rung (faster on the exec-heavy loops, slower on find and
Python start-up), so a C fuse rung is the obvious next thing to port.
