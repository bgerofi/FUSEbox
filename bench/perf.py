#!/usr/bin/env python3
"""Measure what the Python and the C sandbox cost against native runs.

Prints two tables comparing native runs with the Python and the C
libfusebox in each rung of --rungs (default seccomp and fuse; landlock
where the kernel has it), each under its default policy.

Syscall level: sysbench.c, built here with $CC (default cc), times single
operations, in ns per operation after a warm-up: files in the sandbox's
--write directory, /etc/passwd and fork-exec of /bin/true.  It is
launched --reps times (default 50) per variant, the variants taking
turns so that drift hits all of them alike, and the table gives the mean
and the standard deviation over those launches.  The seccomp filter
never traps getpid, stat, pread and pwrite (they show what evaluating it
costs and, in the fuse rung, what FUSE costs); it traps the opens, which
it lets through natively when they only read, and the rest.

Tasks: bench.py's workloads, each run --runs times (default 10) per
variant, again taking turns; the table gives the wall time of the whole
launch, sandbox startup included, as mean and standard deviation.

Every sandboxed cell is followed by its mean as a multiple of native.
Run directories go under --base (default HOME, which the fuse rung
serves through FUSE; /tmp would stay native there).  -o appends one JSON
line per cell with all its samples.

Usage: python3 bench/perf.py [--reps N] [--iters N] [--runs N]
           [--rungs R,R] [--no-syscalls] [--no-tasks] [-o FILE] [NAME...]
NAMEs select syscall tests and task workloads by name.
"""
import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench  # noqa: E402

SYSCALLS = [
    ("getpid", "getpid(), never trapped"),
    ("stat-etc", "stat /etc/passwd"),
    ("stat-file", "stat DIR/file"),
    ("open-etc", "open+close /etc/passwd, read-only"),
    ("open-rd", "open+close DIR/file, read-only"),
    ("open-wr", "open+close DIR/w, write-only"),
    ("creat-unlink", "creat+close+unlink DIR/tmp"),
    ("mkdir-rmdir", "mkdir+rmdir DIR/dir"),
    ("rename", "rename DIR/a to DIR/b or back"),
    ("pread-4k", "pread 4 KiB from an open DIR/file"),
    ("pwrite-4k", "pwrite 4 KiB to an open DIR/w"),
    ("fork-exec", "fork, exec /bin/true, wait"),
]


def variants(rungs):
    """native first, then py and c in each rung."""
    out = [("native", None, [])]
    for r in rungs:
        out.append(("py " + r, bench.PY, ["--rung", r]))
        out.append(("c " + r, bench.C, ["--rung", r]))
    return out


def build_sysbench(top):
    exe = os.path.join(top, "sysbench")
    cc = os.environ.get("CC", "cc")
    subprocess.run([cc, "-O2", "-o", exe, os.path.join(HERE, "sysbench.c")],
                   check=True)
    return exe


def sysbench_once(a, exe, impl, extra, tests, label):
    """One launch in a fresh directory; returns {test: seconds per op}."""
    d = tempfile.mkdtemp(prefix=".fbx-perf-", dir=a.base)
    try:
        ok = os.path.join(d, "ok")
        os.mkdir(ok)
        argv = [exe, ok, str(a.iters)] + tests
        if impl is not None:
            argv = (impl + ["exec", "--write", ok, "--threads", str(a.t)]
                    + extra + ["--"] + argv)
        env = dict(os.environ,
                   PYTHONPATH=os.path.join(bench.TOP, "src", "python"))
        p = subprocess.run(argv, cwd=d, env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True)
        if p.returncode != 0:
            sys.stderr.write(p.stdout + p.stderr)
            sys.exit("%s: exit status %d" % (label, p.returncode))
        res = {}
        for line in p.stdout.splitlines():
            name, ns = line.split()
            res[name] = float(ns) * 1e-9
        return res
    finally:
        shutil.rmtree(d, ignore_errors=True)


def mean_sd(samples):
    m = statistics.mean(samples)
    return m, (statistics.stdev(samples) if len(samples) > 1 else 0.0)


def fmt(m, sd):
    """mean +- stddev in the unit that suits the mean."""
    for unit, f in (("s", 1.0), ("ms", 1e-3), ("us", 1e-6), ("ns", 1e-9)):
        if m >= f:
            break
    v = m / f
    dec = 0 if v >= 100 else 1 if v >= 10 else 2
    return "%.*f +- %.*f %s" % (dec, v, dec, sd / f, unit)


def table(title, rows, vs):
    """rows: [(name, {variant: [seconds]})]; native, then a value and a
    multiple-of-native column per sandboxed variant."""
    head = ["", "native"]
    for var, _, _ in vs[1:]:
        head += [var, "x native"]
    lines = [head]
    for name, samples in rows:
        nm, nsd = mean_sd(samples["native"])
        row = [name, fmt(nm, nsd)]
        for var, _, _ in vs[1:]:
            m, sd = mean_sd(samples[var])
            r = m / nm if nm else float("inf")
            row += [fmt(m, sd), ("%.1fx" if r < 100 else "%.0fx") % r]
        lines.append(row)
    w = [max(len(ln[i]) for ln in lines) for i in range(len(head))]
    print("\n" + title)
    for k, ln in enumerate(lines):
        print("  ".join([ln[0].ljust(w[0])]
                        + [c.rjust(w[i]) for i, c in enumerate(ln) if i]))
        if k == 0:
            print("  ".join("-" * x for x in w))


def record(a, part, rows):
    if not a.o:
        return
    with open(a.o, "a") as f:
        for name, samples in rows:
            for var, s in samples.items():
                m, sd = mean_sd(s)
                f.write(json.dumps({"part": part, "test": name,
                                    "variant": var, "mean_s": m,
                                    "stdev_s": sd, "samples_s": s}) + "\n")


def syscall_part(a, vs, tests):
    top = tempfile.mkdtemp(prefix=".fbx-perf-bin-", dir=a.base)
    samples = {t: {v[0]: [] for v in vs} for t in tests}
    try:
        exe = build_sysbench(top)
        print("syscalls, %d launches x %d variants, %d calls per test: "
              % (a.reps, len(vs), a.iters), end="", flush=True)
        t0 = time.monotonic()
        for _ in range(a.reps):
            for var, impl, extra in vs:
                res = sysbench_once(a, exe, impl, extra, tests,
                                    "sysbench/" + var)
                for t in tests:
                    samples[t][var].append(res[t])
            print(".", end="", flush=True)
        print(" %.0f s" % (time.monotonic() - t0), flush=True)
    finally:
        shutil.rmtree(top, ignore_errors=True)
    rows = [(t, samples[t]) for t in tests]
    table("Syscall level: time per operation, mean +- stddev over %d"
          " launches" % a.reps, rows, vs)
    print("DIR is the --write directory:")
    for t, what in SYSCALLS:
        if t in tests:
            print("  %-13s %s" % (t, what))
    record(a, "syscall", rows)


def task_part(a, vs, workloads):
    src = tempfile.mkdtemp(prefix=".fbx-perf-src-", dir=a.base)
    rows = []
    try:
        os.environ["SRC"] = bench.prepare_src(src)
        print("\ntasks, %d runs x %d variants:" % (a.runs, len(vs)),
              flush=True)
        for wl, script in workloads:
            print("  %-15s " % wl, end="", flush=True)
            t0 = time.monotonic()
            samples = {v[0]: [] for v in vs}
            for _ in range(a.runs):
                for var, impl, extra in vs:
                    wall, _ = bench.run_once(impl, extra, script,
                                             "%s/%s" % (wl, var), a.t,
                                             a.base)
                    samples[var].append(wall)
                print(".", end="", flush=True)
            print(" %.0f s" % (time.monotonic() - t0), flush=True)
            rows.append((wl, samples))
    finally:
        shutil.rmtree(src, ignore_errors=True)
    table("Tasks: wall time of the whole launch, mean +- stddev over %d"
          " runs" % a.runs, rows, vs)
    record(a, "task", rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reps", type=int, default=50,
                    help="sysbench launches per variant (default 50)")
    ap.add_argument("--iters", type=int, default=500,
                    help="timed calls per test and launch (default 500;"
                         " fork-exec makes 1/50 of them)")
    ap.add_argument("--runs", type=int, default=10,
                    help="runs per task and variant (default 10)")
    ap.add_argument("--rungs", default="seccomp,fuse",
                    help="rungs to measure (default seccomp,fuse)")
    ap.add_argument("-t", type=int, default=1,
                    help="supervisor threads (--threads)")
    ap.add_argument("--base", default=os.path.expanduser("~"),
                    help="where the run directories go (default HOME)")
    ap.add_argument("--no-syscalls", action="store_true")
    ap.add_argument("--no-tasks", action="store_true")
    ap.add_argument("-o", help="append one JSON line per cell here")
    ap.add_argument("name", nargs="*",
                    help="syscall tests and task workloads to run")
    a = ap.parse_args()
    tests = [t for t, _ in SYSCALLS]
    workloads = [w for w, _ in bench.WORKLOADS]
    bad = [n for n in a.name if n not in tests + workloads]
    if bad:
        ap.error("unknown name %s; known: %s"
                 % (", ".join(bad), " ".join(tests + workloads)))
    rungs = a.rungs.replace(",", " ").split()
    for r in rungs:
        if r not in ("seccomp", "fuse", "landlock"):
            ap.error("unknown rung %s" % r)
    if a.reps < 1 or a.runs < 1 or a.iters < 1:
        ap.error("--reps, --runs and --iters must be positive")
    if a.name:
        tests = [t for t in tests if t in a.name]
        workloads = [w for w in workloads if w in a.name]
    vs = variants(rungs)
    u = os.uname()
    print("# %s %s, %d cpus, python %s, c %s, %d supervisor thread(s),"
          " base %s" % (u.nodename, u.release, os.cpu_count(),
                        sys.version.split()[0], bench.C[0], a.t, a.base),
          flush=True)
    if tests and not a.no_syscalls:
        syscall_part(a, vs, tests)
    if workloads and not a.no_tasks:
        task_part(a, vs, [w for w in bench.WORKLOADS if w[0] in workloads])


if __name__ == "__main__":
    main()
