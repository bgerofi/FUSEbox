#!/usr/bin/env python3
"""Time the Python and the C libfusebox on a few workloads.

The C port exists to show what the supervisor costs when it is not
written in Python, so every workload runs bare, under each
implementation's default policy (seccomp rung: emulate, reads trapped),
under --mode allow (filter installed, nothing trapped) as the floor and,
with --fuse, in the fuse rung of both.

Each run gets a fresh directory under --base (default HOME, which the
fuse rung serves through FUSE; /tmp would be native there) holding ok/,
the one --write directory.  The *-here workloads read $SRC, one copy of
/usr/include/linux under --base made, synced and read back before the
first run.  Workloads on /etc and /usr do not reach FUSE at all: they
show the seccomp side of the fuse rung.

Usage: python3 c/tests/bench.py [-n RUNS] [-o FILE.jsonl] [WORKLOAD...]
One line per workload and variant: median wall time of the whole launch,
the supervised child's wall time, notifications served and the handler
time per notification, both from the implementation's --stats record.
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

TOP = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
PY = [sys.executable, "-m", "libfusebox"]
C = [os.environ.get("FBX_C", os.path.join(TOP, "c", "fusebox"))]

WORKLOADS = [
    ("cat-x200", "for i in $(seq 200); do cat /etc/hostname; done"
                 " >/dev/null"),
    ("cat-here-x200", "for i in $(seq 200); do cat $SRC/version.h; done"
                      " >/dev/null"),
    ("write-x500", "for i in $(seq 500); do echo $i > ok/$i; done"),
    ("find-include", "find /usr/include -name '*.h' | wc -l >/dev/null"),
    ("find-here", "find $SRC -name '*.h' | wc -l >/dev/null"),
    ("tar-linux-hdrs", "tar cf - /usr/include/linux 2>/dev/null"
                       " | wc -c >/dev/null"),
    ("tar-here", "tar cf - -C $SRC . | wc -c >/dev/null"),
    ("untar-here", "tar cf - -C $SRC . | (cd ok && tar xf -)"),
    ("grep-here", "grep -rc define $SRC | wc -l >/dev/null"),
    ("python-x10", "for i in 1 2 3 4 5 6 7 8 9 10; do python3 -c pass;"
                   " done"),
    ("par8-cat-x50", "for j in 1 2 3 4 5 6 7 8; do (for i in $(seq 50); do"
                     " cat /etc/hostname; done >/dev/null) & done; wait"),
]
VARIANTS = [
    ("bare", None, []),
    ("py", PY, []),
    ("c", C, []),
    ("py-allow", PY, ["--mode", "allow"]),
    ("c-allow", C, ["--mode", "allow"]),
]
FUSE_VARIANTS = [
    ("py-fuse", PY, ["--rung", "fuse"]),
    ("c-fuse", C, ["--rung", "fuse"]),
]


def run_once(impl, extra, script, label, threads, base):
    """One run in a fresh directory; returns (wall, stats or None)."""
    d = tempfile.mkdtemp(prefix=".fbx-bench-", dir=base)
    try:
        ok = os.path.join(d, "ok")
        os.mkdir(ok)
        sf = os.path.join(d, "stats.jsonl")
        env = dict(os.environ, LVSB_LABEL=label,
                   PYTHONPATH=os.path.join(TOP, "src"))
        if impl is None:
            argv = ["sh", "-c", script]
        else:
            rung = [] if "--rung" in extra else ["--rung", "seccomp"]
            argv = impl + ["exec"] + rung + ["--write", ok,
                           "--stats", sf, "--threads", str(threads)]
            argv += extra + ["--", "sh", "-c", script]
        t0 = time.monotonic()
        p = subprocess.run(argv, cwd=d, env=env, stderr=subprocess.PIPE,
                           universal_newlines=True)
        wall = time.monotonic() - t0
        if p.returncode != 0:
            sys.stderr.write(p.stderr)
            sys.exit("%s: exit status %d" % (label, p.returncode))
        stats = None
        if os.path.exists(sf):
            with open(sf) as f:
                stats = json.loads(f.read().splitlines()[-1])
        return wall, stats
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-n", type=int, default=5, help="runs per cell")
    ap.add_argument("-o", help="append one JSON line per cell here")
    ap.add_argument("-t", type=int, default=1,
                    help="supervisor threads (--threads)")
    ap.add_argument("--fuse", action="store_true",
                    help="add the fuse rung (py-fuse, c-fuse)")
    ap.add_argument("--base", default=os.path.expanduser("~"),
                    help="where the run directories go (default HOME)")
    ap.add_argument("workload", nargs="*")
    a = ap.parse_args()
    u = os.uname()
    print("# %s %s, %d cpus, python %s, %d runs per cell, %d threads,"
          " base %s" % (u.nodename, u.release, os.cpu_count(),
                        sys.version.split()[0], a.n, a.t, a.base),
          flush=True)
    src = tempfile.mkdtemp(prefix=".fbx-bench-src-", dir=a.base)
    try:
        os.environ["SRC"] = prepare_src(src)
        for wl, script in WORKLOADS:
            if a.workload and wl not in a.workload:
                continue
            for var, impl, extra in VARIANTS + (FUSE_VARIANTS if a.fuse
                                                else []):
                cell(a, wl, script, var, impl, extra)
    finally:
        shutil.rmtree(src, ignore_errors=True)


def prepare_src(top):
    """Copy /usr/include/linux under TOP once, synced and read back: the
    first read of a fresh copy costs about 70 ms on XFS, which would
    hide what the sandbox costs."""
    dst = os.path.join(top, "linux")
    shutil.copytree("/usr/include/linux", dst, symlinks=True)
    os.sync()
    for dp, _, fs in os.walk(dst):
        for f in fs:
            with open(os.path.join(dp, f), "rb") as fh:
                fh.read()
    return dst


def cell(a, wl, script, var, impl, extra):
    """Run one workload and variant a.n times and report the medians."""
    label = "%s/%s" % (wl, var)
    runs = [run_once(impl, extra, script, label, a.t, a.base)
            for _ in range(a.n)]
    walls = sorted(r[0] for r in runs)
    st = [r[1] for r in runs if r[1]]
    rec = {"workload": wl, "variant": var, "threads": a.t,
           "wall_med": statistics.median(walls),
           "wall_min": walls[0], "runs": a.n}
    line = "%-15s %-9s wall %.3fs" % (wl, var, rec["wall_med"])
    if st:
        n = statistics.median(s["notifications"] for s in st)
        h = statistics.median(s["handler_s"] for s in st)
        inner = statistics.median(s["wall"] for s in st)
        rec.update(inner_med=inner, notifications=n, handler_s=h)
        line += "  inner %.3fs  notif %6d" % (inner, n)
        if n:
            line += "  %.1f us/notif" % (h / n * 1e6)
    print(line, flush=True)
    if a.o:
        with open(a.o, "a") as f:
            f.write(json.dumps(rec) + "\n")



if __name__ == "__main__":
    main()
