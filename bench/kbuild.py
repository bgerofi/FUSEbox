#!/usr/bin/env python3
"""Time a Linux kernel build natively and in the Python and C sandboxes.

Builds the kernel tree --src out of tree into --out (emptied before every
run, and the one --write directory) from --config (default: make
defconfig, once) at each -j of --jobs, under each of --variants: native,
then {c,py}-{seccomp,fuse}, the sandbox's default policy otherwise; a
fuse variant may name its FUSE readers, c-fuse:8 for --fuse-threads 8.
Both trees should be under HOME, which the fuse rung serves through FUSE.

The build runs tools it has just compiled (fixdep, conf, objtool), and
running a file written during the session is always asked; no config
rule may allow it in advance.  So an auto-prompter on --ask answers each
such question "allow this file for this command" (the prompter's f key)
and every other question "deny"; the questions are counted per run.

Per run: the wall time of the whole launch, the CPU time of everything
it ran, and the busiest thread of the sandbox process (the FUSE server or
a supervisor worker) as a share of one core, from /proc every 0.5 s: near
100% means that thread is what the build waits for; also the most fds
that process held.  CPU time grows with how many jobs run at once (SMT
siblings share a core, turbo drops): native -j224 takes over twice the
CPU of -j32 on a 112-core host, so a sandbox that slows the build down
shows less CPU than native at the same -j.  Make runs with -s;
the tools it needs (flex, bison, the libelf headers) must be on PATH.

Usage: python3 bench/kbuild.py --src DIR [--out DIR] [--jobs 8,32,...]
           [--runs N] [--variants native,c-fuse,...] [-o FILE.jsonl]
"""
import argparse
import json
import os
import re
import shlex
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench  # noqa: E402
import perf  # noqa: E402

TICK = os.sysconf("SC_CLK_TCK")
VARIANTS = ["native", "c-seccomp", "c-fuse", "py-seccomp", "py-fuse"]


def split_variant(v):
    """c-fuse:8 -> ("c-fuse", 8); no count -> (v, None); a bad one: 0."""
    base, sep, n = v.partition(":")
    if not sep:
        return base, None
    return base, int(n) if n.isdigit() else 0


def variant_ok(v):
    base, n = split_variant(v)
    return base in VARIANTS and (n is None or n > 0 and
                                 base.endswith("-fuse"))


class AutoPrompter(object):
    """Answers --ask unix:SOCK: exec of a fresh file allowed for the
    command, anything else denied; keeps every question for the report."""

    def __init__(self, path):
        self.path = path
        self.asked = []
        self.lock = threading.Lock()
        self.ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.ls.bind(path)
        self.ls.listen(8)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            conn, _ = self.ls.accept()
            threading.Thread(target=self.serve, args=(conn,),
                             daemon=True).start()

    def serve(self, conn):
        buf = b""
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    try:
                        m = json.loads(line.decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    if m.get("t") == "ask":
                        self.answer(conn, m)

    def answer(self, conn, m):
        ok = m.get("kind") == "exec"
        with self.lock:
            self.asked.append((m.get("kind"), m.get("path"),
                               bool(m.get("fresh")), ok))
        msg = {"t": "answer", "id": m.get("id"),
               "decision": "allow" if ok else "deny",
               "scope": "cmd", "what": "file"}
        conn.sendall(json.dumps(msg).encode() + b"\n")

    def take(self):
        with self.lock:
            asked, self.asked = self.asked, []
        return asked


class Sampler(object):
    """CPU seconds per thread of the sandbox, and its most open file
    descriptors, read from /proc every 0.5 s while it runs (the last half
    second before exit is lost).  The sandbox is the launched process and
    its descendants of the same name, found through a /proc scan every 2 s:
    the C binary serves FUSE from a forked child, not the process launched.  hot counts the samples in which one
    thread used 90% of a core or more since the last: the share of the
    run that thread was saturated, which its mean share hides (the link
    at the end runs one job)."""

    def __init__(self, pid):
        self.pid = pid
        self.comm = self.stat(pid)[0]
        self.pids = [pid]
        self.cpu = {}
        self.ut = {}
        self.st = {}
        self.cs = {}
        self.fds = 0
        self.t = None
        self.hot = 0
        self.n = 0
        self.done = threading.Event()
        self.th = threading.Thread(target=self.loop, daemon=True)
        self.th.start()

    @staticmethod
    def stat(pid):
        """(comm, ppid) of pid, or (None, None) once it is gone."""
        try:
            with open("/proc/%d/stat" % pid, "rb") as f:
                v = f.read()
        except OSError:
            return None, None
        return (v[v.index(b"(") + 1:v.rindex(b")")],
                int(v.rpartition(b")")[2].split()[1]))

    def tree(self):
        kids = {}
        for e in os.listdir("/proc"):
            if e.isdigit():
                comm, ppid = self.stat(int(e))
                if comm == self.comm:
                    kids.setdefault(ppid, []).append(int(e))
        out, todo = [self.pid], [self.pid]
        while todo:
            for c in kids.get(todo.pop(), ()):
                out.append(c)
                todo.append(c)
        return out

    def sample(self):
        now = time.monotonic()
        if self.n % 4 == 0:
            self.pids = self.tree()
        tids = []
        for pid in self.pids:
            try:
                tids += ["/proc/%d/task/%s" % (pid, t)
                         for t in os.listdir("/proc/%d/task" % pid)]
            except OSError:
                pass
        if not tids:
            return
        cur = {}
        for tid in tids:
            try:
                with open(tid + "/stat", "rb") as f:
                    v = f.read().rpartition(b")")[2].split()
            except OSError:
                continue
            cur[tid] = (int(v[11]) + int(v[12])) / TICK
            self.ut[tid] = int(v[11]) / TICK
            self.st[tid] = int(v[12]) / TICK
            try:
                with open(tid + "/status", "rb") as f:
                    self.cs[tid] = sum(int(ln.split()[1]) for ln in f
                                       if b"ctxt_switches:" in ln)
            except (OSError, ValueError, IndexError):
                pass
        if self.t is not None and cur and now > self.t:
            top = max((c - self.cpu.get(tid, 0.0)) / (now - self.t)
                      for tid, c in cur.items())
            self.hot += top >= 0.9
        self.n += 1
        self.t = now
        self.cpu.update(cur)
        n = 0
        for pid in self.pids:
            try:
                n += len(os.listdir("/proc/%d/fd" % pid))
            except OSError:
                pass
        self.fds = max(self.fds, n)

    def loop(self):
        while not self.done.wait(0.5):
            self.sample()

    def stop(self):
        self.done.set()
        self.th.join()
        return {"busiest_thread_s": max(self.cpu.values() or [0.0]),
                "sandbox_cpu_s": sum(self.cpu.values()),
                "sandbox_user_s": sum(self.ut.values()),
                "sandbox_sys_s": sum(self.st.values()),
                "sandbox_ctxsw": sum(self.cs.values()),
                "sandbox_threads": len(self.cpu),
                "peak_fds": self.fds,
                "sandbox_procs": len(self.pids),
                "saturated": self.hot / (self.n - 1) if self.n > 1 else 0.0}


def read_times(path):
    """Children's user + sys seconds from the build shell's `times`: the
    build's CPU, which a sandbox's own rusage need not carry back."""
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    if len(lines) < 2:
        return None
    v = re.findall(r"(\d+)m([\d.]+)s", lines[1])
    return sum(60 * int(m) + float(s) for m, s in v) if len(v) == 2 else None


def reap_orphans(limit=30.0):
    """Wait for the descendants the sandbox left behind (its FUSE server
    may outlive it): as a child subreaper this process inherits them, and
    only a reaped process's I/O counters reach /proc/self/io."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            time.sleep(0.05)


def proc_io():
    """This process's I/O counters, reaped children included: the kernel
    adds a waited-for child's counters to its parent's, so the difference
    around a build is the build's (and its sandbox's) own disk traffic,
    whatever else runs on a shared machine."""
    d = {}
    try:
        with open("/proc/self/io") as f:
            for ln in f:
                k, v = ln.split(":")
                d[k] = int(v)
    except (OSError, ValueError):
        pass
    return d


def dev_stat(path):
    """Sectors read and written and ms busy of the device holding path,
    everyone's I/O, to tell a build's own traffic from the machine's."""
    st = os.stat(path)
    try:
        with open("/sys/dev/block/%d:%d/stat" % (
                os.major(st.st_dev), os.minor(st.st_dev))) as f:
            v = [int(x) for x in f.read().split()]
        return v[2], v[6], v[9]
    except (OSError, ValueError, IndexError):
        return None


def make_argv(a, j):
    return (["make", "-s", "-C", a.src, "O=" + a.out, "-j%d" % j]
            + a.target)


def run_once(a, var, j, tmp, prompter):
    shutil.rmtree(a.out, ignore_errors=True)
    os.makedirs(a.out)
    shutil.copy(a.config, os.path.join(a.out, ".config"))
    sf = os.path.join(tmp, "stats.jsonl")
    if os.path.exists(sf):
        os.unlink(sf)
    tf = os.path.join(tmp, "times.txt")
    if os.path.exists(tf):
        os.unlink(tf)
    argv = ["sh", "-c", '"$@"; s=$?; times > %s; exit $s' % shlex.quote(tf),
            "sh"] + make_argv(a, j)
    if var != "native":
        base, nf = split_variant(var)
        impl, rung = base.split("-")
        argv = ({"c": bench.C, "py": bench.PY}[impl]
                + ["exec", "--rung", rung,
                   "--write-native" if a.out_native else "--write", a.out,
                   "--ask", "unix:" + prompter.path, "--stats", sf,
                   "--threads", str(a.t)]
                + (["-v"] if a.verbose else [])
                + (["--fuse-threads", str(nf)] if nf else [])
                + ["--"] + argv)
    if (var, j) not in a.shown:
        a.shown.add((var, j))
        print("$ " + " ".join(argv), flush=True)
    env = dict(os.environ, LVSB_LABEL="kbuild/%s/j%d" % (var, j),
               PYTHONPATH=os.path.join(bench.TOP, "src", "python"))
    if a.before:
        subprocess.run(a.before, shell=True, check=True)
    load = os.getloadavg()[0]
    prompter.take()
    io0, dev0 = proc_io(), dev_stat(a.src)
    t0 = time.monotonic()
    p = subprocess.Popen(argv, cwd=a.out, env=env)
    smp = Sampler(p.pid) if var != "native" else None
    _, status, ru = os.wait4(p.pid, 0)
    wall = time.monotonic() - t0
    reap_orphans()
    io1, dev1 = proc_io(), dev_stat(a.src)
    p.returncode = os.waitstatus_to_exitcode(status)
    smp_r = smp.stop() if smp else {}
    asked = prompter.take()
    if p.returncode != 0 or not os.path.exists(
            os.path.join(a.out, "vmlinux")):
        for q in asked:
            print("  asked: %s %s fresh=%s -> %s" % q)
        sys.exit("%s -j%d: exit status %d" % (var, j, p.returncode))
    stats = {}
    if os.path.exists(sf):
        with open(sf) as f:
            stats = json.loads(f.read().splitlines()[-1])
    r = {"variant": var, "jobs": j, "wall_s": wall,
         "out_mode": "native" if a.out_native else "gated",
         "cpu_s": read_times(tf) or ru.ru_utime + ru.ru_stime,
         "rusage_cpu_s": ru.ru_utime + ru.ru_stime,
         "load1": load,
         "busiest_thread_s": 0.0, "sandbox_cpu_s": 0.0,
         "peak_fds": 0, "saturated": 0.0,
         "questions": len(asked),
         "exec_allowed": sum(1 for q in asked if q[3]),
         "denied_asked": [q[:2] for q in asked if not q[3]],
         "notifications": stats.get("notifications"),
         "handler_s": stats.get("handler_s"),
         "denied": stats.get("denied")}
    if io0 and io1:
        d = {k: io1[k] - io0.get(k, 0) for k in io1}
        r["io_read_mib"] = d.get("read_bytes", 0) / 2.0 ** 20
        r["io_write_mib"] = (d.get("write_bytes", 0)
                             - d.get("cancelled_write_bytes", 0)) / 2.0 ** 20
    if dev0 and dev1:
        r["dev_read_mib"] = (dev1[0] - dev0[0]) / 2048.0
        r["dev_write_mib"] = (dev1[1] - dev0[1]) / 2048.0
        r["dev_busy_s"] = (dev1[2] - dev0[2]) / 1000.0
    r.update(smp_r)
    return r


def show_run(r):
    s = ("%-10s -j%-3d %7.1f s wall, %7.0f s cpu, load %5.1f"
         % (r["variant"], r["jobs"], r["wall_s"], r["cpu_s"], r["load1"]))
    if "io_read_mib" in r:
        s += ", disk read %.0f MiB, written %.0f MiB" % (
            r["io_read_mib"], r["io_write_mib"])
    if "dev_busy_s" in r:
        s += " (whole device: %.0f / %.0f MiB, busy %.1f s)" % (
            r["dev_read_mib"], r["dev_write_mib"], r["dev_busy_s"])
    if r["variant"] != "native":
        s += (", busiest sandbox thread %3.0f%% (%.1f s; 90%%+ busy in"
              " %.0f%% of the run), sandbox %.1f s cpu, %d fds at most,"
              " %d questions (%d exec allowed)"
              % (100 * r["busiest_thread_s"] / r["wall_s"],
                 r["busiest_thread_s"], 100 * r["saturated"],
                 r["sandbox_cpu_s"], r["peak_fds"], r["questions"],
                 r["exec_allowed"]))
        if r["notifications"] is not None:
            s += ", %d notifications" % r["notifications"]
        if "sandbox_sys_s" in r:
            s += ("; sandbox user %.1f s, sys %.1f s, %d threads, %d"
                  " context switches" % (
                      r["sandbox_user_s"], r["sandbox_sys_s"],
                      r["sandbox_threads"], r["sandbox_ctxsw"]))
    print(s, flush=True)
    for kind, path in r["denied_asked"]:
        print("  DENIED (asked): %s %s" % (kind, path), flush=True)


def busy_table(a, res):
    vs = [v for v in a.variants if v != "native"]
    head = [""] + vs
    lines = [head]
    for j in a.jobs:
        row = ["-j%d" % j]
        for v in vs:
            rs = res[(j, v)]
            pct = [100 * r["busiest_thread_s"] / r["wall_s"] for r in rs]
            m, sd = perf.mean_sd(pct)
            hot, _ = perf.mean_sd([100 * r["saturated"] for r in rs])
            row.append("%.0f +- %.0f %% (%.0f%%)" % (m, sd, hot))
        lines.append(row)
    w = [max(len(ln[i]) for ln in lines) for i in range(len(head))]
    print("\nBusiest thread of the sandbox process, share of one core"
          " (in parentheses: share of the run it was 90%+ busy)")
    for k, ln in enumerate(lines):
        print("  ".join([ln[0].ljust(w[0])]
                        + [c.rjust(w[i]) for i, c in enumerate(ln) if i]))
        if k == 0:
            print("  ".join("-" * x for x in w))


def main():
    n = os.cpu_count()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--src", required=True, help="kernel source tree")
    ap.add_argument("--out", help="build directory, emptied before every"
                    " run (default: out beside --src)")
    ap.add_argument("--config", help=".config to build (default:"
                    " make defconfig)")
    ap.add_argument("--jobs", default=",".join(
        str(x) for x in sorted({min(8, n), min(32, n), max(1, n // 2), n})),
        help="make -j values (default 8,32,ncpu/2,ncpu)")
    ap.add_argument("--runs", type=int, default=1, help="runs per cell")
    ap.add_argument("--variants", default=",".join(VARIANTS))
    ap.add_argument("-t", type=int, default=1,
                    help="supervisor threads (--threads)")
    ap.add_argument("--target", action="append", default=[],
                    help="make target (default: make's own)")
    ap.add_argument("-o", help="append one JSON line per run here")
    ap.add_argument("--before", metavar="CMD",
                    help="shell command run before every build, untimed"
                    " (a cold page cache: 'sync; echo 3 | sudo tee"
                    " /proc/sys/vm/drop_caches')")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="pass -v to the sandboxes (their own summary)")
    ap.add_argument("--out-native", action="store_true",
                    help="give the sandboxes the build dir as --write-native"
                    " (written natively, no gate) instead of --write")
    a = ap.parse_args()
    a.src = os.path.abspath(a.src)
    a.out = os.path.abspath(a.out or os.path.join(
        os.path.dirname(a.src), "out"))
    a.jobs = [int(x) for x in a.jobs.replace(",", " ").split()]
    a.variants = a.variants.replace(",", " ").split()
    if not os.path.exists(os.path.join(a.src, "Kbuild")):
        ap.error("%s is not a kernel source tree" % a.src)
    bad = [v for v in a.variants if not variant_ok(v)]
    if bad or "native" not in a.variants:
        ap.error("variants are %s (a fuse one may end in :N), native"
                 " among them" % ",".join(VARIANTS))
    a.variants = sorted(set(a.variants), key=lambda v: (
        VARIANTS.index(split_variant(v)[0]), split_variant(v)[1] or 0))
    if a.runs < 1 or not a.jobs or min(a.jobs) < 1:
        ap.error("--runs and --jobs must be positive")
    a.shown = set()
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)
    except (OSError, AttributeError):
        pass
    tmp = tempfile.mkdtemp(prefix="fbx-kbuild-")
    try:
        prompter = AutoPrompter(os.path.join(tmp, "ask.sock"))
        if not a.config:
            cfg = os.path.join(tmp, "cfg")
            subprocess.run(["make", "-s", "-C", a.src, "O=" + cfg,
                            "defconfig"], check=True)
            a.config = os.path.join(tmp, "defconfig")
            shutil.copy(os.path.join(cfg, ".config"), a.config)
            shutil.rmtree(cfg)
        kv = subprocess.run(["make", "-s", "-C", a.src, "kernelversion"],
                            stdout=subprocess.PIPE, universal_newlines=True)
        u = os.uname()
        print("# %s %s, %d cpus, load %.1f; linux %s, %s; out %s; c %s,"
              " python %s, %d supervisor thread(s)"
              % (u.nodename, u.release, n, os.getloadavg()[0],
                 kv.stdout.strip(), os.path.basename(a.config), a.out,
                 bench.C[0], sys.version.split()[0], a.t), flush=True)
        res = {}
        for j in a.jobs:
            for _ in range(a.runs):
                for v in a.variants:
                    r = run_once(a, v, j, tmp, prompter)
                    show_run(r)
                    res.setdefault((j, v), []).append(r)
                    if a.o:
                        with open(a.o, "a") as f:
                            f.write(json.dumps(r) + "\n")
        vs = [(v, None, None) for v in a.variants]
        for key, title in (
                ("wall_s", "Kernel build: wall time"),
                ("cpu_s", "Kernel build: CPU time (user + sys) of"
                          " everything the launch ran")):
            rows = [("-j%d" % j, {v: [r[key] for r in res[(j, v)]]
                                  for v in a.variants}) for j in a.jobs]
            perf.table("%s, mean +- stddev over %d run(s)"
                       % (title, a.runs), rows, vs)
        if len(a.variants) > 1:
            busy_table(a, res)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(a.out, ignore_errors=True)


if __name__ == "__main__":
    main()
