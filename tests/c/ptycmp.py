#!/usr/bin/env python3
"""Interactive checks of the C fusebox against the Python libfusebox, on a
pty: prompter (all four prompter/exec pairings on both rungs, the peer
vet), the inner-pty run, the /dev/tty run and the no-tty refusals.  Each
scenario runs once per implementation; normalized transcripts must be
equal.  Usage: python3 tests/c/ptycmp.py [SCENARIO-PREFIX...]; FBX_C
names the C binary (default build/fusebox), the scratch tree lives under
$CMP_TMPDIR (default $HOME), where the fuse rung gates writes."""
import difflib
import fcntl
import os
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time

TOP = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
C = os.environ.get("FBX_C", TOP + "/build/fusebox")
ENV = dict(os.environ, PYTHONPATH=TOP + "/src/python")
PY = [sys.executable, "-m", "libfusebox"]
PYCLI = [sys.executable, "-c", "import sys\nfrom libfusebox.cli import main\n"
         "sys.exit(main(sys.argv[1:]))"]
T = tempfile.mkdtemp(prefix=".fusebox-pty.", dir=os.environ.get(
    "CMP_TMPDIR") or os.path.expanduser("~"))
os.symlink(C, T + "/fusebox-cli")
PKG = {"py": PY, "c": [C]}
CLI = {"py": PYCLI, "c": [T + "/fusebox-cli"]}
TT = T + "/t"
SOCK = T + "/sock"
fail = 0


class Pty(object):
    def __init__(self, argv, cwd, rows=24, cols=80, stdin_tty=True):
        m, s = os.openpty()
        fcntl.ioctl(s, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
        self.m, self.out, self.pos = m, b"", 0

        def pre():
            os.setsid()
            fcntl.ioctl(s, termios.TIOCSCTTY, 0)
        self.p = subprocess.Popen(
            argv, cwd=cwd, env=ENV, preexec_fn=pre,
            stdin=s if stdin_tty else subprocess.DEVNULL, stdout=s, stderr=s)
        os.close(s)

    def _read(self, t):
        if select.select([self.m], [], [], t)[0]:
            try:
                d = os.read(self.m, 65536)
            except OSError:
                d = b""
            if not d:
                return False
            self.out += d
        return True

    def expect(self, pat, timeout=20):
        rx = re.compile(pat.encode())
        end = time.time() + timeout
        while True:
            mo = rx.search(self.out, self.pos)
            if mo:
                self.pos = mo.end()
                return
            if time.time() > end or not self._read(0.1):
                raise RuntimeError("timeout waiting for %r; got:\n%s"
                                   % (pat, self.out.decode("latin-1")))

    def send(self, b, settle=0.3):
        time.sleep(settle)
        os.write(self.m, b)

    def resize(self, rows, cols):
        fcntl.ioctl(self.m, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))

    def wait(self, timeout=30):
        end = time.time() + timeout
        while time.time() < end and self._read(0.1):
            if self.p.poll() is not None:
                while self._read(0.1) and select.select(
                        [self.m], [], [], 0)[0]:
                    pass
                break
        rc = self.p.wait(timeout=5)
        os.close(self.m)
        return rc


def norm(b):
    s = b.decode("utf-8", "replace") if isinstance(b, bytes) else b
    s = s.replace(T, "$T")
    s = re.sub(r"after \d+\.\ds", "after Xs", s)
    return re.sub(r"\d{4,}", "N", s)


def reset():
    shutil.rmtree(TT, ignore_errors=True)
    os.makedirs(TT + "/ok")
    os.makedirs(TT + "/no")


def tree():
    out = []
    for d, ds, fs in sorted(os.walk(TT)):
        ds.sort()
        for f in sorted(fs):
            p = os.path.join(d, f)
            with open(p) as fh:
                out.append("%s: %r" % (p[len(TT):], fh.read()))
    return "\n".join(out)


def compare(name, outs):
    global fail
    ref_k = sorted(outs)[0]
    for k in sorted(outs):
        if outs[k] == outs[ref_k]:
            continue
        fail = 1
        print("DIFF: %s (%s vs %s)" % (name, ref_k, k))
        for ln in difflib.unified_diff(
                [repr(x) for x in outs[ref_k].split("\n")],
                [repr(x) for x in outs[k].split("\n")], ref_k, k, lineterm=""):
            print("  " + ln)
        return
    print("same: %s %s" % (name, sorted(outs)))
    print("  | " + outs[ref_k].replace("\n", "\n  | "))


WCMD = ["sh", "-c", "echo x > no/f; echo rc=$?; echo y > no/g; echo rc=$?"]


def s_prompter(P, E, rung):
    """Prompter P answers exec E: y to the first write, n to the second."""
    reset()
    pr = Pty(PKG[P] + ["prompter", SOCK], cwd=T)
    pr.expect("Ctrl-C quits")
    ex = subprocess.Popen(
        PKG[E] + ["exec", "--rung", rung, "--ask", "unix:" + SOCK,
                  "--write", TT + "/ok", "--"] + WCMD,
        cwd=TT, env=ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    pr.expect(r"\[x\] deny file")
    pr.send(b"y")
    pr.expect(r"\[x\] deny file")
    pr.send(b"n")
    out = ex.communicate(timeout=30)[0]
    pr.expect(r"done")
    pr.send(b"\x03")
    pr.expect("quitting")
    rc = pr.wait()
    return "%s\n-- exec rc=%d\n%s\n-- prompter rc=%d\n%s" % (
        norm(pr.out), ex.returncode, norm(out), rc, tree())


def s_vet(P):
    """A peer under a seccomp filter (--mode allow) is refused."""
    reset()
    pr = Pty(PKG[P] + ["prompter", SOCK], cwd=T)
    pr.expect("Ctrl-C quits")
    code = ("import socket\ns=socket.socket(socket.AF_UNIX)\n"
            "s.connect(%r)\nprint('recv', s.recv(10))" % SOCK)
    ex = subprocess.run([C, "exec", "--rung", "seccomp", "--mode", "allow",
                         "--", sys.executable, "-c", code], cwd=TT,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        timeout=30)
    pr.expect("refused")
    pr.send(b"\x03")
    pr.expect("quitting")
    rc = pr.wait()
    return "%s\n-- peer rc=%d %s\n-- prompter rc=%d" % (
        norm(pr.out), ex.returncode, norm(ex.stdout), rc)


ICMD = ["sh", "-c", "stty size; read a; stty size; echo got=$a; "
        "echo x > no/f; echo rc=$?; echo y > no/g; echo rc=$?; "
        "echo z > no/h; echo rc=$?; exit 5"]


def s_inner(I):
    """fusebox-cli direct form on a tty: inner pty, winsize, keys to the
    child, y / n / Ctrl-C at the three prompts."""
    reset()
    p = Pty(CLI[I] + ["--write", TT + "/ok", "--"] + ICMD, cwd=TT,
            rows=30, cols=100)
    p.expect("30 100")
    p.resize(40, 120)
    p.send(b"hello\r", settle=0.5)
    p.expect("got=hello")
    p.expect(r"\[x\] deny file")
    p.send(b"y")
    p.expect(r"\[x\] deny file")
    p.send(b"n")
    p.expect(r"\[x\] deny file")
    p.send(b"\x03")
    rc = p.wait()
    return "%s\n-- rc=%d\n%s" % (norm(p.out), rc, tree())


DCMD = ["sh", "-c", "echo out; echo err >&2; echo x > no/f; echo rc=$?; "
        "echo err2 >&2; sleep 0.3; echo y > no/g; echo rc=$?; echo after"]


def s_devtty(I, sub):
    """stdin not a tty: prompts on /dev/tty, y then Ctrl-C (SIGINT)."""
    reset()
    p = Pty(CLI[I] + sub + ["--write", TT + "/ok", "--"] + DCMD, cwd=TT,
            stdin_tty=False)
    p.expect(r"\[x\] deny file")
    p.send(b"y")
    p.expect(r"\[x\] deny file")
    p.send(b"\x03")
    rc = p.wait()
    return "%s\n-- rc=%d\n%s" % (norm(p.out), rc, tree())


def s_plain(argv, cwd=None):
    """No tty at all (new session, pipes).  exec's usage text is condensed
    in C (documented), so only the error line after it is compared."""
    reset()
    r = subprocess.run(argv, cwd=cwd or TT, env=ENV, start_new_session=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=60)
    out = re.sub(r"(?ms)^usage: .*?(?=^\S[^\n]*: error: )", "",
                 norm(r.stdout))
    return "%s\n-- rc=%d\n%s" % (out, r.returncode, tree())


def run(name, fn, impls):
    try:
        outs = dict((k, fn(*k) if isinstance(k, tuple) else fn(k))
                    for k in impls)
        compare(name, dict((str(k), v) for k, v in outs.items()))
    except Exception as e:
        global fail
        fail = 1
        print("FAIL: %s: %s" % (name, e))


def main():
    pairs = [("py", "py"), ("py", "c"), ("c", "py"), ("c", "c")]
    only = sys.argv[1:]
    want = lambda n: not only or any(n.startswith(o) for o in only)
    for rung in ("seccomp", "fuse"):
        if want("prompter-" + rung):
            run("prompter-" + rung, lambda P, E: s_prompter(P, E, rung),
                pairs)
    if want("vet"):
        run("vet", s_vet, ["py", "c"])
    if want("inner"):
        run("inner", s_inner, ["py", "c"])
    if want("devtty"):
        run("devtty-direct", lambda I: s_devtty(I, []), ["py", "c"])
        run("devtty-run", lambda I: s_devtty(I, ["run"]), ["py", "c"])
    if want("plain"):
        run("plain-run-notty", lambda I: s_plain(
            PKG[I] + ["run", "--", "true"]), ["py", "c"])
        run("plain-run-ask", lambda I: s_plain(
            CLI[I] + ["run", "--ask", "deny", "--", "true"]), ["py", "c"])
        run("plain-direct", lambda I: s_plain(
            CLI[I] + ["--write", TT + "/ok", "--"] + WCMD), ["py", "c"])
        run("plain-noprompter", lambda I: s_plain(
            PKG[I] + ["exec", "--ask", "unix:" + T + "/nosock", "--",
                      "true"]), ["py", "c"])
    shutil.rmtree(T, ignore_errors=True)
    print("ALL SAME" if not fail else "SOME DIFFER")
    return fail


if __name__ == "__main__":
    sys.exit(main())
