"""Design C: questions go to a prompter listening on a unix socket.

`fusebox-cli prompter PATH` listens on PATH and asks on its own terminal;
`fusebox-cli --ask unix:PATH -- CMD` connects before CMD starts and
speaks FdAsker's JSON lines over the connection.  CMD never holds the
socket (fds >= 3 are closed before exec), but it can connect() to PATH
like anyone else.  So the prompter vets every peer: same uid, and no more
seccomp filters than the prompter itself runs under.  A sandboxed process
cannot shed a filter, so it cannot pose as a supervisor and put questions
of its own in front of the user.  The answering keys come from the
prompter's terminal, which nothing in the sandbox can reach (the guard
refuses foreign ttys; R1 has its own devpts)."""

import json
import os
import select
import signal
import socket
import struct
import sys
import time

from . import core as sb_core
from . import session as fb_session

CRED = struct.Struct("3i")
TICK = os.sysconf("SC_CLK_TCK")


def connect(path, opts):
    """The supervisor's end: a CLOEXEC socket fd for FdAsker."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
    except OSError as e:
        sys.stderr.write("libfusebox: no prompter at %s: %s\n"
                         % (path, e.strerror))
        raise SystemExit(126)
    hello = {"t": "hello", "pid": os.getpid(), "cwd": os.getcwd(),
             "argv": list(getattr(opts, "cmd", None) or [])}
    s.sendall(json.dumps(hello).encode() + b"\n")
    return s.detach()


def _status(pid, name):
    with open("/proc/%d/status" % pid) as f:
        for line in f:
            if line.startswith(name + ":"):
                return line.split(":", 1)[1].strip()
    return None


def filters(pid):
    """Seccomp filters a task runs under (mode only before Linux 5.9)."""
    n = _status(pid, "Seccomp_filters")
    if n is not None:
        return int(n)
    mode = _status(pid, "Seccomp")
    return None if mode is None else int(mode == "2")


def started(pid):
    with open("/proc/%d/stat" % pid, "rb") as f:
        return int(f.read().rpartition(b")")[2].split()[19])


def uptime():
    with open("/proc/uptime") as f:
        return float(f.read().split()[0]) * TICK


def vet(conn, own):
    """None when the peer may ask, else why not.  The start time read on
    both sides of the status read, and no later than the accept, ties
    what was read to the process that connected despite pid reuse."""
    pid, uid, _ = CRED.unpack(conn.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, CRED.size))
    now = uptime()
    if uid != os.getuid():
        return pid, "uid %d" % uid
    try:
        s1, n, s2 = started(pid), filters(pid), started(pid)
    except (OSError, ValueError, IndexError):
        return pid, "it is gone"
    if s1 != s2 or s1 > now + 1:
        return pid, "its pid was reused"
    if n is None or own is None:
        return pid, "its seccomp state is unknown"
    if n > own:
        return pid, ("it runs under %d seccomp filter(s), this prompter "
                     "under %d: it is inside a sandbox" % (n, own))
    return pid, None


class Conn(object):
    def __init__(self, sock, pid):
        self.sock, self.pid, self.buf = sock, pid, b""
        self.argv, self.cwd = [], ""


class Prompter(object):
    def __init__(self, path, keys_fd=0, out=None):
        self.path = path
        self.kfd = keys_fd
        self.out = out or sys.stdout
        self.own = filters(os.getpid())
        self.conns = {}
        self.queue = []     # (Conn, question)
        self.cur = None     # (Conn, question, shown at)
        self.tty = os.isatty(keys_fd)

    def say(self, text):
        self.out.write(text.replace("\n", "\r\n") if self.tty else text)
        self.out.flush()

    def listen(self):
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        old = os.umask(0o077)
        try:
            self.ls = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.ls.bind(self.path)
        finally:
            os.umask(old)
        self.ls.listen(8)
        self.say("fusebox prompter on %s (seccomp filters here: %s); "
                 "Ctrl-C quits and denies what is pending\n"
                 % (self.path, self.own))

    def accept(self):
        sock, _ = self.ls.accept()
        pid, why = vet(sock, self.own)
        if why:
            self.say("fusebox prompter: refused a connection from pid "
                     "%s: %s\n" % (pid, why))
            sock.close()
            return
        self.conns[sock.fileno()] = Conn(sock, pid)

    def drop(self, c):
        del self.conns[c.sock.fileno()]
        self.queue = [(k, q) for k, q in self.queue if k is not c]
        if self.cur and self.cur[0] is c:
            self.say("  (withdrawn: the command ended)\n")
            self.cur = None
        c.sock.close()
        self.say("[pid %d] done\n" % c.pid)

    def on_conn(self, c):
        data = c.sock.recv(65536)
        if not data:
            return self.drop(c)
        c.buf += data
        while b"\n" in c.buf:
            line, c.buf = c.buf.split(b"\n", 1)
            try:
                m = json.loads(line.decode("utf-8", "replace"))
            except ValueError:
                continue
            self.on_msg(c, m)

    def on_msg(self, c, m):
        t = m.get("t")
        if t == "hello" and not c.argv:
            c.argv, c.cwd = m.get("argv") or ["?"], m.get("cwd", "")
            self.say("[pid %d] %s  (in %s)\n" % (
                c.pid, sb_core.show(" ".join(c.argv), 200),
                sb_core.show(c.cwd)))
        elif t == "ask":
            self.queue.append((c, m))
        elif t == "cancel":
            qid = m.get("id")
            self.queue = [(k, q) for k, q in self.queue
                          if not (k is c and q.get("id") == qid)]
            if self.cur and self.cur[0] is c and \
                    self.cur[1].get("id") == qid:
                self.say("  (withdrawn: timed out or settled)\n")
                self.cur = None

    def show_next(self):
        if self.cur or not self.queue:
            return
        c, q = self.queue.pop(0)
        self.cur = (c, q, time.time())
        if self.tty:
            import termios
            termios.tcflush(self.kfd, termios.TCIFLUSH)
        self.say("[pid %d] %s" % (c.pid, fb_session.format_request(q)))

    def on_keys(self):
        data = os.read(self.kfd, 64)
        if not data:
            raise EOFError
        for ch in data.decode("latin-1"):
            if ch == "\x03":
                raise KeyboardInterrupt
            if not self.cur or ch not in fb_session.PROMPT_KEYS:
                continue        # nothing typed ahead may answer a question
            c, q, t0 = self.cur
            dec, scope, what, _ = fb_session.PROMPT_KEYS[ch]
            msg = {"t": "answer", "id": q.get("id"), "decision": dec,
                   "scope": scope, "what": what}
            try:
                c.sock.sendall(json.dumps(msg).encode() + b"\n")
            except OSError:
                pass
            self.say("  -> %s (%s, %s) after %.1fs\n"
                     % (dec, scope, what, time.time() - t0))
            self.cur = None
            self.show_next()

    def loop(self):
        while True:
            self.show_next()
            fds = [self.ls, self.kfd] + [c.sock for c in self.conns.values()]
            r, _, _ = select.select(fds, [], [])
            for f in r:
                if f is self.ls:
                    self.accept()
                elif f == self.kfd:
                    self.on_keys()
                else:
                    c = self.conns.get(f.fileno())
                    if c:
                        self.on_conn(c)

    def run(self):
        self.listen()
        old = None
        if self.tty:
            import termios
            import tty
            old = termios.tcgetattr(self.kfd)
            tty.setcbreak(self.kfd)
        try:
            self.loop()
        except (KeyboardInterrupt, EOFError):
            self.say("fusebox prompter: quitting; pending questions "
                     "are denied\n")
        finally:
            if old is not None:
                import termios
                termios.tcsetattr(self.kfd, termios.TCSADRAIN, old)
            for c in list(self.conns.values()):
                c.sock.close()
            self.ls.close()
            try:
                os.unlink(self.path)
            except OSError:
                pass


def cmd_prompter(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="fusebox-cli prompter")
    ap.add_argument("path", help="unix socket to listen on")
    opts = ap.parse_args(argv)
    signal.signal(signal.SIGINT, signal.default_int_handler)
    Prompter(opts.path).run()
    return 0
