#!/usr/bin/python3
"""fusegate: ask in place through a FUSE pass-through (no seccomp).

The command runs in a private user+mount namespace, the view.  Approved
directories are the real ones, bound natively; the other writable places
(e.g. $HOME) are covered by a FUSE pass-through served by this process from
the host namespace, so the kernel hands it only what happens there.  Opens
for writing and other changes there, and opens under --ask-read dirs, are
parked until the (simulated) user answers: yes continues the call in place,
no fails it with EACCES.  Everything else passes straight through.  This
process serves FUSE as the same user with the same groups, so the host's own
permission checks apply (no default_permissions).

stdlib + ctypes, Python 3.6+, Linux 5.2+, unprivileged user namespaces.

  fusegate.py run [options] -- CMD...   run CMD in the view
  fusegate.py demo                      functional cases
  fusegate.py micro                     per-operation cost, native vs FUSE
"""
import argparse
import ctypes
import errno
import fcntl
import glob
import itertools
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import traceback

from . import core as sb_core

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
L = ctypes.c_long
#: read(2) without Python's retry on EINTR, so WAKE_SIG can stop a reader.
raw_read = ctypes.CFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, ctypes.c_void_p,
                            ctypes.c_size_t, use_errno=True)(("read", libc))

CLONE_NEWNS, CLONE_NEWUSER = 0x20000, 0x10000000
MS_NOSUID, MS_NODEV, MS_REC, MS_SLAVE = 0x2, 0x4, 0x4000, 0x80000
MS_NOEXEC, MS_BIND = 0x8, 0x1000
NR_RENAMEAT2, NR_OPEN_TREE, NR_MOVE_MOUNT = 316, 428, 429
NR_MOUNT_SETATTR = 442
OPEN_TREE_CLONE, AT_RECURSIVE, MOVE_MOUNT_F_EMPTY_PATH = 1, 0x8000, 4
AT_FDCWD, AT_SYMLINK_NOFOLLOW = -100, 0x100
MOUNT_ATTR_RDONLY = 0x1
MS_RDONLY, MS_REMOUNT, MS_NOSYMFOLLOW = 0x1, 0x20, 0x100
MNT_DETACH = 2
_SSH_CONFIG = b"/etc/ssh/ssh_config"
_SSH_CONFIG_D = b"/etc/ssh/ssh_config.d"
_SSH_INCLUDE_RE = re.compile(r"^include(?:[ \t=]+)(.+)$", re.I)
_SSH_MAX_FILES = 64
_SSH_MAX_FILE_BYTES = 1 << 20
_SSH_MAX_TOTAL_BYTES = 2 << 20
_SSH_MAX_DEPTH = 8
#: Per-mount flags a remount must not clear: a user namespace inherits
#: nosuid, nodev and noexec locked, and dropping nosymfollow would loosen.
KEEP_FLAGS = {b"nosuid": MS_NOSUID, b"nodev": MS_NODEV,
              b"noexec": MS_NOEXEC, b"nosymfollow": MS_NOSYMFOLLOW}
UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
RENAME_EXCHANGE = 2
NS = 10 ** 9
M64 = (1 << 64) - 1
LINGER = 10
#: Wakes a reader thread blocked in read() on /dev/fuse (MTGate.shut).
WAKE_SIG = signal.SIGRTMIN + 4
#: Another fd on a FUSE connection, with its own list of calls in flight.
FUSE_DEV_IOC_CLONE = 0x8004e500
MAX_READERS = 64

# FUSE protocol (include/uapi/linux/fuse.h), negotiated at 7.31
OPNAMES = {
    1: "LOOKUP", 2: "FORGET", 3: "GETATTR", 4: "SETATTR", 5: "READLINK",
    6: "SYMLINK", 8: "MKNOD", 9: "MKDIR", 10: "UNLINK", 11: "RMDIR",
    12: "RENAME", 13: "LINK", 14: "OPEN", 15: "READ", 16: "WRITE",
    17: "STATFS", 18: "RELEASE", 20: "FSYNC", 21: "SETXATTR",
    22: "GETXATTR", 23: "LISTXATTR", 24: "REMOVEXATTR", 25: "FLUSH",
    26: "INIT", 27: "OPENDIR", 28: "READDIR", 29: "RELEASEDIR",
    30: "FSYNCDIR", 31: "GETLK", 32: "SETLK", 33: "SETLKW", 34: "ACCESS",
    35: "CREATE", 36: "INTERRUPT", 37: "BMAP", 38: "DESTROY", 39: "IOCTL",
    40: "POLL", 42: "BATCH_FORGET", 43: "FALLOCATE", 44: "READDIRPLUS",
    45: "RENAME2", 46: "LSEEK", 47: "COPY_FILE_RANGE", 52: "STATX"}
OP = dict((v, k) for k, v in OPNAMES.items())
#: Requests served without asking who calls (Server.insider): the kernel's
#: own bookkeeping, and calls on a file or directory already opened.
NO_CALLER_CHECK = frozenset(OP[n] for n in (
    "FORGET", "BATCH_FORGET", "INTERRUPT", "INIT", "DESTROY", "READ",
    "WRITE", "RELEASE", "RELEASEDIR", "FLUSH", "FSYNC", "FSYNCDIR",
    "READDIR", "READDIRPLUS", "GETLK", "SETLK", "SETLKW", "LSEEK", "POLL",
    "IOCTL", "FALLOCATE", "COPY_FILE_RANGE"))
ASYNC_READ, ATOMIC_O_TRUNC, BIG_WRITES = 1 << 0, 1 << 3, 1 << 5
AUTO_INVAL_DATA, WRITEBACK_CACHE = 1 << 12, 1 << 16
PARALLEL_DIROPS, MAX_PAGES, CACHE_SYMLINKS = 1 << 18, 1 << 22, 1 << 23
FATTR_MODE, FATTR_UID, FATTR_GID, FATTR_SIZE = 1, 2, 4, 8
FATTR_ATIME, FATTR_MTIME, FATTR_FH = 16, 32, 64
FATTR_ATIME_NOW, FATTR_MTIME_NOW = 128, 256
FOPEN_KEEP_CACHE = 2
#: __FMODE_EXEC in an OPEN's flags: the kernel opening a file to run it.
#: open(2) strips it from the flags a process passes, so none can fake it.
FMODE_EXEC = 0o40
PROBE_NID = 1 << 62
#: FLUSH would only be acknowledged, yet costs a round trip and an inode
#: lock in the kernel on every close: FOPEN_NOFLUSH (7.35) spares both,
#: and an older kernel turns FLUSH off for the connection on ENOSYS.
FOPEN_NOFLUSH = 1 << 5
OPEN_FLAGS = FOPEN_KEEP_CACHE | FOPEN_NOFLUSH
DT_DIR, DT_REG, DT_LNK = 4, 8, 10
MAX_WRITE, MAX_PAGES_N = 1 << 20, 256
OPEN_STRIP = ~(os.O_CREAT | os.O_EXCL | os.O_NOCTTY | os.O_DIRECT)

IN_HDR = struct.Struct("<IIQQIIII")
OUT_HDR = struct.Struct("<IiQ")
ATTR = struct.Struct("<QQQQQQIIIIIIIIII")
ENTRY = struct.Struct("<QQQQII")
ATTR_OUT = struct.Struct("<QII")
OPEN_OUT = struct.Struct("<QII")
GETATTR_IN = struct.Struct("<IIQ")
SETATTR_IN = struct.Struct("<IIQQQQQQIIIIIIII")
II = struct.Struct("<II")
IIII = struct.Struct("<IIII")
Q1 = struct.Struct("<Q")
RENAME2_IN = struct.Struct("<QII")
IO_IN = struct.Struct("<QQIIQII")
FSYNC_IN = struct.Struct("<QII")
FORGET_ONE = struct.Struct("<QQ")
INIT_OUT = struct.Struct("<IIIIHHIIHH32x")
STATFS_OUT = struct.Struct("<QQQQQIIII24x")
DIRENT = struct.Struct("<QQII")

NONFATAL = 0
for _s in ("SIGCHLD", "SIGCONT", "SIGURG", "SIGWINCH", "SIGSTOP", "SIGTSTP",
           "SIGTTIN", "SIGTTOU"):
    NONFATAL |= 1 << (getattr(signal, _s) - 1)


class MountAttr(ctypes.Structure):
    _fields_ = [("set", ctypes.c_uint64), ("clr", ctypes.c_uint64),
                ("prop", ctypes.c_uint64), ("userns", ctypes.c_uint64)]


class Timespec(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("nsec", ctypes.c_long)]


def chk(r, what):
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, "%s: %s" % (what, os.strerror(e)))
    return r


def under(p, root):
    return p == root or p.startswith(root + b"/")


def dirname(p):
    return p.rpartition(b"/")[0] or b"/"


def show(p):
    return p.decode("utf-8", "replace") if isinstance(p, bytes) else str(p)


def log(msg):
    sys.stderr.write("[fusegate] %s\n" % msg)
    sys.stderr.flush()


def fatal_pending(tid):
    """True when the parked caller has a signal pending that will kill it,
    so its call should end now with EINTR instead of waiting for an answer."""
    try:
        with open("/proc/%d/status" % tid) as f:
            txt = f.read()
    except OSError:
        return True
    v = {}
    for line in txt.splitlines():
        k, _, rest = line.partition(":")
        if k in ("SigPnd", "ShdPnd", "SigIgn", "SigCgt"):
            v[k] = int(rest.strip(), 16)
    pend = v.get("SigPnd", 0) | v.get("ShdPnd", 0)
    deadly = pend & ~v.get("SigIgn", 0) & ~v.get("SigCgt", 0) & ~NONFATAL
    return bool(deadly or pend & (1 << (signal.SIGKILL - 1)))


class Park(Exception):
    """parked: the raiser has parked the call already (MTGatekeeper)."""

    def __init__(self, key, parked=False):
        Exception.__init__(self)
        self.key, self.parked = key, parked


class Gatekeeper(object):
    """Asks the shared Broker about each gated operation.  An open question
    parks the FUSE request (Park) instead of blocking the server; the answer
    returns through the Server's pipe, and the replayed request passes the
    keys already approved for it (srv.cur), so allow-once means once."""

    def __init__(self, srv, broker, ask_read, ro=()):
        self.srv, self.broker, self.ask_read = srv, broker, ask_read
        self.ro = list(ro)

    def need_write(self, p):
        # A tree served only to gate reads stays read-only, unasked, as
        # the native view it covers would be.  (Root's files never get
        # here: the kernel refuses writes to an owner the user namespace
        # does not map, with EACCES.)
        if any(under(p, d) for d in self.ro):
            raise OSError(errno.EROFS, "read-only")
        self.need("write", p)

    def need_read(self, p):
        if self.ask_read:
            self.need("read", p)

    def need_exec(self, p, st):
        """The kernel opens p to run it: decided on the very file it will
        run, so no symlink swap or other path trick gets past it.  A file
        written in this session asks: by inode when a gate wrote it, else
        by ctime, which cannot be set back."""
        srv, o = self.srv, self.srv.o
        since = getattr(o, "fresh_since", None)
        fresh = getattr(o, "trap_exec", True) and (
            (st.st_dev, st.st_ino) in srv.inos
            or (since is not None and st.st_ctime >= since))
        self.need("exec", p, fresh)

    def need(self, kind, p, fresh=False):
        srv = self.srv
        key = (kind, p)
        if key in srv.cur:
            return
        if key in srv.pending:
            raise Park(key)
        d = self.broker.policy.decide(kind, p, fresh)
        if d == sb_core.ALLOW:
            return
        info = None
        if d != sb_core.DENY and srv.hdr is not None:
            info = sb_core.proc_info(srv.hdr[6])
            info["op"] = OPNAMES.get(srv.hdr[1], str(srv.hdr[1]))
        r = self.broker.request(kind, p, info, fresh=fresh,
                                cb=lambda ok: srv.answered(key, ok))
        if r is True:
            return
        if r is False:
            raise OSError(errno.EACCES, "denied")
        raise Park(key)


class SimAsker(object):
    """Stands in for the user in the standalone benchmarks (run, demo,
    micro): answers after --ask-delay, per --answer and --say rules."""

    def __init__(self, o):
        self.o, self.broker = o, None

    def submit(self, q):
        p = os.fsencode(q["path"])
        yes, delay = self.o.answer == "yes", self.o.ask_delay
        for prefix, y, d in self.o.say_rules:
            if under(p, prefix):
                yes, delay = y, d
                break
        t = threading.Thread(target=self.reply, args=(q["id"], yes, delay))
        t.daemon = True
        t.start()

    def reply(self, qid, yes, delay):
        time.sleep(delay)                   # the user thinks
        self.broker.answer(qid, sb_core.ALLOW if yes else sb_core.DENY,
                           "cmd", "dir", "sim")

    def cancel(self, qid):
        pass


def sim_broker(o):
    pol = sb_core.Policy(write=o.allow_write, protect_read=o.ask_read,
                         handoff=False, secrets=False)
    for p in o.deny_write:
        pol.add("write", p, True, sb_core.DENY)
    br = sb_core.Broker(pol, SimAsker(o))
    br.asker.broker = br
    return br


class Gate(object):
    """One FUSE connection, a pass-through to the real directory `root`."""

    def __init__(self, srv, fd, root):
        self.srv, self.fd, self.root = srv, fd, root
        self.open = True
        st = os.lstat(root)
        key = (st.st_dev, st.st_ino)
        self.nodes = {1: [root, 1 << 60, key]}
        self.bykey = {key: 1}
        self.next_nid = 2
        self.files, self.dirs, self.fhs = {}, {}, itertools.count(1)
        self.probe_name = None
        self.buf = bytearray(MAX_WRITE + 8192)
        self.mv = memoryview(self.buf)
        ttl = srv.o.ttl
        self.ts, self.tns = int(ttl), int((ttl - int(ttl)) * 1e9)
        self.neg = ENTRY.pack(0, 0, self.ts, 0, self.tns, 0) + bytes(ATTR.size)
        self.ops = {}
        for name in OPNAMES.values():
            fn = getattr(self, "op_" + name.lower(), None)
            if fn is not None:
                self.ops[OP[name]] = fn
        os.set_blocking(fd, False)

    def close(self):
        if self.open:
            self.open = False
            os.close(self.fd)
            for f in self.files.values():
                os.close(f[0])
            self.files.clear()

    # -- transport --------------------------------------------------------
    def pump(self):
        cnt = self.srv.count
        for _ in range(256):
            try:
                n = os.readv(self.fd, [self.buf])
            except BlockingIOError:
                return
            except InterruptedError:
                continue
            except OSError as e:
                if e.errno == errno.ENOENT:
                    continue
                # ENODEV: unmounted; ECONNABORTED: the mount went away
                # while a request was being read (the sandbox exited).
                if e.errno in (errno.ENODEV, errno.ECONNABORTED):
                    self.close()
                    return
                raise
            if n == 0:
                self.close()
                return
            h = IN_HDR.unpack_from(self.buf, 0)
            op = h[1]
            cnt[op] = cnt.get(op, 0) + 1
            self.handle(h, self.mv[40:n])

    def handle(self, h, body):
        fn = self.ops.get(h[1])
        if (self.srv.mntns is not None and h[1] not in NO_CALLER_CHECK
                and not self.srv.insider(h[6])):
            self.srv.outsiders += 1
            if not self.srv.o.quiet:
                log("REFUSE %s by pid %d: not in the sandbox" % (
                    OPNAMES.get(h[1], h[1]), h[6]))
            self.err(h[2], errno.EACCES)
            return
        try:
            if fn is None:
                self.err(h[2], errno.ENOSYS)
            else:
                self.srv.hdr = h
                fn(h, body)
        except Park as p:
            if not p.parked:
                self.srv.park(p.key, self, h, bytes(body))
        except OSError as e:
            self.err(h[2], e.errno or errno.EIO)
        except Exception:
            traceback.print_exc()
            self.err(h[2], errno.EIO)

    def reply(self, unique, *parts):
        n = 16
        for p in parts:
            n += len(p)
        try:
            os.writev(self.fd, (OUT_HDR.pack(n, 0, unique),) + parts)
        except OSError:
            self.srv.lost += 1      # caller gone (ENOENT) or unmounted

    def err(self, unique, code):
        try:
            os.write(self.fd, OUT_HDR.pack(16, -code, unique))
        except OSError:
            self.srv.lost += 1

    def out(self):
        """The fd the call being served was read from, which its reply
        must go to (each fd keeps its own list of calls in flight)."""
        return self.fd

    def err_fd(self, fd, unique, code):
        try:
            os.write(fd, OUT_HDR.pack(16, -code, unique))
        except OSError:
            self.srv.lose()

    def replay(self, fd, h, body):
        """Serve a parked call again, its reply going to fd."""
        self.handle(h, body)

    # -- nodes ------------------------------------------------------------
    def path(self, nid):
        n = self.nodes.get(nid)
        if n is None:
            raise OSError(errno.ESTALE, "stale node")
        return n[0]

    def remember(self, p, st):
        key = (st.st_dev, st.st_ino)
        nid = self.bykey.get(key)
        if nid is None or nid not in self.nodes:
            nid = self.next_nid
            self.next_nid += 1
            self.nodes[nid] = [p, 0, key]
            self.bykey[key] = nid
        n = self.nodes[nid]
        n[0] = p
        n[1] += 1
        return nid

    def forget(self, nid, k):
        n = self.nodes.get(nid)
        if n is None or nid == 1:
            return
        n[1] -= k
        if n[1] <= 0:
            del self.nodes[nid]
            if self.bykey.get(n[2]) == nid:
                del self.bykey[n[2]]

    def drop_key(self, st, p):
        """A removed name must not hand its nodeid to a later inode that
        reuses the number."""
        if st is None or (st.st_nlink > 1 and not stat.S_ISDIR(st.st_mode)):
            return
        key = (st.st_dev, st.st_ino)
        nid = self.bykey.get(key)
        if nid is not None and self.nodes.get(nid, [None])[0] == p:
            del self.bykey[key]

    def moved(self, a, b, exchange):
        pa, pb = a + b"/", b + b"/"
        for n in self.nodes.values():
            q = n[0]
            if q == a or q.startswith(pa):
                n[0] = b + q[len(a):]
            elif exchange and (q == b or q.startswith(pb)):
                n[0] = a + q[len(b):]

    def attr(self, st):
        a, m, c = st.st_atime_ns, st.st_mtime_ns, st.st_ctime_ns
        return ATTR.pack(st.st_ino, st.st_size, st.st_blocks, (a // NS) & M64,
                         (m // NS) & M64, (c // NS) & M64, a % NS, m % NS,
                         c % NS, st.st_mode, st.st_nlink, st.st_uid,
                         st.st_gid, st.st_rdev & 0xffffffff, st.st_blksize, 0)

    def entry(self, p, st):
        nid = self.remember(p, st)
        return ENTRY.pack(nid, 0, self.ts, self.ts, self.tns,
                          self.tns) + self.attr(st)

    def add_file(self, fd, wr):
        fh = next(self.fhs)
        self.files[fh] = (fd, wr)
        return fh

    def fd_of(self, fh):
        f = self.files.get(fh)
        if f is None:
            raise OSError(errno.EBADF, "bad fh")
        return f[0]

    # -- operations -------------------------------------------------------
    def op_init(self, h, b):
        major, minor, ra, kflags = IIII.unpack_from(b, 0)
        if major != 7:
            return self.err(h[2], errno.EPROTO)
        want = (ASYNC_READ | ATOMIC_O_TRUNC | BIG_WRITES | AUTO_INVAL_DATA |
                PARALLEL_DIROPS | MAX_PAGES | CACHE_SYMLINKS)
        if self.srv.o.wb:
            want |= WRITEBACK_CACHE
        self.reply(h[2], INIT_OUT.pack(7, min(minor, 31), ra, want & kflags,
                                       64, 48, MAX_WRITE, 1, MAX_PAGES_N, 0))

    def op_destroy(self, h, b):
        self.reply(h[2])

    def probe_attr(self):
        return ATTR.pack(PROBE_NID, 0, 0, 0, 0, 0, 0, 0, 0,
                         stat.S_IFREG | 0o555, 1, os.getuid(), os.getgid(),
                         0, 4096, 0)

    def op_lookup(self, h, b):
        name = bytes(b[:len(b) - 1])
        if h[3] == 1 and self.probe_name is not None and name == self.probe_name:
            return self.reply(h[2], ENTRY.pack(PROBE_NID, 0, 0, 1, 0, 0) +
                              self.probe_attr())
        p = self.path(h[3]) + b"/" + name
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            return self.reply(h[2], self.neg)
        self.reply(h[2], self.entry(p, st))

    def op_forget(self, h, b):
        self.forget(h[3], Q1.unpack_from(b, 0)[0])

    def op_batch_forget(self, h, b):
        count = II.unpack_from(b, 0)[0]
        for i in range(count):
            nid, k = FORGET_ONE.unpack_from(b, 8 + 16 * i)
            self.forget(nid, k)

    def op_getattr(self, h, b):
        if h[3] == PROBE_NID:
            return self.reply(h[2], ATTR_OUT.pack(0, 0, 0) + self.probe_attr())
        fl, _, fh = GETATTR_IN.unpack_from(b, 0)
        f = self.files.get(fh) if fl & 1 else None
        st = os.fstat(f[0]) if f else os.lstat(self.path(h[3]))
        self.reply(h[2], ATTR_OUT.pack(self.ts, self.tns, 0) + self.attr(st))

    def op_setattr(self, h, b):
        (valid, _, fh, size, _, atime, mtime, _, ansec, mnsec, _, mode, _,
         uid, gid, _) = SETATTR_IN.unpack_from(b, 0)
        p = self.path(h[3])
        f = self.files.get(fh) if valid & FATTR_FH else None
        if not (f and f[1]):
            self.srv.policy.need_write(p)
        fd = f[0] if f else None
        if valid & FATTR_MODE:
            if fd is not None:
                os.fchmod(fd, stat.S_IMODE(mode))
            else:
                os.chmod(p, stat.S_IMODE(mode))
        if valid & (FATTR_UID | FATTR_GID):
            os.lchown(p, uid if valid & FATTR_UID else -1,
                      gid if valid & FATTR_GID else -1)
        if valid & FATTR_SIZE:
            if fd is not None:
                os.ftruncate(fd, size)
            else:
                os.truncate(p, size)
        if valid & (FATTR_ATIME | FATTR_MTIME):
            ts = (Timespec * 2)()
            for i, (bit, now, sec, nsec) in enumerate((
                    (FATTR_ATIME, FATTR_ATIME_NOW, atime, ansec),
                    (FATTR_MTIME, FATTR_MTIME_NOW, mtime, mnsec))):
                if not valid & bit:
                    ts[i].sec, ts[i].nsec = 0, UTIME_OMIT
                elif valid & now:
                    ts[i].sec, ts[i].nsec = 0, UTIME_NOW
                else:
                    ts[i].sec, ts[i].nsec = sec, nsec
            if fd is not None:
                chk(libc.futimens(fd, ts), "futimens")
            else:
                chk(libc.utimensat(AT_FDCWD, p, ts, AT_SYMLINK_NOFOLLOW),
                    "utimensat")
        st = os.fstat(fd) if fd is not None else os.lstat(p)
        self.reply(h[2], ATTR_OUT.pack(self.ts, self.tns, 0) + self.attr(st))

    def op_readlink(self, h, b):
        self.reply(h[2], os.readlink(self.path(h[3])))

    def op_access(self, h, b):
        if h[3] == PROBE_NID:
            if II.unpack_from(b, 0)[0] & os.W_OK:
                raise OSError(errno.EACCES, "access")
            return self.reply(h[2])
        if not os.access(self.path(h[3]), II.unpack_from(b, 0)[0] & 7):
            raise OSError(errno.EACCES, "access")
        self.reply(h[2])

    def op_symlink(self, h, b):
        name, target = bytes(b).split(b"\0")[:2]
        d = self.path(h[3])
        p = d + b"/" + name
        self.srv.policy.need_write(p)
        os.symlink(target, p)
        self.reply(h[2], self.entry(p, os.lstat(p)))

    def op_mknod(self, h, b):
        mode, rdev = IIII.unpack_from(b, 0)[:2]
        d = self.path(h[3])
        p = d + b"/" + bytes(b[16:len(b) - 1])
        self.srv.policy.need_write(p)
        os.mknod(p, mode, rdev)
        self.reply(h[2], self.entry(p, os.lstat(p)))

    def op_mkdir(self, h, b):
        mode = II.unpack_from(b, 0)[0]
        d = self.path(h[3])
        p = d + b"/" + bytes(b[8:len(b) - 1])
        self.srv.policy.need_write(p)
        os.mkdir(p, mode & 0o7777)
        self.reply(h[2], self.entry(p, os.lstat(p)))

    def _remove(self, h, b, fn):
        d = self.path(h[3])
        p = d + b"/" + bytes(b[:len(b) - 1])
        self.srv.policy.need_write(p)
        try:
            st = os.lstat(p)
        except OSError:
            st = None
        fn(p)
        self.drop_key(st, p)
        self.reply(h[2])

    def op_unlink(self, h, b):
        self._remove(h, b, os.unlink)

    def op_rmdir(self, h, b):
        self._remove(h, b, os.rmdir)

    def op_rename(self, h, b):
        self._rename(h, Q1.unpack_from(b, 0)[0], 0, bytes(b[8:]))

    def op_rename2(self, h, b):
        newdir, flags, _ = RENAME2_IN.unpack_from(b, 0)
        self._rename(h, newdir, flags, bytes(b[16:]))

    def _rename(self, h, newdir, flags, raw):
        old, new = raw.split(b"\0")[:2]
        od, nd = self.path(h[3]), self.path(newdir)
        op, np = od + b"/" + old, nd + b"/" + new
        self.srv.policy.need_write(op)
        self.srv.policy.need_write(np)
        try:
            tst = os.lstat(np)
        except OSError:
            tst = None
        if flags:
            chk(libc.syscall(L(NR_RENAMEAT2), L(AT_FDCWD), op, L(AT_FDCWD),
                             np, L(flags)), "renameat2")
        else:
            os.rename(op, np)
        exchange = bool(flags & RENAME_EXCHANGE)
        if not exchange:
            self.drop_key(tst, np)
        self.moved(op, np, exchange)
        self.reply(h[2])

    def op_link(self, h, b):
        old = self.path(Q1.unpack_from(b, 0)[0])
        d = self.path(h[3])
        p = d + b"/" + bytes(b[8:len(b) - 1])
        self.srv.policy.need_write(p)
        os.link(old, p, follow_symlinks=False)
        self.reply(h[2], self.entry(p, os.lstat(p)))

    def op_open(self, h, b):
        flags = II.unpack_from(b, 0)[0]
        if self.srv.no_fmode_exec:
            flags &= ~FMODE_EXEC
        if h[3] == PROBE_NID:
            self.srv.record_exec_probe(bool(flags & FMODE_EXEC))
            raise OSError(errno.EACCES, "probe")
        p = self.path(h[3])
        pol = self.srv.policy
        wr = (flags & 3) != os.O_RDONLY or flags & os.O_TRUNC
        if wr:
            pol.need_write(p)
        else:
            pol.need_read(p)
        fd = os.open(p, (flags & OPEN_STRIP) | os.O_CLOEXEC)
        try:
            ex = bool(flags & FMODE_EXEC) and not self.srv.exec_fallback
            st = os.fstat(fd) if wr or ex else None
            if ex:
                pol.need_exec(p, st)
        except BaseException:
            os.close(fd)
            raise
        if wr:
            self.srv.wrote(st)
        self.reply(h[2], OPEN_OUT.pack(self.add_file(fd, wr),
                                       OPEN_FLAGS, 0))

    def op_create(self, h, b):
        flags, mode = IIII.unpack_from(b, 0)[:2]
        d = self.path(h[3])
        p = d + b"/" + bytes(b[16:len(b) - 1])
        self.srv.policy.need_write(p)
        fd = os.open(p, (flags & ~(os.O_NOCTTY | os.O_DIRECT)) | os.O_CREAT |
                     os.O_CLOEXEC, mode & 0o7777)
        st = os.fstat(fd)
        self.srv.wrote(st)
        self.reply(h[2], self.entry(p, st) + OPEN_OUT.pack(
            self.add_file(fd, True), OPEN_FLAGS, 0))

    def op_read(self, h, b):
        fh, off, size = IO_IN.unpack_from(b, 0)[:3]
        self.reply(h[2], os.pread(self.fd_of(fh), size, off))

    def op_write(self, h, b):
        fh, off, size = IO_IN.unpack_from(b, 0)[:3]
        n = os.pwrite(self.fd_of(fh), b[40:40 + size], off)
        self.reply(h[2], II.pack(n, 0))

    def op_statfs(self, h, b):
        s = os.statvfs(self.root)
        self.reply(h[2], STATFS_OUT.pack(s.f_blocks, s.f_bfree, s.f_bavail,
                                         s.f_files, s.f_ffree, s.f_bsize,
                                         s.f_namemax, s.f_frsize, 0))

    def op_release(self, h, b):
        f = self.files.pop(Q1.unpack_from(b, 0)[0], None)
        if f is not None:
            os.close(f[0])
        self.reply(h[2])

    def op_fsync(self, h, b):
        fh, fl, _ = FSYNC_IN.unpack_from(b, 0)
        (os.fdatasync if fl & 1 else os.fsync)(self.fd_of(fh))
        self.reply(h[2])

    def op_opendir(self, h, b):
        p = self.path(h[3])
        if self.srv.policy.ask_read:
            self.srv.policy.need_read(p)
        ents = [(b".", os.lstat(p).st_ino, DT_DIR),
                (b"..", os.lstat(p + b"/..").st_ino, DT_DIR)]
        with os.scandir(p) as it:
            for e in it:
                if e.is_dir(follow_symlinks=False):
                    t = DT_DIR
                elif e.is_symlink():
                    t = DT_LNK
                elif e.is_file(follow_symlinks=False):
                    t = DT_REG
                else:
                    t = 0
                ents.append((e.name, e.inode(), t))
        fh = next(self.fhs)
        self.dirs[fh] = ents
        self.reply(h[2], OPEN_OUT.pack(fh, 0, 0))

    def op_readdir(self, h, b):
        fh, off, size = IO_IN.unpack_from(b, 0)[:3]
        ents = self.dirs.get(fh)
        if ents is None:
            raise OSError(errno.EBADF, "bad dir fh")
        out, used, i = [], 0, off
        while i < len(ents):
            name, ino, t = ents[i]
            rl = (24 + len(name) + 7) & ~7
            if used + rl > size:
                break
            out.append(DIRENT.pack(ino, i + 1, len(name), t) + name +
                       bytes(rl - 24 - len(name)))
            used += rl
            i += 1
        self.reply(h[2], b"".join(out))

    def op_releasedir(self, h, b):
        self.dirs.pop(Q1.unpack_from(b, 0)[0], None)
        self.reply(h[2])

    def op_fsyncdir(self, h, b):
        self.reply(h[2])

    def op_interrupt(self, h, b):
        self.srv.interrupt(self, Q1.unpack_from(b, 0)[0])


class ExecGate(Gate):
    """The programs a rule keeps from running unasked (Policy.exec_only),
    served execute-only and bind-mounted over their own paths.  The
    kernel's open to run one carries FMODE_EXEC and is decided here, on
    the very file; any other open is refused, so the program can neither
    be copied out nor run by a loader that reads it (ld.so /usr/bin/ssh).
    A process allowed to run one may open it once more within GRANT_S:
    an interpreter reading the script it was started for."""

    OPS = ("INIT", "DESTROY", "LOOKUP", "FORGET", "BATCH_FORGET",
           "GETATTR", "OPEN", "READ", "RELEASE", "FLUSH", "INTERRUPT")
    GRANT_S = 5.0

    def __init__(self, srv, fd, files):
        super(ExecGate, self).__init__(srv, fd, b"/")
        self.byname = dict((b"%d" % i, p) for i, p in enumerate(files))
        keep = set(OP[n] for n in self.OPS if n in OP)
        self.ops = dict((k, v) for k, v in self.ops.items() if k in keep)
        self.grants = {}
        self.glock = threading.Lock()   # a reader and a replay (MTServer)

    def op_lookup(self, h, b):
        p = self.byname.get(bytes(b[:len(b) - 1])) if h[3] == 1 else None
        if p is None:
            return self.err(h[2], errno.ENOENT)
        self.reply(h[2], self.entry(p, os.stat(p)))

    def op_open(self, h, b):
        flags = II.unpack_from(b, 0)[0]
        if self.srv.no_fmode_exec:
            flags &= ~FMODE_EXEC
        p = self.path(h[3])
        if h[3] == 1 or (flags & 3) != os.O_RDONLY or flags & os.O_TRUNC:
            raise OSError(errno.EACCES, "execute-only")
        if self.srv.exec_fallback:
            self.srv.policy.need_read(p)
        else:
            pid, now = h[6], time.time()
            if flags & FMODE_EXEC:
                self.srv.policy.need("exec", p)
                with self.glock:
                    if len(self.grants) > 1024:
                        self.grants = dict((k, g)
                                           for k, g in self.grants.items()
                                           if g[1] > now)
                    self.grants[pid] = (h[3], now + self.GRANT_S)
            else:
                with self.glock:
                    g = self.grants.pop(pid, None)
                if g is None or g[0] != h[3] or g[1] < now:
                    raise OSError(errno.EACCES, "execute-only")
        fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
        self.reply(h[2], OPEN_OUT.pack(self.add_file(fd, False),
                                       OPEN_FLAGS, 0))


class Server(object):
    """Serves every gate from one thread; a parked call costs nothing until
    its answer arrives through a pipe from the (simulated) user thread."""
    #: sb_bwrap.MountNs when the gates were mounted from the host.
    mntns = None
    outsiders = 0

    #: Whether loop() polls the gates' fds (not when readers serve them).
    poll_gates = True

    def insider(self, pid):
        """Whether pid runs in the sandbox's mount namespace.  A gate
        mounted from the host without allow_other admits any process of
        this user (one could reach it under /proc/PID/root); in R1's own
        view, allow_other in the sandbox's user namespace admits only its
        members.  The caller waits in this request, so its pid cannot be
        reused meanwhile."""
        want = self.mntns.get()
        if want is None or pid <= 0:
            return False
        try:
            st = os.stat("/proc/%d/ns/mnt" % pid)
        except OSError:
            return False
        return (st.st_dev, st.st_ino) == want

    #: The classes of the policy and of a gate (MTServer: several readers).
    gate_cls = Gate
    exec_cls = ExecGate
    keeper_cls = Gatekeeper

    def __init__(self, o, pid, fds, ctl, broker, inos=None):
        self.o, self.pid, self.ctl = o, pid, ctl
        self.policy = self.keeper_cls(self, broker, bool(o.ask_read),
                                      getattr(o, "ro_fuse", ()))
        self.cur, self.hdr, self.parked_at = frozenset(), None, {}
        self.inos = set() if inos is None else inos
        self.count, self.lost, self.eintr = {}, 0, 0
        self.pending, self.questions, self.answers = {}, [], []
        self.intr = []
        #: Guards pending, parked_at, questions, intr and eintr when
        #: several readers serve the gates.
        self.plock = threading.Lock()
        self.ans_r, self.ans_w = os.pipe()
        self.status = self.t_end = self.t_ready = None
        self.fmode_exec = None
        self.exec_fallback = False
        self.no_fmode_exec = bool(os.environ.get("LVSB_NO_FMODE_EXEC"))
        self.gates = [self.gate_cls(self, fd, root)
                      for fd, root in zip(fds, o.fuse)]
        if self.gates and getattr(o, "exec_probe", None):
            self.gates[0].probe_name = o.exec_probe
        files = getattr(o, "exec_files", None)
        if files and len(fds) > len(o.fuse):
            self.gates.append(self.exec_cls(self, fds[len(o.fuse)], files))

    def lose(self):
        self.lost += 1

    def record_exec_probe(self, has_flag):
        self.fmode_exec = has_flag
        self.end_probe()

    def end_probe(self):
        if self.gates:
            self.gates[0].probe_name = None

    def wrote(self, st):
        """Exec provenance: the gate saw this inode written."""
        self.inos.add((st.st_dev, st.st_ino))

    def park(self, key, gate, h, body):
        rec = (gate, h, body, self.cur, gate.out())
        waiters = self.pending.get(key)
        if waiters is not None:
            waiters.append(rec)
            return
        self.pending[key] = [rec]
        self.parked_at[key] = time.time()
        what = key[0]
        self.questions.append({"ask": what + " " + show(key[1]),
                               "op": OPNAMES.get(h[1], str(h[1])),
                               "pid": h[6]})
        if not self.o.quiet:
            log("ASK    %s %s  (%s by pid %d)" % (
                what, show(key[1]), OPNAMES.get(h[1], h[1]), h[6]))

    def answered(self, key, yes):
        """Broker callback, from any thread: hand over to the loop."""
        self.answers.append((key, yes))
        os.write(self.ans_w, b"x")

    def on_answers(self):
        os.read(self.ans_r, 4096)
        while self.answers:
            key, yes = self.answers.pop(0)
            with self.plock:
                waiters = self.pending.pop(key, [])
                delay = time.time() - self.parked_at.pop(key, time.time())
                for rec in waiters:
                    self.intr = [x for x in self.intr if not (
                        x[0] is rec[0] and x[1] == rec[1][2])]
            if not self.o.quiet:
                log("ANSWER %s %s -> %s after %.2f s; %d parked call(s) %s" % (
                    key[0],
                    show(key[1]), "yes" if yes else "no", delay,
                    len(waiters), "continue" if yes else "get EACCES"))
            for gate, h, body, ok, fd in waiters:
                if not gate.open:
                    continue
                if yes:
                    self.cur = ok | frozenset([key])
                    try:
                        gate.replay(fd, h, memoryview(body))
                    finally:
                        self.cur = frozenset()
                else:
                    gate.err_fd(fd, h[2], errno.EACCES)

    def interrupt(self, gate, unique):
        with self.plock:
            if not self.intr_parked(gate, unique):
                self.early_intr(gate, unique)

    def intr_parked(self, gate, unique):
        """With plock held: whether the interrupted call is parked; if so
        it is watched (check_intr)."""
        for key, waiters in self.pending.items():
            for rec in waiters:
                if rec[0] is gate and rec[1][2] == unique:
                    self.intr.append((gate, unique, rec[1][6], key, rec[4]))
                    self.check_intr()
                    return True
        return False

    def early_intr(self, gate, unique):
        """One reader reads a call before its interrupt, so a call parked
        nowhere has been answered: nothing to do."""

    def check_intr(self):
        """A signal reached a parked caller.  A fatal one ends the call with
        EINTR so the process can die; a handled one keeps it parked (the
        handler runs once the call returns), like a slow disk would."""
        keep = []
        for x in self.intr:
            gate, unique, tid, key, fd = x
            if fatal_pending(tid):
                waiters = self.pending.get(key, [])
                waiters[:] = [r for r in waiters
                              if not (r[0] is gate and r[1][2] == unique)]
                gate.err_fd(fd, unique, errno.EINTR)
                self.eintr += 1
                if not self.o.quiet:
                    log("EINTR  pid %d: fatal signal while parked; "
                        "question stays open" % tid)
            else:
                keep.append(x)
        self.intr = keep

    def reap(self):
        if self.status is None and self.pid is not None:
            pid, st = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status, self.t_end = st, time.time()

    def live(self):
        return [g for g in self.gates if g.open]

    def loop(self, sig_r):
        deadline = None
        while True:
            live = self.live()
            if self.status is not None:
                if not live:
                    break
                if deadline is None:
                    deadline = time.time() + LINGER
                elif time.time() > deadline:
                    log("%d gate(s) still in use %d s after the command "
                        "exited; closing them" % (len(live), LINGER))
                    for g in live:
                        g.close()
                    break
            rl = [g.fd for g in live if self.poll_gates]
            rl += [self.ans_r, sig_r]
            if self.ctl is not None:
                rl.append(self.ctl.fileno())
            tmo = 0.25 if (self.intr or self.status is not None) else None
            # poll, as select refuses fds past 1023, where the gates may
            # be once the fd limit is raised (sb_seccomp.raise_nofile).
            pl = select.poll()
            for fd in rl:
                pl.register(fd, select.POLLIN)
            r = [fd for fd, _ in pl.poll(None if tmo is None else tmo * 1e3)]
            if sig_r in r:
                try:
                    while os.read(sig_r, 512):
                        pass
                except BlockingIOError:
                    pass
                self.reap()
            for g in live:
                if g.fd in r:
                    g.pump()
            if self.ans_r in r:
                self.on_answers()
            if self.ctl is not None and self.ctl.fileno() in r:
                msg = self.ctl.recv(64)
                if b"R" in msg and self.t_ready is None:
                    self.t_ready = time.time()
                if not msg:
                    self.ctl.close()
                    self.ctl = None
            if self.intr:
                with self.plock:
                    self.check_intr()
            if self.status is None:
                self.reap()


# -- several readers per gate (--fuse-threads) ----------------------------
class ReaderState(threading.local):
    """Per thread: the fd the call being served came from, the keys
    approved for a replayed call, and the call's header, body and gate."""
    fd = -1
    cur = frozenset()
    hdr = None
    gate = None
    body = b""


class MTGatekeeper(Gatekeeper):
    """need() for several readers.  The check for an open question, the
    question and the park are one step under plock, so an answer (on the
    control thread) cannot come in between and leave the call parked for
    good.  The policy is consulted first, outside the lock: an allowed
    call takes no lock, even with a question open for it."""

    def need(self, kind, p, fresh=False):
        srv = self.srv
        tl = srv.tl
        key = (kind, p)
        if key in tl.cur:
            return
        d = self.broker.policy.decide(kind, p, fresh)
        if d == sb_core.ALLOW:
            return
        with srv.plock:
            if key not in srv.pending:
                info = None
                if d != sb_core.DENY:
                    h = tl.hdr
                    info = sb_core.proc_info(h[6])
                    info["op"] = OPNAMES.get(h[1], str(h[1]))
                r = self.broker.request(kind, p, info, fresh=fresh,
                                        cb=lambda ok: srv.answered(key, ok))
                if r is True:
                    return
                if r is False:
                    raise OSError(errno.EACCES, "denied")
            srv.park(key, tl.gate, tl.hdr, bytes(tl.body))
        raise Park(key, True)


class Reader(object):
    """One reader thread of an MTGate, and the fd it reads."""

    def __init__(self, fd):
        self.fd, self.done, self.th = fd, False, None
        self.lock = threading.Lock()


class MTGate(Gate):
    """A gate served by o.fuse_threads readers, each blocked in read() on
    its own clone of the connection's fd (the kernel wakes one reader per
    call); the node tables take a lock.  A reply goes to the fd its call
    came from."""

    def __init__(self, srv, fd, root):
        Gate.__init__(self, srv, fd, root)
        os.set_blocking(fd, True)
        self.tl = srv.tl
        self.lock = threading.Lock()
        self.stop = self.exited = False
        self.readers = []
        self.spare = []         # clones the child made (build_view)

    def reply(self, unique, *parts):
        n = 16
        for p in parts:
            n += len(p)
        try:
            os.writev(self.tl.fd, (OUT_HDR.pack(n, 0, unique),) + parts)
        except OSError:
            self.srv.lose()

    def err(self, unique, code):
        self.err_fd(self.tl.fd, unique, code)

    def out(self):
        return self.tl.fd

    def replay(self, fd, h, body):
        self.tl.fd = fd
        self.handle(h, body)

    def handle(self, h, body):
        tl = self.tl
        tl.gate, tl.body = self, body
        Gate.handle(self, h, body)

    def remember(self, p, st):
        with self.lock:
            return Gate.remember(self, p, st)

    def forget(self, nid, k):
        with self.lock:
            Gate.forget(self, nid, k)

    def drop_key(self, st, p):
        with self.lock:
            Gate.drop_key(self, st, p)

    def moved(self, a, b, exchange):
        with self.lock:
            Gate.moved(self, a, b, exchange)

    def clone(self):
        """Another fd on this connection: one the child cloned, else a
        clone made here (works only in the opener's user namespace, as
        under bwrap); failing that, readers share the gate's own."""
        if self.spare:
            return self.spare.pop()
        try:
            fd = os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC)
        except OSError as e:
            why = e
        else:
            try:
                fcntl.ioctl(fd, FUSE_DEV_IOC_CLONE, struct.pack("I", self.fd))
                return fd
            except OSError as e:
                os.close(fd)
                why = e
        if not self.srv.o.quiet:
            log("%s: no clone of /dev/fuse (%s); readers share its fd" % (
                show(self.root), why))
        return self.fd

    def start(self, n):
        for k in range(n):
            r = Reader(self.clone() if k else self.fd)
            r.th = threading.Thread(target=self.serve, args=(r,))
            r.th.daemon = True
            try:
                r.th.start()
            except RuntimeError as e:
                log("%s: cannot start reader %d: %s" % (
                    show(self.root), k + 1, e))
                if r.fd != self.fd:
                    os.close(r.fd)
                continue
            self.readers.append(r)
        if not self.readers:
            self.exited = True

    def serve(self, r):
        """A reader: one call at a time from r.fd, until the mount goes away
        (ENODEV) or close() stops it.  read() goes through ctypes, as
        os.read retries on EINTR and would not let WAKE_SIG stop it."""
        tl = self.tl
        tl.fd = fd = r.fd
        cnt = {}
        buf = bytearray(MAX_WRITE + 8192)
        mv = memoryview(buf)
        cbuf = (ctypes.c_char * len(buf)).from_buffer(buf)
        addr, size = ctypes.addressof(cbuf), len(buf)
        try:
            while not self.stop:
                n = raw_read(fd, addr, size)
                if n < 0:
                    e = ctypes.get_errno()
                    if e in (errno.EINTR, errno.ENOENT, errno.EAGAIN):
                        continue
                    if e not in (errno.ENODEV, errno.ECONNABORTED):
                        log("%s: read: %s" % (show(self.root),
                                              os.strerror(e)))
                    break
                if n == 0:
                    break
                if n < 40:
                    continue
                h = IN_HDR.unpack_from(buf, 0)
                op = h[1]
                cnt[op] = cnt.get(op, 0) + 1
                self.handle(h, mv[40:n])
        except Exception:
            traceback.print_exc()
        finally:
            with r.lock:
                r.done = True
            srv = self.srv
            with srv.plock:
                for op, k in cnt.items():
                    srv.count[op] = srv.count.get(op, 0) + k
            self.exited = True
            try:
                os.write(srv.ans_w, b"x")
            except OSError:
                pass

    def close(self):
        """Stops the readers, then closes the gate.  A reader blocks in
        read() until a call or the unmount, so a signal wakes it, sent again
        until it is out (one that came just before the read is lost)."""
        self.stop = True
        for r in self.readers:
            while r.th.is_alive():
                with r.lock:
                    if not r.done:
                        signal.pthread_kill(r.th.ident, WAKE_SIG)
                r.th.join(0.01)
        for r in self.readers:
            if r.fd != self.fd:
                os.close(r.fd)
        self.readers = []
        for fd in self.spare:
            os.close(fd)
        self.spare = []
        Gate.close(self)


class MTExecGate(ExecGate, MTGate):
    """The execute-only gate under MTServer.  One reader serves it: it
    sees only the opens of a few programs."""


class MTServer(Server):
    """Serves each gate with o.fuse_threads readers (MTGate); this thread
    keeps the rest: answers and their replays, interrupted waits and the
    end.  Needs a handler for WAKE_SIG (run() installs one)."""
    gate_cls = MTGate
    exec_cls = MTExecGate
    keeper_cls = MTGatekeeper
    poll_gates = False
    cur = property(lambda s: s.tl.cur, lambda s, v: setattr(s.tl, "cur", v))
    hdr = property(lambda s: s.tl.hdr, lambda s, v: setattr(s.tl, "hdr", v))
    EARLY_MAX, EARLY_S = 64, 5.0

    def __init__(self, *a, **kw):
        self.tl = ReaderState()
        self.early = []
        self.slock = threading.Lock()
        Server.__init__(self, *a, **kw)

    def lose(self):
        with self.slock:
            self.lost += 1

    def park(self, key, gate, h, body):
        """With plock held (MTGatekeeper.need)."""
        Server.park(self, key, gate, h, body)
        for i, x in enumerate(self.early):
            if x[0] is gate and x[1] == h[2]:
                del self.early[i]
                self.intr_parked(gate, h[2])
                break

    def early_intr(self, gate, unique):
        """The call may be about to park on another reader, whose park()
        looks here."""
        now = time.time()
        keep = [x for x in self.early if now - x[2] < self.EARLY_S]
        self.early = keep[-(self.EARLY_MAX - 1):] + [(gate, unique, now)]

    def live(self):
        """A gate whose reader ended (the mount is gone, or reading failed)
        is closed."""
        live = []
        for g in self.gates:
            if g.open and g.exited:
                g.close()
            elif g.open:
                live.append(g)
        return live

    def loop(self, sig_r):
        n = max(1, int(getattr(self.o, "fuse_threads", 1)))
        for g in self.gates:
            g.start(1 if isinstance(g, ExecGate) else n)
        try:
            Server.loop(self, sig_r)
        finally:
            for g in self.gates:
                if g.open:
                    g.close()


def on_wake(sig, frame):
    """WAKE_SIG only interrupts a reader's read()."""


# -- the view (built by the child) ----------------------------------------
def setattr_(path, s, c, rec):
    a = MountAttr(s, c, 0, 0)
    chk(libc.syscall(L(NR_MOUNT_SETATTR), L(AT_FDCWD), path,
                     L(AT_RECURSIVE if rec else 0), ctypes.byref(a),
                     L(ctypes.sizeof(a))), "mount_setattr " + show(path))


def read_only_view():
    """Make every mount in the view read-only.  mount_setattr (5.12+) does
    it in one call; a kernel without it (RHEL 8's 4.18, Debian 11's 5.10)
    gets one bind remount per mount instead.  Returns how many mounts were
    remounted, 0 when mount_setattr did it.  LVSB_VIEW_REMOUNT=1 takes the
    fallback on any kernel, so tests can hold both to the same view."""
    if not os.environ.get("LVSB_VIEW_REMOUNT"):
        try:
            setattr_(b"/", MOUNT_ATTR_RDONLY, 0, True)
            return 0
        except OSError as e:
            if e.errno != errno.ENOSYS:
                raise
    return remount_read_only()


def remount_read_only():
    """Remount each mount read-only, keeping the flags it has (KEEP_FLAGS;
    the kernel keeps atime itself when a remount names none).  A mount no
    path reaches -- hidden under a later mount, or below a directory this
    user cannot enter -- is left alone, as the command cannot reach it
    either; any other mount that stays writable stops the sandbox."""
    with open("/proc/self/mountinfo", "rb") as f:
        lines = f.read().splitlines()
    n = 0
    for line in lines:
        fields = line.split(b" ")
        opts = fields[5].split(b",")
        if b"ro" in opts:
            continue
        path = unescape(fields[4])
        try:
            fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as e:
            if e.errno in (errno.ENOENT, errno.EACCES, errno.ENOTDIR):
                continue
            raise
        try:
            if mount_id(fd) not in (None, int(fields[0])):
                continue        # hidden: the path reaches another mount
            flags = MS_REMOUNT | MS_BIND | MS_RDONLY
            for opt in opts:
                flags |= KEEP_FLAGS.get(opt, 0)
            chk(libc.mount(None, b"/proc/self/fd/%d" % fd, None, L(flags),
                           None), "remount read-only " + show(path))
            n += 1
        finally:
            os.close(fd)
    return n


def mount_id(fd):
    """The id of the mount fd is on (fdinfo shows it since 3.15)."""
    try:
        with open("/proc/self/fdinfo/%d" % fd, "rb") as f:
            for line in f:
                if line.startswith(b"mnt_id:"):
                    return int(line.split()[1])
    except (IOError, OSError, ValueError):
        pass
    return None


def unescape(p):
    """A mountinfo path: space, tab, newline and backslash come octal."""
    return re.sub(br"\\([0-7]{3})",
                  lambda m: bytes([int(m.group(1), 8)]), p)


def _parse_ssh_includes(data):
    """Extract Include path patterns from an OpenSSH config file."""
    pats = []
    for raw_line in data.decode("utf-8", "replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SSH_INCLUDE_RE.match(line)
        if not m:
            continue
        rhs = m.group(1).strip()
        try:
            words = shlex.split(rhs, comments=False)
        except ValueError:
            words = rhs.split()
        pats.extend(words)
    return pats


def ssh_config_files(uid, skip_trees=()):
    """System OpenSSH client config files whose owner is not ``uid``.

    In an unprivileged user namespace with a single-UID map, root-owned files
    appear as overflowuid (65534), so OpenSSH rejects included config files
    such as /etc/ssh/ssh_config.d/*.conf and
    /etc/crypto-policies/back-ends/openssh.config with 'Bad owner or
    permissions'.  Returns ``[(real_path_bytes, content_bytes), ...]`` for
    every readable regular system config file reached from
    /etc/ssh/ssh_config (and /etc/ssh/ssh_config.d) that needs a user-owned
    read-only shadow copy.
    """
    skip = list(skip_trees) + [b"/tmp", b"/var/tmp", b"/proc", b"/sys",
                               b"/dev", sb_core.HOME]
    seen = set()
    out = []
    total = [0]

    def visit(path_str, depth):
        if depth > _SSH_MAX_DEPTH or len(out) >= _SSH_MAX_FILES:
            return
        try:
            real = os.path.realpath(path_str)
            real_b = os.fsencode(real)
        except OSError:
            return
        if real_b in seen:
            return
        seen.add(real_b)
        if any(under(real_b, t) for t in skip):
            return
        try:
            st = os.stat(real_b)
            if not stat.S_ISREG(st.st_mode) or st.st_size > _SSH_MAX_FILE_BYTES:
                return
            with open(real_b, "rb") as f:
                data = f.read(_SSH_MAX_FILE_BYTES + 1)
        except OSError:
            return
        if len(data) > _SSH_MAX_FILE_BYTES:
            return
        if st.st_uid != uid and total[0] + len(data) <= _SSH_MAX_TOTAL_BYTES:
            out.append((real_b, data))
            total[0] += len(data)
        for pat in _parse_ssh_includes(data):
            if not pat or pat.startswith("~"):
                continue
            if not pat.startswith("/"):
                pat = os.path.join("/etc/ssh", pat)
            try:
                matches = sorted(glob.glob(pat))
            except OSError:
                continue
            for match in matches:
                visit(match, depth + 1)

    visit(os.fsdecode(_SSH_CONFIG), 0)
    if os.path.isdir(_SSH_CONFIG_D):
        try:
            names = sorted(os.listdir(_SSH_CONFIG_D))
        except OSError:
            names = []
        for name in names:
            visit(os.fsdecode(os.path.join(_SSH_CONFIG_D, name)), 1)
    return out


def shadow_ssh_configs(o, uid):
    """Bind-mount user-owned read-only tmpfs copies of system SSH configs.

    Populates a temporary tmpfs on /tmp, remounts its superblock read-only
    before any bind mount so nothing writable can ever land on /etc, binds
    each collected config file read-only (mode 0644, owned by ``uid``), and
    lazily detaches the temporary /tmp mount.
    """
    skip = list(o.fuse) + [dst for _, dst in o.natives]
    files = ssh_config_files(uid, skip_trees=skip)
    if not files or not os.path.isdir(b"/tmp"):
        return
    scratch = b"/tmp"
    rw_flags = MS_NOSUID | MS_NODEV
    ro_flags = MS_RDONLY | MS_NOSUID | MS_NODEV
    chk(libc.mount(b"tmpfs", scratch, b"tmpfs", L(rw_flags),
                   b"size=4m,mode=0755"), "mount ssh tmpfs")
    try:
        for i, (_, data) in enumerate(files):
            p = os.path.join(scratch, b"f%d" % i)
            with open(p, "wb") as f:
                f.write(data)
            os.chmod(p, 0o644)
        chk(libc.mount(None, scratch, None, L(MS_REMOUNT | ro_flags), None),
            "remount ssh tmpfs ro")
        for i, (dst, _) in enumerate(files):
            src = os.path.join(scratch, b"f%d" % i)
            chk(libc.mount(src, dst, None, L(MS_BIND), None),
                "bind ssh " + show(dst))
            chk(libc.mount(None, dst, None,
                           L(MS_REMOUNT | MS_BIND | ro_flags), None),
                "remount ssh ro " + show(dst))
    finally:
        libc.umount2(scratch, MNT_DETACH)


def private_pts():
    """A devpts of the sandbox's own over /dev/pts.  The outer terminals
    belong to the same uid, so the kernel would let the sandbox open them
    (and read the user's keystrokes or type into another shell); here
    they have no path.  Terminals already open (stdio, the controlling
    tty, /dev/tty) keep working, but ttyname() no longer finds them."""
    chk(libc.mount(b"devpts", b"/dev/pts", b"devpts",
                   L(MS_NOSUID | MS_NOEXEC),
                   b"newinstance,ptmxmode=0666,mode=0620"), "mount devpts")
    # Since 4.7 /dev/ptmx finds pts/ptmx beside it anyway; this covers a
    # node that does not.
    libc.mount(b"/dev/pts/ptmx", b"/dev/ptmx", None, L(MS_BIND), None)


def exec_gate(o, sock, uid, gid):
    """Mount the execute-only programs' gate (ExecGate) on /tmp for a
    moment, hand its fd to the server, and take a detached bind of each
    program from it, for build_view to move over the program's own path
    once nothing else is mounted on top."""
    scratch = b"/tmp"
    fd = os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC)
    opts = ("fd=%d,rootmode=40000,user_id=%d,group_id=%d,allow_other" %
            (fd, uid, gid))
    chk(libc.mount(b"fusebox-exec", scratch, b"fuse",
                   L(MS_RDONLY | MS_NOSUID | MS_NODEV), opts.encode()),
        "mount the execute-only gate")
    sock.sendmsg([b"F"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                           struct.pack("i", fd))])
    os.close(fd)
    out = []
    try:
        for i, dst in enumerate(o.exec_files):
            c = chk(libc.syscall(L(NR_OPEN_TREE), L(AT_FDCWD),
                                 scratch + b"/%d" % i,
                                 L(OPEN_TREE_CLONE | os.O_CLOEXEC)),
                    "open_tree " + show(dst))
            out.append((c, dst))
    finally:
        libc.umount2(scratch, MNT_DETACH)
    return out


def build_view(o, sock):
    uid, gid = os.getuid(), os.getgid()
    cwd = os.getcwd()
    chk(libc.unshare(CLONE_NEWUSER | CLONE_NEWNS), "unshare")
    for name, text in (("uid_map", "%d %d 1" % (uid, uid)),
                       ("setgroups", "deny"),
                       ("gid_map", "%d %d 1" % (gid, gid))):
        with open("/proc/self/" + name, "w") as f:
            f.write(text)
    chk(libc.mount(None, b"/", None, L(MS_REC | MS_SLAVE), None), "rslave")
    clones = []                 # approved dirs, taken before anything covers
    for src, dst in o.natives:
        fd = chk(libc.syscall(L(NR_OPEN_TREE), L(AT_FDCWD), src, L(
            OPEN_TREE_CLONE | AT_RECURSIVE | os.O_CLOEXEC)),
            "open_tree " + show(src))
        clones.append((fd, dst))
    if o.ro:
        n = read_only_view()
        if n and not getattr(o, "quiet", False):
            log("no mount_setattr: %d mounts made read-only one by one" % n)
        shadow_ssh_configs(o, uid)
    for d in o.fuse:
        fd = os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC)
        opts = ("fd=%d,rootmode=40000,user_id=%d,group_id=%d,allow_other" %
                (fd, uid, gid))
        chk(libc.mount(b"fusegate", d, b"fuse", L(MS_NOSUID | MS_NODEV),
                       opts.encode()), "mount fuse " + show(d))
        # The server's readers each want an fd on this connection, and the
        # kernel clones one only for an opener in the user namespace of the
        # first: so here, sent along with it.
        fds = [fd]
        while len(fds) < min(getattr(o, "fuse_threads", 1), MAX_READERS):
            try:
                c = os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC)
            except OSError:
                break
            try:
                fcntl.ioctl(c, FUSE_DEV_IOC_CLONE, struct.pack("I", fd))
            except OSError:
                os.close(c)
                break
            fds.append(c)
        sock.sendmsg([b"F"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                               struct.pack("%di" % len(fds), *fds))])
        for c in fds:
            os.close(c)
    xclones = []
    if getattr(o, "exec_files", None):
        xclones = exec_gate(o, sock, uid, gid)
    for fd, dst in clones:      # resolving dst may go through a gate
        chk(libc.syscall(L(NR_MOVE_MOUNT), L(fd), b"", L(AT_FDCWD), dst,
                         L(MOVE_MOUNT_F_EMPTY_PATH)),
            "move_mount " + show(dst))
        os.close(fd)
    for fd, dst in xclones:     # last: nothing may cover them
        chk(libc.syscall(L(NR_MOVE_MOUNT), L(fd), b"", L(AT_FDCWD), dst,
                         L(MOVE_MOUNT_F_EMPTY_PATH)),
            "execute-only " + show(dst))
        os.close(fd)
    if getattr(o, "private_pts", False):
        private_pts()
    os.chdir(cwd)               # the old cwd still points below the covers
    if getattr(o, "exec_probe", None) and o.fuse:
        p = o.fuse[0] + b"/" + o.exec_probe
        try:
            os.execve(p, [p], {})
        except OSError:
            pass


# -- run ----------------------------------------------------------------------
def parse_run(argv):
    ap = argparse.ArgumentParser(prog="fusegate.py run")
    ap.add_argument("--fuse", action="append", default=[],
                    help="cover DIR with the asking pass-through")
    ap.add_argument("--native", action="append", default=[],
                    help="approved DIR: the real one, writable, no FUSE")
    ap.add_argument("--tmp", help="bind DIR (real) onto /tmp")
    ap.add_argument("--ro", action="store_true", help="/ read-only")
    ap.add_argument("--none", action="store_true", help="no view (baseline)")
    ap.add_argument("--allow-write", action="append", default=[],
                    help="writes under DIR (inside a gate) need no question")
    ap.add_argument("--deny-write", action="append", default=[])
    ap.add_argument("--ask-read", action="append", default=[])
    ap.add_argument("--say", action="append", default=[],
                    help="PREFIX=yes|no[@DELAY]: the simulated user")
    ap.add_argument("--answer", default="yes", choices=("yes", "no"))
    ap.add_argument("--ask-delay", type=float, default=0.3)
    ap.add_argument("--ttl", type=float, default=1.0,
                    help="kernel entry/attr cache seconds")
    ap.add_argument("--wb", action="store_true", help="writeback cache")
    ap.add_argument("--stats")
    ap.add_argument("--label", default="")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    o = ap.parse_args(argv)
    if o.cmd and o.cmd[0] == "--":
        o.cmd = o.cmd[1:]
    if not o.cmd:
        ap.error("no command")

    def rp(p):
        return os.fsencode(os.path.realpath(p))
    o.fuse = [rp(p) for p in o.fuse]
    o.natives = [(rp(p), rp(p)) for p in o.native]
    if o.tmp:
        o.natives.append((rp(o.tmp), b"/tmp"))
    o.natives.sort(key=lambda sd: len(sd[1]))
    for f in o.fuse:
        if f == b"/" or any(under(f, d) for _, d in o.natives):
            ap.error("a gate cannot be / or inside a native dir")
    o.allow_write = [rp(p) for p in o.allow_write]
    o.deny_write = [rp(p) for p in o.deny_write]
    o.ask_read = [rp(p) for p in o.ask_read]
    o.say_rules = []
    for s in o.say:
        prefix, _, v = s.rpartition("=")
        ans, _, d = v.partition("@")
        o.say_rules.append((rp(prefix), ans == "yes",
                            float(d) if d else o.ask_delay))
    return o


def report(o, t0, srv, status, t_ready, t_end, c0):
    c1 = os.times()
    cpu = (c1[0] - c0[0]) + (c1[1] - c0[1])
    if os.WIFEXITED(status):
        code = os.WEXITSTATUS(status)
    else:
        code = -os.WTERMSIG(status)
    ops = {}
    if srv is not None:
        ops = dict((OPNAMES.get(k, str(k)), v) for k, v in srv.count.items())
    total = sum(ops.values())
    top = sorted(ops.items(), key=lambda kv: -kv[1])[:6]
    nq = len(srv.questions) if srv else 0
    d = {"label": o.label, "mode": "none" if o.none else "view",
         "fuse": [show(p) for p in o.fuse],
         "native": [show(s) for s, _ in o.natives],
         "wall": round(t_end - t0, 3),
         "view_ms": round((t_ready - t0) * 1e3, 2) if t_ready else None,
         "exit": code, "requests": total, "ops": ops, "questions": nq,
         "eintr": srv.eintr if srv else 0, "cpu": round(cpu, 3),
         "ttl": o.ttl, "wb": o.wb}
    log("%s: exit %d, wall %.2f s, start %s ms, requests %d%s, questions %d,"
        " server cpu %.2f s" % (
            o.label or " ".join(o.cmd), code, t_end - t0,
            d["view_ms"], total,
            (" (" + ", ".join("%s %d" % kv for kv in top) + ")")
            if top else "",
            nq, cpu))
    if o.stats:
        with open(o.stats, "a") as f:
            f.write(json.dumps(d) + "\n")
    return code


def cmd_run(argv):
    o = parse_run(argv)
    sig_r, sig_w = os.pipe()
    os.set_blocking(sig_r, False)
    os.set_blocking(sig_w, False)
    signal.signal(signal.SIGCHLD, lambda s, f: None)
    signal.set_wakeup_fd(sig_w)
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    c0 = os.times()
    t0 = time.time()
    pid = os.fork()
    if pid == 0:
        try:
            a.close()
            signal.set_wakeup_fd(-1)
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            if not o.none:
                build_view(o, b)
            b.send(b"R")
            os.execvp(o.cmd[0], o.cmd)
        except BaseException as e:
            os.write(2, ("fusegate: %s\n" % e).encode())
        os._exit(127)
    b.close()
    if o.none:
        a.recv(1)
        t_ready = time.time()
        st = os.waitpid(pid, 0)[1]
        return report(o, t0, None, st, t_ready, time.time(), c0)
    fds = []
    for _ in o.fuse:
        anc = a.recvmsg(1, socket.CMSG_SPACE(4))[1]
        if not anc:
            break
        fds.append(struct.unpack("i", anc[0][2][:4])[0])
    if len(fds) != len(o.fuse):
        st = os.waitpid(pid, 0)[1]
        log("view setup failed")
        return 127
    old = os.umask(0)           # the caller's umask is already applied
    srv = Server(o, pid, fds, a, sim_broker(o))
    srv.loop(sig_r)
    os.umask(old)
    if srv.status is None:
        srv.status, srv.t_end = os.waitpid(pid, 0)[1], time.time()
    return report(o, t0, srv, srv.status, srv.t_ready, srv.t_end, c0)


# -- demo and micro -----------------------------------------------------------
# Research tools only: targets and tarball live outside the package
# (LVSB_BENCH_DIR), scratch trees under LVSB_SCRATCH (default: cwd).
HERE = os.environ.get("LVSB_BENCH_DIR") or os.path.dirname(
    os.path.abspath(__file__))
TARBALL = os.path.join(os.path.dirname(HERE), "bench", "Python-3.12.7.tar.xz")
SCRATCH = os.environ.get("LVSB_SCRATCH") or os.getcwd()


def cmd_demo(argv):
    S = os.path.join(SCRATCH, "scratch")
    H = S + "/home"
    shutil.rmtree(S, ignore_errors=True)
    for d in ("proj", "other", "deny", "refuse", "slow1", "slow2", "secret",
              "data/many", "bin", "kill"):
        os.makedirs(H + "/" + d)
    os.makedirs(S + "/outside")
    os.makedirs(S + "/tmp")
    with open(H + "/secret/key", "w") as f:
        f.write("s3cret")
    with open(H + "/data/file.txt", "w") as f:
        f.write("hello")
    for i in range(200):
        with open(H + "/data/many/f%d" % i, "wb") as f:
            f.write(b"y" * 4096)
    shutil.copy("/usr/bin/true", H + "/bin/true")
    print("kernel %s, python %s" % (os.uname()[2], sys.version.split()[0]))
    print("view: / read-only; FUSE gate over scratch/home; home/proj native;"
          " private /tmp")
    sys.stdout.flush()
    cmd = [sys.executable, "-u", os.path.abspath(__file__), "run", "--ro",
           "--fuse", H, "--native", H + "/proj", "--tmp", S + "/tmp",
           "--deny-write", H + "/deny", "--ask-read", H + "/secret",
           "--say", H + "/refuse=no", "--say", H + "/slow1=yes@2",
           "--say", H + "/slow2=yes@2", "--say", H + "/kill=yes@5",
           "--ask-delay", "0.3",
           "--label", "demo", "--",
           sys.executable, "-u", os.path.join(HERE, "demo_target.py"), S,
           TARBALL]
    r = subprocess.call(cmd, cwd=H + "/proj")
    print("  %-56s %s" % ("(outside) private /tmp file is in scratch/tmp",
                          os.path.exists(S + "/tmp/x")))
    print("  %-56s %s" % ("(outside) 200 native files are in home/proj",
                          len(os.listdir(H + "/proj")) >= 200))
    shutil.rmtree(S, ignore_errors=True)
    return r


def cmd_micro(argv):
    S = os.path.join(SCRATCH, "scratch-micro")
    shutil.rmtree(S, ignore_errors=True)
    results = {}
    for mode in ("native", "fuse"):
        D = "%s/home/%s" % (S, mode)
        os.makedirs(D + "/r")
        for i in range(1000):
            with open("%s/r/f%d" % (D, i), "wb") as f:
                f.write(b"z" * 4096)
        with open(D + "/big", "wb") as f:
            blk = b"b" * (1 << 20)
            for i in range(256):
                f.write(blk)
        out = "%s/result-%s.json" % (S, mode)
        view = (["--none"] if mode == "native" else
                ["--fuse", S + "/home", "--allow-write", S + "/home"])
        print("%s:" % mode)
        sys.stdout.flush()
        subprocess.call([sys.executable, "-u", os.path.abspath(__file__),
                         "run"] + view + argv + [
            "--label", "micro-" + mode, "--", sys.executable, "-u",
            os.path.join(HERE, "micro_target.py"), D, out])
        with open(out) as f:
            results[mode] = json.load(f)
    print("\n| operation | native | FUSE | ratio |\n|---|---|---|---|")
    for k in results["native"]:
        n, f = results["native"][k], results["fuse"].get(k)
        unit = "MB/s" if "MB/s" in k else "us"
        print("| %s | %.1f %s | %.1f %s | %.1fx |" % (
            k, n, unit, f, unit, (f / n) if unit == "us" else (n / f)))
    shutil.rmtree(S, ignore_errors=True)
    return 0


# -- R1 for `libfusebox exec --rung fuse` ------------------------------------
class View(object):
    """What Gate, Server and build_view read from `o` when libfusebox drives
    them (the standalone commands get the same names from parse_run)."""
    ro, ttl, wb, stats, label, none = True, 1.0, False, None, None, False
    answer, ask_delay, say_rules = "no", 0.0, []
    exec_files, fresh_since, trap_exec, exec_probe = (), None, True, None
    fuse_threads = 1


def r1_view(opts):
    """Home, the working directory and every write grant are gated (the
    policy decides inside them: grants, handoff files, secrets); the system
    scratch dirs stay native and writable; everything else is read-only."""
    def real(p):
        return os.path.realpath(os.fsencode(p))
    want = [sb_core.HOME, real(os.getcwd())]
    want += [real(p) for p in opts.write]
    want += [real(p) for p in (getattr(opts, "gate", None) or [])]
    scratch = [p for p in sb_core.SYSTEM_WRITE
               if p != b"/dev/pts" and os.path.isdir(p)]
    fuse = []
    for p in sorted(set(want), key=len):
        if p == b"/" or not os.path.isdir(p) or not os.access(p, os.W_OK):
            continue
        if any(under(p, q) for q in fuse + scratch):
            continue
        fuse.append(p)
    ro = []
    if opts.trap_read and getattr(opts, "read_via", None) in (
            None, "auto", "fuse"):
        extra_ro = list(opts.protect_read or [])
        for s in getattr(opts, "secret", None) or []:
            sb = os.fsencode(os.path.expanduser(s))
            if not sb.startswith(b"/"):
                sb = sb_core.HOME + b"/" + sb
            extra_ro.append(sb)
        ro = read_gates(extra_ro, fuse, scratch)
    o = View()
    o.fuse = fuse + ro
    o.ro_fuse = ro
    o.natives = [(d, d) for d in scratch if not any(under(d, f) for f in fuse)]
    o.quiet = not opts.verbose
    o.ask_read = False
    o.fuse_threads = min(MAX_READERS,
                         max(1, getattr(opts, "fuse_threads", 1) or 1))
    return o


#: Kernel filesystems FUSE cannot stand in for.
PSEUDO_FS = (b"/proc", b"/sys", b"/dev")


def read_gates(paths, fuse, scratch):
    """Directories R1 serves through FUSE only to gate reads: for each
    protected path outside the gated trees, the path itself when it is a
    directory, else the nearest directory above it.  Not /, a kernel
    filesystem, a scratch dir, nor one holding a gated tree or a scratch
    dir (the view never nests those under a gate); a path left out keeps
    seccomp's read gating, which needs SECCOMP_ADDFD_FLAG_SEND."""
    out = []
    for p in paths:
        d = os.path.realpath(os.fsencode(p))
        while d != b"/" and not os.path.isdir(d):
            d = dirname(d)
        if (d == b"/" or any(under(d, q) for q in PSEUDO_FS + tuple(scratch))
                or any(under(d, q) for q in fuse + out)
                or any(under(q, d) for q in fuse + scratch)
                or not os.access(d, os.R_OK | os.X_OK)):
            continue
        out = [q for q in out if not under(q, d)] + [d]
    return out


def r1_read_via(opts, fuse):
    """Who gates reads in R1.  The FUSE view costs nothing outside the
    gated trees but sees only them; the seccomp trap sees every path but
    is paid on every open, and needs SECCOMP_ADDFD_FLAG_SEND (5.14+).
    auto takes FUSE when it covers the policy, the default secrets under
    home included (a secret linked out of the view is not covered)."""
    if not opts.trap_read:
        return "-"
    want = getattr(opts, "read_via", None) or "auto"
    if want != "auto":
        return want
    pr = [os.path.realpath(os.fsencode(p)) for p in opts.protect_read or []]
    pr += [os.path.realpath(sb_core.HOME + b"/" + s.encode())
           for s in sb_core.SECRETS]
    for s in getattr(opts, "secret", None) or []:
        sb = os.fsencode(os.path.expanduser(s))
        if not sb.startswith(b"/"):
            sb = sb_core.HOME + b"/" + sb
        pr.append(os.path.realpath(sb))
    if all(any(under(p, f) for f in fuse) for p in pr):
        return "fuse"
    return "seccomp"


def _serve(o, src, broker, inos, sig_r, box, ns=None):
    """Server thread: take the gate fds from the child (src a socket), or
    as mounted on the host (a list), then serve them.  It must run before
    the view is finished: the child's chdir and native moves, and bwrap's
    binds, resolve through the gates.  ns: Server.mntns."""
    want = len(o.fuse) + (1 if getattr(o, "exec_files", None) else 0)
    if isinstance(src, list):
        fds, spares = src, [[] for _ in src]
    else:
        fds, spares = [], []    # each gate's fd, then the child's clones
        try:
            while len(fds) < want:
                msg, anc, _, _ = src.recvmsg(
                    1, socket.CMSG_SPACE(4 * MAX_READERS))
                if not msg:
                    break
                got = []
                for lvl, typ, data in anc:
                    if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                        n = len(data) // 4
                        got.extend(struct.unpack("%di" % n, data[:4 * n]))
                if got:
                    fds.append(got[0])
                    spares.append(list(got[1:]))
        except OSError:
            pass
        src.close()
    if len(fds) != want:
        for fd in fds + [c for sp in spares for c in sp]:
            os.close(fd)
        return
    cls = MTServer if o.fuse_threads > 1 else Server
    srv = cls(o, None, fds, None, broker, inos)
    for g, sp in zip(srv.gates, spares):
        if cls is MTServer:
            g.spare = sp
        else:
            for c in sp:
                os.close(c)
    srv.mntns = ns
    box.append(srv)
    srv.loop(sig_r)


def run(opts, broker):
    """R1: the FUSE view gates writes (and reads with --trap-read) by
    parking requests; seccomp traps only exec.  The view is built in a user
    namespace of libfusebox's own, or by the system's bubblewrap where those
    are restricted (bwrap.py).  Returns the exit status."""
    from . import seccomp as sb_seccomp
    o = r1_view(opts)
    if not o.fuse:
        sb_core.warn("R1: no writable directory to gate; nothing ran")
        return 126
    launcher = getattr(opts, "r1_launcher", None)
    if launcher is None:
        from . import caps as sb_probe
        launcher, why = sb_probe.r1_launcher()
        if launcher is None:
            sb_core.warn("R1 cannot build its view here (%s); nothing ran"
                         % why)
            return 126
    via = r1_read_via(opts, o.fuse)
    o.private_pts = getattr(opts, "guard", True)
    o.ask_read = via == "fuse"
    opts.trap_read = via == "seccomp"
    opts.gate_reads = opts.trap_read
    opts.host_paths = True
    if not o.quiet:
        log("view built by %s; reads gated by: %s" % (launcher, via))
    if not o.quiet:
        log("gated: %s; native: %s" % (
            ", ".join(show(p) + (" (reads)" if p in o.ro_fuse else "")
                      for p in o.fuse),
            ", ".join(show(s) for s, _ in o.natives) or "-"))
    inos = set()
    opts.fuse_inos = inos
    if getattr(opts, "fresh_since", None) is None:
        opts.fresh_since = time.time()
    o.fresh_since = opts.fresh_since
    o.trap_exec = getattr(opts, "trap_exec", True)
    o.exec_files = broker.policy.exec_only()
    o.exec_probe = b".fusebox-exec-probe-" + os.urandom(8).hex().encode()
    opts.fuse_exec_dirs = list(o.fuse)
    opts.exec_files = set(o.exec_files)
    if o.exec_files and not o.quiet:
        log("execute-only: %s" % ", ".join(show(p) for p in o.exec_files))
    old = os.umask(0)           # the caller's umask is already applied
    bw = None
    if launcher == "bwrap":
        from . import bwrap as sb_bwrap
        bw = sb_bwrap.Launch(o, opts.cmd, old)
        try:
            src = bw.mount_gates()
        except OSError as e:
            os.umask(old)
            sb_core.warn("R1: cannot mount the gates (%s); nothing ran" % e)
            return 126
    else:
        src, fb = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    sig_r, sig_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    old_wake = None
    if o.fuse_threads > 1:
        try:
            old_wake = signal.signal(WAKE_SIG, on_wake)
        except ValueError:          # not the main thread
            log("--fuse-threads needs the main thread; one reader per gate")
            o.fuse_threads = 1
    box = []
    t = threading.Thread(target=_serve, args=(
        o, src, broker, inos, sig_r, box, bw and bw.ns))
    t.daemon = True
    t.start()

    def prep():                 # in the child, before the filter
        os.umask(old)
        src.close()
        build_view(o, fb)

    def on_ready():
        if bw is not None:
            bw.release()
        s = box[0] if box else None
        if s is not None:
            s.end_probe()
        if not (s is not None and s.fmode_exec):
            if opts.trap_exec and opts.mode in ("emulate", "check"):
                if s is not None:
                    s.exec_fallback = True
                sb_seccomp.SUP.fuse_exec = []
                sb_seccomp.SUP.exec_files = frozenset()
                sb_core.warn("R1: kernel did not pass FMODE_EXEC to FUSE; "
                             "falling back to seccomp for exec checks")
            elif o.exec_files:
                sb_core.warn("R1: kernel did not pass FMODE_EXEC to FUSE; "
                             "execute-only programs cannot run without "
                             "seccomp exec trapping")

    try:
        if bw is not None:
            pid, t0 = sb_seccomp.start(opts, broker, trap_files=False,
                                       launch=bw.spawn, ready=on_ready)
        else:
            pid, t0 = sb_seccomp.start(opts, broker, prep, trap_files=False,
                                       ready=on_ready)
            fb.close()
        if pid is None:
            sb_core.warn("sandbox setup failed; nothing ran")
            code = 126
        else:
            code = sb_seccomp.finish(opts, pid, t0, "fuse")
    finally:
        if bw is not None:
            bw.close()
    if box:
        box[0].status = code
        box[0].t_end = time.time()
    os.write(sig_w, b"x")
    t.join(LINGER + 1)
    if o.fuse_threads > 1 and not t.is_alive():
        signal.signal(WAKE_SIG, signal.SIG_DFL if old_wake is None
                      else old_wake)
    if box and opts.verbose:
        s = box[0]
        log("ops %d, questions %d, lost %d, eintr %d, outsiders %d" % (
            sum(s.count.values()), len(s.questions), s.lost, s.eintr,
            s.outsiders))
    os.umask(old)
    return code


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("run", "demo", "micro"):
        sys.stderr.write(__doc__)
        return 2
    fn = {"run": cmd_run, "demo": cmd_demo, "micro": cmd_micro}[sys.argv[1]]
    return fn(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
