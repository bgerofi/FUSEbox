#!/usr/bin/env python3
"""libFUSEbox R3 (seccomp only) and the shared seccomp machinery (x86_64).

Derived from the sbx.py prototype.  Decisions go through sb_core's broker:
an undecided access parks the trapped syscall while a human is asked.

Runs CMD under a seccomp filter that stops write-type file syscalls and hands
them to this process.  --mode emulate checks the target path against the
allowed directories and performs the operation itself on pinned directory
fds, so the kernel never re-reads the target's memory and the check cannot
be raced.  --mode check checks and then lets the kernel continue (raceable;
a cost baseline).  continue / allow / none measure the bare mechanism.

Python 3.6+, standard library plus ctypes, ASCII, no f-strings, so the
package can also run as a single-file zipapp.  Without ctypes it refuses to
run.
"""
import array
import errno as E
import fcntl
import os
import resource
import signal
import socket
import stat
import struct
import sys
import threading
import time
import traceback

from . import core as sb_core

try:
    import ctypes
except ImportError:
    ctypes = None

PAGE = 4096
PATH_MAX = 4096
MAXSYMLINKS = 40

SYSCALLS = {
    "open": 2, "ioctl": 16, "clone": 56, "execve": 59, "truncate": 76,
    "rename": 82, "mkdir": 83, "rmdir": 84, "creat": 85, "link": 86,
    "unlink": 87, "symlink": 88, "chmod": 90, "fchmod": 91, "chown": 92,
    "fchown": 93, "lchown": 94, "ptrace": 101, "utime": 132, "mknod": 133,
    "setxattr": 188, "lsetxattr": 189, "fsetxattr": 190,
    "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199,
    "utimes": 235, "openat": 257, "mkdirat": 258, "mknodat": 259,
    "fchownat": 260, "futimesat": 261, "unlinkat": 263, "renameat": 264,
    "linkat": 265, "symlinkat": 266, "fchmodat": 268, "unshare": 272,
    "utimensat": 280, "setns": 308, "process_vm_writev": 311,
    "renameat2": 316, "execveat": 322, "io_uring_setup": 425,
    "io_uring_enter": 426, "io_uring_register": 427, "clone3": 435,
    "openat2": 437, "pidfd_getfd": 438,
    # Calls that name another process (PROC_SELF0, PROC_CALLS).
    "kill": 62, "rt_sigqueueinfo": 129, "setpriority": 141,
    "sched_setparam": 142, "sched_setscheduler": 144, "tkill": 200,
    "sched_setaffinity": 203, "tgkill": 234, "ioprio_set": 251,
    "migrate_pages": 256, "get_robust_list": 274, "move_pages": 279,
    "rt_tgsigqueueinfo": 297, "perf_event_open": 298, "prlimit64": 302,
    "process_vm_readv": 310, "kcmp": 312, "sched_setattr": 314,
    "pidfd_send_signal": 424, "pidfd_open": 434, "process_madvise": 440,
    # Calls that may name an AF_UNIX server (NET_CALLS, "-- sockets").
    "connect": 42, "sendto": 44, "sendmsg": 46, "bind": 49,
    "sendmmsg": 307,
}
NAMES = dict((v, k) for k, v in SYSCALLS.items())
SYS_seccomp = 317
SYS_renameat2 = 316
SYS_fchownat = 260
SYS_utimensat = 280

NOTIFY_ALWAYS = (
    "creat", "truncate", "rename", "mkdir", "rmdir", "link", "unlink",
    "symlink", "chmod", "fchmod", "chown", "fchown", "lchown", "utime",
    "mknod", "setxattr", "lsetxattr", "fsetxattr", "removexattr",
    "lremovexattr", "fremovexattr", "utimes", "mkdirat", "mknodat",
    "fchownat", "futimesat", "unlinkat", "renameat", "linkat", "symlinkat",
    "fchmodat", "utimensat", "renameat2")
DENY_EPERM = ("ptrace", "process_vm_writev", "setns", "io_uring_setup",
              "io_uring_enter", "io_uring_register", "pidfd_getfd",
              "process_madvise")
DENY_ENOSYS = ("openat2", "clone3")
EXEC = ("execve", "execveat")
# The kernel lets a process act on any other of the same user: signal it,
# change its limits and scheduling, and (Yama ptrace_scope 0, as on RHEL)
# read its memory, e.g. secrets in a parent harness process.  Only the
# command's own tree may be touched.  These take a pid first, 0 = itself,
# which the filter lets through without asking us.
PROC_SELF0 = ("prlimit64", "sched_setaffinity", "sched_setparam",
              "sched_setscheduler", "sched_setattr", "get_robust_list",
              "migrate_pages", "move_pages")
PROC_CALLS = ("kill", "tkill", "tgkill", "rt_sigqueueinfo",
              "rt_tgsigqueueinfo", "pidfd_send_signal", "setpriority",
              "ioprio_set", "process_vm_readv", "kcmp", "perf_event_open")
# sendto is asked about only when it names a destination (arg 4).
NET_CALLS = ("connect", "bind", "sendmsg", "sendmmsg")
AF_UNIX, SOL_SOCKET, SO_DOMAIN = 1, 1, 39
SUN_LEN = 110                       # sizeof(struct sockaddr_un)
NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY = 4, 20
UDIAG_SHOW_VFS, UNIX_DIAG_VFS = 2, 1
CLONE_FS = 0x200
PRIO_PROCESS, PRIO_PGRP, PRIO_USER = 0, 1, 2
IOPRIO_PROCESS, IOPRIO_PGRP, IOPRIO_USER = 1, 2, 3
PERF_FLAG_PID_CGROUP = 4

O_WRONLY, O_RDWR, O_CREAT, O_EXCL = 0o1, 0o2, 0o100, 0o200
O_NOCTTY, O_TRUNC, O_DIRECTORY = 0o400, 0o1000, 0o200000
O_NONBLOCK = 0o4000
O_NOFOLLOW, O_CLOEXEC, O_PATH = 0o400000, 0o2000000, 0o10000000
O_TMPFILE_BIT = 0o20000000
WRMASK = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_TMPFILE_BIT
AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW, AT_REMOVEDIR = 0x100, 0x200
AT_SYMLINK_FOLLOW, AT_EMPTY_PATH = 0x400, 0x1000
CLONE_NEWUSER = 0x10000000
TIOCSTI, TIOCLINUX = 0x5412, 0x541C

PR_SET_CHILD_SUBREAPER, PR_SET_NO_NEW_PRIVS = 36, 38
DEBUG = bool(os.environ.get("LVSB_DEBUG"))
# Errors the kernel's own execve returns for the same path: no need to look.
EXEC_KERNEL_FAILS = (E.ENOENT, E.ENOTDIR, E.ELOOP, E.ENAMETOOLONG, E.EBADF,
                     E.EFAULT)
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_FILTER_FLAG_NEW_LISTENER = 8
RET_KILL_PROCESS, RET_ERRNO = 0x80000000, 0x00050000
RET_USER_NOTIF, RET_ALLOW = 0x7fc00000, 0x7fff0000
AUDIT_ARCH_X86_64, X32_BIT = 0xc000003e, 0x40000000
USER_NOTIF_FLAG_CONTINUE = 1
ADDFD_FLAG_SEND = 2


def _ioc(d, nr, size):
    return (d << 30) | (size << 16) | (0x21 << 8) | nr


NOTIF = struct.Struct("=QIIiIQ6Q")
RESP = struct.Struct("=QqiI")
ADDFD = struct.Struct("=QIIII")
NOTIF_RECV = _ioc(3, 0, NOTIF.size)
NOTIF_SEND = _ioc(3, 1, RESP.size)
NOTIF_ID_VALID = _ioc(1, 2, 8)
NOTIF_ADDFD = _ioc(1, 3, ADDFD.size)

# Request.guard: what an emulated open may hand over.
TIOCGDEV = 0x80045432
PIPEFS_MAGIC = 0x50495045
PTMX = os.makedev(5, 2)
# /proc/PID entries ps, top and pgrep read: no ptrace check, no secrets.
PROC_PUBLIC = frozenset([b"stat", b"status", b"cmdline", b"comm",
                         b"statm", b"cgroup"])
PROC_PRIVATE_DIRS = frozenset([b"fd", b"fdinfo", b"map_files"])

SUP = None
CHECK = False


def tty_dev(fd):
    """The terminal behind fd, or None.  TIOCGDEV sees through /dev/tty
    (fstat shows 5:0 for it) and names a master's slave."""
    b = array.array("I", [0])
    try:
        fcntl.ioctl(fd, TIOCGDEV, b, True)
    except (IOError, OSError):
        return None
    return b[0]


def fs_type(fd, buf):
    if libc.fstatfs(fd, buf) != 0:
        return 0
    return struct.unpack_from("l", buf.raw, 0)[0]


def stat_fields(path):
    """/proc/PID/stat after the comm field (which may hold spaces)."""
    with open(path, "rb") as f:
        s = f.read()
    return s[s.rfind(b")") + 2:].split()


def own_ttys():
    """Terminals the sandbox starts on: its stdio and controlling tty."""
    own = set()
    for fd in (0, 1, 2):
        d = tty_dev(fd)
        if d is not None:
            own.add(d)
    try:
        nr = int(stat_fields("/proc/self/stat")[4])
    except (OSError, IOError, ValueError, IndexError):
        nr = 0
    if nr:
        own.add(nr)
    return own


def in_tree(pid):
    """Whether pid is the sandboxed command or a descendant of it.
    Orphans are adopted by the supervisor (a subreaper), so a child of
    the supervisor counts; the supervisor itself does not."""
    if pid == SUP.pid:
        return False
    for _ in range(256):
        if pid == SUP.root:
            return True
        try:
            pid = int(stat_fields(b"/proc/%d/stat" % pid)[1])
        except (OSError, IOError, ValueError, IndexError):
            return False
        if pid == SUP.pid:
            return True
        if pid <= 1:
            return False
    return False


def foreign_proc(t):
    """Whether path t is in /proc/PID of a process outside the sandbox:
    no change there is ever approved, so it is refused unasked."""
    if t[:6] != b"/proc/":
        return False
    p = t[6:].split(b"/", 1)[0]
    return p.isdigit() and not in_tree(int(p))

if ctypes is not None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.process_vm_readv.restype = ctypes.c_ssize_t
    L = ctypes.c_long

    class Iovec(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]

SYS_openat2, RESOLVE_NO_MAGICLINKS = 437, 0x02
HOW = struct.Struct("=QQQ")  # struct open_how


def openat2(dirfd, path, flags, resolve):
    """openat2(2), or None on a kernel without it (before 5.6)."""
    fd = libc.syscall(L(SYS_openat2), L(AT_FDCWD if dirfd is None else dirfd),
                      ctypes.c_char_p(path),
                      ctypes.c_char_p(HOW.pack(flags, 0, resolve)),
                      L(HOW.size))
    if fd >= 0:
        return fd
    e = ctypes.get_errno()
    if e == E.ENOSYS:
        return None
    raise OSError(e, os.strerror(e), path)


class Err(Exception):
    def __init__(self, code):
        Exception.__init__(self, code)
        self.code = code


class Denied(Err):
    pass


class Gone(Exception):
    pass


def s32(v):
    v &= 0xffffffff
    return v - 0x100000000 if v & 0x80000000 else v


def split(p):
    """Split into (directory part, final name); a trailing slash stays on
    the name so the kernel still sees it."""
    q = p.rstrip(b"/")
    if not q:
        return b"/", b"."
    trail = b"/" if len(q) < len(p) else b""
    i = q.rfind(b"/")
    if i < 0:
        return b"", q + trail
    return (q[:i] or b"/"), q[i + 1:] + trail


def join(rp, name):
    if name == b".":
        return rp
    if name == b"..":
        return os.path.dirname(rp) or b"/"
    if rp == b"/":
        return b"/" + name
    return rp + b"/" + name


def rewrite(p, tid):
    """Paths naming /proc/self would resolve to the supervisor; aim them at
    the calling task instead."""
    if not p.startswith((b"/proc/", b"/dev/")):
        return p
    for pre, rep in ((b"/proc/self", b"/proc/%d" % tid),
                     (b"/proc/thread-self", b"/proc/%d/task/%d" % (tid, tid)),
                     (b"/dev/fd", b"/proc/%d/fd" % tid)):
        if p == pre or p.startswith(pre + b"/"):
            return rep + p[len(pre):]
    for i, n in enumerate((b"/dev/stdin", b"/dev/stdout", b"/dev/stderr")):
        if p == n:
            return b"/proc/%d/fd/%d" % (tid, i)
    return p


class Bufs(object):
    """Reply buffers for a request finished off a worker thread."""

    def __init__(self):
        self.rbuf = ctypes.create_string_buffer(RESP.size)
        self.abuf = ctypes.create_string_buffer(ADDFD.size)
        self.sbuf = ctypes.create_string_buffer(128)  # struct statfs
        self.idv = ctypes.c_uint64(0)


class Request(object):
    __slots__ = ("w", "id", "tid", "nr", "a", "fds", "argv", "native")

    def __init__(self, w, f):
        self.w = w
        self.id = f[0]
        self.tid = f[1]
        self.nr = f[3]
        self.a = f[6:12]
        self.fds = []
        self.argv = None
        # R2 check mode: False once a path lies outside what the kernel
        # (Landlock) lets the command write, so the call is emulated.
        self.native = True

    def handle(self):
        h = HANDLERS.get(self.nr)
        try:
            try:
                if h is None or SUP.mode == "continue":
                    return self.cont()
                return h(self, *self.a)
            finally:
                for fd in self.fds:
                    os.close(fd)
        except Gone:
            return "gone"
        except Denied as e:
            return self.fail(e.code, "deny")
        except Err as e:
            return self.fail(e.code)
        except OSError as e:
            if DEBUG:
                import traceback
                sb_core.warn("nr %d: %s" % (self.nr, "".join(
                    traceback.format_exception(*sys.exc_info())[-3:])))
            return self.fail(e.errno or E.EIO)
        except Exception:
            SUP.bug(traceback.format_exc())
            return self.fail(E.EPERM, "bug")

    # -- replies
    def send(self, val, err, flags):
        RESP.pack_into(self.w.rbuf, 0, self.id, val, err, flags)
        return libc.ioctl(SUP.lfd, L(NOTIF_SEND), self.w.rbuf) == 0

    def cont(self):
        return "cont" if self.send(0, 0, USER_NOTIF_FLAG_CONTINUE) else "gone"

    def cont_valid(self):
        self.valid()
        return self.cont()

    def ok(self, val=0):
        return "emul" if self.send(val, 0, 0) else "gone"

    def fail(self, code, kind="err"):
        return kind if self.send(0, -code, 0) else "gone"

    def addfd(self, fd, cloexec, tmp=False):
        denied = False
        try:
            e = self.guard(fd, tmp) if SUP.guard else 0
            denied = e != 0
            if not denied:
                ADDFD.pack_into(self.w.abuf, 0, self.id, ADDFD_FLAG_SEND,
                                fd, 0, O_CLOEXEC if cloexec else 0)
                if libc.ioctl(SUP.lfd, L(NOTIF_ADDFD), self.w.abuf) >= 0:
                    return "emul"
                e = ctypes.get_errno()
                if e == E.ENOENT:
                    return "gone"
        finally:
            os.close(fd)
        return self.fail(e, "deny" if denied else "err")

    def guard(self, fd, tmp=False):
        """errno for an object the sandbox must not be handed, whatever
        path led to it (/dev/pts/N, /proc/PID/fd/N, a symlink to either),
        else 0.  The supervisor opens with its own rights, so it makes the
        checks a confined caller would need: a terminal that is not the
        sandbox's own, another process's private /proc files, a pipe or
        unlinked file the caller does not already hold."""
        try:
            st = os.fstat(fd)
        except OSError:
            return E.EACCES
        m = st.st_mode
        if stat.S_ISCHR(m):
            dev = tty_dev(fd)
            if dev is None:
                return 0
            if st.st_rdev == PTMX:
                SUP.ttys.add(dev)  # a new pair: its slave is the sandbox's
                return 0
            if dev in SUP.ttys:
                return 0
            return self.refuse("terminal %d:%d" % (os.major(dev),
                                                   os.minor(dev)))
        if st.st_dev == SUP.proc_dev:
            return self.guard_proc(fd, m)
        if stat.S_ISFIFO(m):
            anon = fs_type(fd, self.w.sbuf) == PIPEFS_MAGIC
        else:
            anon = stat.S_ISREG(m) and st.st_nlink == 0 and not tmp
        if anon and not self.holds(st):
            return self.refuse("pipe" if stat.S_ISFIFO(m)
                               else "unlinked file")
        return 0

    def guard_proc(self, fd, m):
        """/proc/PID/... of a process outside the sandbox: directories and
        the files ps reads, read-only; not mem, environ, fd/N and such."""
        try:
            link = os.readlink(b"/proc/self/fd/%d" % fd)
        except OSError:
            return E.EACCES
        parts = link.split(b"/")
        if len(parts) < 3 or parts[1] != b"proc" or not parts[2].isdigit():
            return 0
        if in_tree(int(parts[2])):
            return 0
        leaf = parts[-1]
        if stat.S_ISDIR(m):
            if leaf not in PROC_PRIVATE_DIRS:
                return 0
        elif leaf in PROC_PUBLIC and \
                (fcntl.fcntl(fd, fcntl.F_GETFL) & 3) == os.O_RDONLY:
            return 0
        return self.refuse(link.decode("ascii", "replace"))

    def holds(self, st):
        d = b"/proc/%d/fd/" % self.tid
        try:
            names = os.listdir(d)
        except OSError:
            return False
        for n in names:
            try:
                s = os.stat(d + n)
            except OSError:
                continue
            if s.st_ino == st.st_ino and s.st_dev == st.st_dev:
                return True
        return False

    def refuse(self, what):
        sb_core.warn("refused %s: it is outside the sandbox" % what)
        return E.EACCES

    def valid(self):
        self.w.idv.value = self.id
        if libc.ioctl(SUP.lfd, L(NOTIF_ID_VALID),
                      ctypes.byref(self.w.idv)) != 0:
            raise Gone()

    def sys(self, nr, *args):
        r = libc.syscall(L(nr), *args)
        if r < 0:
            raise Err(ctypes.get_errno())
        return r

    # -- target memory and state
    def readsome(self, addr, n):
        w = self.w
        w.liov.len = n
        w.riov.base = addr
        w.riov.len = n
        r = libc.process_vm_readv(L(self.tid), ctypes.byref(w.liov), L(1),
                                  ctypes.byref(w.riov), L(1), L(0))
        if r <= 0:
            raise Err(E.EFAULT)
        return ctypes.string_at(w.maddr, r)

    def mem(self, addr, n):
        if not addr:
            raise Err(E.EFAULT)
        d = self.readsome(addr, n)
        if len(d) != n:
            raise Err(E.EFAULT)
        return d

    def cstr(self, addr):
        if not addr:
            raise Err(E.EFAULT)
        out = b""
        while True:
            want = min(PAGE - (addr & (PAGE - 1)), PATH_MAX - len(out))
            d = self.readsome(addr, want)
            i = d.find(b"\0")
            if i >= 0:
                return out + d[:i]
            out += d
            if len(out) >= PATH_MAX:
                raise Err(E.ENAMETOOLONG)
            addr += len(d)

    def umask(self):
        fd = os.open(b"/proc/%d/status" % self.tid, os.O_RDONLY | O_CLOEXEC)
        try:
            d = os.read(fd, 1024)
        finally:
            os.close(fd)
        i = d.find(b"\nUmask:")
        if i < 0:
            return 0o022
        return int(d[i + 7:d.find(b"\n", i + 1)].strip(), 8)

    # -- path resolution
    def pinned(self, path, flags, dir_fd=None):
        fd = os.open(path, flags | O_CLOEXEC, dir_fd=dir_fd)
        self.fds.append(fd)
        return fd

    def resolve(self, p, flags, base=None):
        """Pin p as the caller would see it.  The kernel resolves for the
        supervisor, so any /proc/self on the way would be ours: try once
        with magic links forbidden and repin a plain /proc/self result
        (mine); only a magic link on the way costs a walk."""
        flags |= O_CLOEXEC
        try:
            fd = openat2(base, p, flags, RESOLVE_NO_MAGICLINKS)
        except OSError as e:
            if e.errno != E.ELOOP:
                raise
            o = self.walk(base, p, not flags & O_NOFOLLOW, [0])
            if flags & O_DIRECTORY and not stat.S_ISDIR(os.fstat(o).st_mode):
                raise Err(E.ENOTDIR)
            return o
        if fd is None:
            return self.mine(self.pinned(p, flags, base), flags)
        self.fds.append(fd)
        return self.mine(fd, flags)

    def proc_root(self, fd):
        st = os.fstat(fd)
        return st.st_dev == SUP.proc_dev and st.st_ino == 1

    def walk(self, fd, p, follow, hops):
        """Resolve p one component at a time: self and thread-self at the
        procfs root name the caller, link text is followed here, and only
        magic links (below /proc/PID, whose text cannot be followed) are
        left to the kernel."""
        if p[:1] == b"/" or fd is None:
            fd = SUP.rootfd
        parts = [c for c in p.split(b"/") if c and c != b"."]
        if not parts:
            return self.pinned(b".", O_PATH, fd)
        for i, c in enumerate(parts):
            if c in (b"self", b"thread-self") and self.proc_root(fd):
                if c == b"thread-self":
                    fd = self.pinned(b"%d/task" % self.tid, O_PATH, fd)
                c = b"%d" % self.tid
            n = self.pinned(c, O_PATH | O_NOFOLLOW, fd)
            st = os.fstat(n)
            if stat.S_ISLNK(st.st_mode) and (follow or i < len(parts) - 1):
                hops[0] += 1
                if hops[0] > 40:
                    raise Err(E.ELOOP)
                if st.st_dev == SUP.proc_dev and not self.proc_root(fd):
                    n = self.pinned(c, O_PATH, fd)
                else:
                    n = self.walk(fd, os.readlink(b"", dir_fd=n), True, hops)
            fd = n
        return fd

    def mine(self, o, flags):
        """The kernel resolves /proc/self as whoever opens it: here the
        supervisor, whether the path said so (/proc/./self) or a link did
        (/proc/mounts, /proc/net, /etc/mtab).  Repin such a result under
        the caller's own pid."""
        rp = self.realpath(o)
        sp = SUP.selfdir
        if rp != sp and not rp.startswith(sp + b"/"):
            return o
        t = self.tid
        rest = rp[len(sp):]
        if rest.startswith(b"/task/"):
            n = rest.find(b"/", 6)
            rest = b"/task/%d" % t + (rest[n:] if n > 0 else b"")
        return self.pinned(b"/proc/%d" % t + rest, flags)

    def realpath(self, fd):
        if fd == SUP.rootfd:
            return b"/"
        return os.readlink(b"/proc/self/fd/%d" % fd)

    def fd_dir(self, rp):
        t = self.tid
        return rp in (b"/proc/%d/fd" % t, b"/proc/%d/task/%d/fd" % (t, t))

    def base(self, dirfd, p):
        if p[:1] == b"/":
            return SUP.rootfd
        if dirfd == AT_FDCWD:
            link = b"/proc/%d/cwd" % self.tid
        elif dirfd < 0:
            raise Err(E.EBADF)
        else:
            link = b"/proc/%d/fd/%d" % (self.tid, dirfd)
        try:
            if SUP.host_paths:
                return self.host_dir(link)
            return self.pinned(link, O_PATH | O_DIRECTORY)
        except OSError as e:
            raise Err(E.EBADF if e.errno == E.ENOENT else e.errno)

    def host_path(self, link):
        """R1: the target's directories may be on its FUSE view, which only
        its own user namespace may use; the same path on the host is the
        same directory (the view passes through), so go there instead.
        What is opened is checked afterwards, so a rename in between can
        only make the call fail or read what the policy allows."""
        try:
            t = os.readlink(link)
        except OSError as e:
            raise Err(E.EBADF if e.errno == E.ENOENT else e.errno)
        if t[:1] != b"/":
            raise Err(E.ENOTDIR)
        return t

    def host_dir(self, link):
        t = self.host_path(link)
        return self.pinned(t.lstrip(b"/") or b".", O_PATH | O_DIRECTORY,
                           SUP.rootfd)

    def parent(self, base, p):
        d, name = split(p)
        if d:
            return self.resolve(d, O_PATH | O_DIRECTORY, base), name
        return base, name

    def at(self, dirfd, addr):
        p = self.cstr(addr)
        if not p:
            raise Err(E.ENOENT)
        p = rewrite(p, self.tid)
        return self.parent(self.base(dirfd, p), p)

    def relink(self, pfd, link):
        link = rewrite(link, self.tid)
        if not link:
            raise Err(E.ENOENT)
        return self.parent(SUP.rootfd if link[:1] == b"/" else pfd, link)

    def entry(self, pfd, name):
        return join(self.realpath(pfd), name.rstrip(b"/") or b".")

    def check(self, t):
        if SUP.guard and foreign_proc(t):
            raise Denied(self.refuse(t.decode("ascii", "replace")))
        if not SUP.gate(self, "write", t):
            raise Denied(E.EACCES)

    def check_read(self, t):
        if not SUP.gate(self, "read", t):
            raise Denied(E.EACCES)

    def check_obj(self, o):
        t = self.realpath(o)
        if t[:1] == b"/":
            self.check(t)
            self.kernel(t)

    def entry_op(self, dirfd, addr, new=False):
        """new: the call fails on an existing name anyway, so answer EEXIST
        without a question (mkdir -p probes every ancestor)."""
        pfd, name = self.at(s32(dirfd), addr)
        if new:
            try:
                os.lstat(name, dir_fd=pfd)
            except OSError:
                pass
            else:
                raise OSError(E.EEXIST, "exists")
        self.check(self.entry(pfd, name))
        self.kernel(self.entry(pfd, name), True)
        return pfd, name

    def kernel(self, t, entry=False):
        """R2 check mode: CONTINUE only what Landlock will allow; an
        approved write outside its grants is done here instead.  entry:
        the call makes, removes or renames t itself."""
        if SUP.kernel_ok is not None and not SUP.kernel_ok(t, entry):
            self.native = False

    def pin(self, pfd, name, follow):
        """O_PATH fd on the object, following final symlinks ourselves so
        every hop is resolved and checked under our control."""
        trail = name.endswith(b"/")
        name = name.rstrip(b"/") or b"."
        for _ in range(MAXSYMLINKS):
            if self.fd_dir(self.realpath(pfd)):
                return self.pinned(name, O_PATH, pfd)
            o = self.pinned(name, O_PATH | O_NOFOLLOW, pfd)
            st = os.fstat(o)
            if stat.S_ISLNK(st.st_mode) and (follow or trail):
                pfd, name = self.relink(pfd, os.readlink(name, dir_fd=pfd))
                trail = trail or name.endswith(b"/")
                name = name.rstrip(b"/") or b"."
                continue
            if trail and not stat.S_ISDIR(st.st_mode):
                raise Err(E.ENOTDIR)
            return o
        raise Err(E.ELOOP)

    def pin_path(self, dirfd, addr, follow, empty_ok=False):
        if empty_ok:
            p = self.cstr(addr)
            if not p:
                return self.pin_fd(dirfd)
        pfd, name = self.at(s32(dirfd), addr)
        o = self.pin(pfd, name, follow)
        self.check_obj(o)
        return o

    def pin_fd(self, fd):
        fd = s32(fd)
        if fd < 0:
            raise Err(E.EBADF)
        try:
            o = self.pinned(b"/proc/%d/fd/%d" % (self.tid, fd), O_PATH)
        except OSError as e:
            raise Err(E.EBADF if e.errno == E.ENOENT else e.errno)
        self.check_obj(o)
        return o

    # -- open
    def open_(self, dirfd, addr, fl, mode):
        if fl & O_PATH:
            return self.cont()
        if not fl & WRMASK:
            if SUP.trap_read:
                return self.open_read(dirfd, addr, fl)
            return self.cont()
        pfd, name = self.at(dirfd, addr)
        checked = None
        if CHECK:
            checked = self.entry(pfd, name)
            self.check(checked)
            self.kernel(checked)
            if self.native:
                return self.cont_valid()
        tmp = fl & O_TMPFILE_BIT
        um = self.umask() if fl & (O_CREAT | O_TMPFILE_BIT) else 0
        if name.endswith(b"/") and not tmp:
            return self.fail(self.trailing_errno(pfd, name, fl))
        name = name.rstrip(b"/") or b"."
        for _ in range(MAXSYMLINKS):
            rp = self.realpath(pfd)
            if self.fd_dir(rp):
                return self.open_magic(pfd, name, fl)
            p = join(rp, name)
            if p != checked:        # asked once already (check mode)
                self.check(p)
            if fl & O_RDWR:
                self.check_read(p)
            self.valid()
            try:
                fd = os.open(name, fl | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY,
                             mode & ~um, dir_fd=pfd)
            except OSError as e:
                if e.errno != E.ELOOP or fl & O_NOFOLLOW:
                    raise
                try:
                    link = os.readlink(name, dir_fd=pfd)
                except OSError:
                    raise Err(E.ELOOP)
                pfd, name = self.relink(pfd, link)
                name = name.rstrip(b"/") or b"."
                continue
            SUP.wrote(fd)
            return self.addfd(fd, fl & O_CLOEXEC, tmp)
        raise Err(E.ELOOP)

    def open_read(self, dirfd, addr, fl):
        """Open O_PATH through the target's own cwd or dirfd (the kernel
        resolves every hop), check where the object really is, then reopen
        that object.  The check is on what was opened, so a swapped symlink
        cannot slip past it."""
        if CHECK:
            if not SUP.gate_reads:
                return self.cont()
            pfd, name = self.at(dirfd, addr)
            self.check_read(self.entry(pfd, name))
            return self.cont_valid()
        p = self.cstr(addr)
        if not p:
            raise Err(E.ENOENT)
        p = rewrite(p, self.tid)
        viafd = base = None
        if p[:1] != b"/":
            if dirfd == AT_FDCWD:
                link = b"/proc/%d/cwd" % self.tid
            elif dirfd < 0:
                raise Err(E.EBADF)
            else:
                viafd = link = b"/proc/%d/fd/%d" % (self.tid, dirfd)
            if SUP.host_paths:
                link = self.host_path(link)
            try:
                base = self.pinned(link, O_PATH | O_DIRECTORY)
            except OSError as e:
                if e.errno == E.ENOENT and viafd and \
                        not os.path.lexists(viafd):
                    raise Err(E.EBADF)
                raise
        o = self.resolve(p, O_PATH | (fl & (O_NOFOLLOW | O_DIRECTORY)), base)
        if SUP.gate_reads:
            self.check_read(self.realpath(o))
        st = os.fstat(o)
        if stat.S_ISLNK(st.st_mode):
            raise Err(E.ELOOP)
        self.valid()
        flags = (fl & ~O_NOFOLLOW) | O_CLOEXEC | O_NOCTTY
        if stat.S_ISFIFO(st.st_mode) and not fl & O_NONBLOCK:
            return self.reopen_async(o, flags, fl & O_CLOEXEC)
        fd = os.open(via(o), flags)
        return self.addfd(fd, fl & O_CLOEXEC)

    def reopen_async(self, o, flags, cloexec):
        """A FIFO open waits for the other end: finish it on a thread of its
        own so one blocked target cannot stall the supervisor."""
        self.fds.remove(o)
        rq = Request.__new__(Request)
        rq.w, rq.id, rq.tid, rq.nr, rq.a, rq.fds = (
            Bufs(), self.id, self.tid, self.nr, self.a, [])

        def run():
            try:
                fd = os.open(via(o), flags)
            except OSError as e:
                rq.fail(e.errno or E.EIO)
                return
            finally:
                os.close(o)
            rq.addfd(fd, cloexec)
        t = threading.Thread(target=run)
        t.daemon = True
        t.start()
        return "fifo"

    def trailing_errno(self, pfd, name, fl):
        try:
            st = os.stat(name, dir_fd=pfd)
        except OSError as e:
            if e.errno == E.ENOENT and fl & O_CREAT:
                return E.EISDIR
            return e.errno
        return E.EISDIR if stat.S_ISDIR(st.st_mode) else E.ENOTDIR

    def open_magic(self, pfd, name, fl):
        """/proc/<tid>/fd/N reopens what the target already holds: pin it,
        check what it is, reopen our pinned copy."""
        o = self.pinned(name, O_PATH, pfd)
        self.check_obj(o)
        self.valid()
        fd = os.open(b"/proc/self/fd/%d" % o,
                     (fl & ~(O_NOFOLLOW | O_CREAT | O_EXCL))
                     | O_CLOEXEC | O_NOCTTY)
        return self.addfd(fd, fl & O_CLOEXEC)


def via(o):
    return b"/proc/self/fd/%d" % o


def h_openat(rq, d, p, fl, mode, *_):
    return rq.open_(s32(d), p, fl & 0xffffffff, mode & 0o7777)


def h_open(rq, p, fl, mode, *_):
    return rq.open_(AT_FDCWD, p, fl & 0xffffffff, mode & 0o7777)


def h_creat(rq, p, mode, *_):
    return rq.open_(AT_FDCWD, p, O_CREAT | O_WRONLY | O_TRUNC, mode & 0o7777)


def h_mkdirat(rq, d, p, mode, *_):
    pfd, name = rq.entry_op(d, p, new=True)
    if CHECK and rq.native:
        return rq.cont_valid()
    um = rq.umask()
    rq.valid()
    os.mkdir(name, mode & 0o1777 & ~um, dir_fd=pfd)
    return rq.ok()


def h_mknodat(rq, d, p, mode, dev, *_):
    pfd, name = rq.entry_op(d, p, new=True)
    if CHECK and rq.native:
        return rq.cont_valid()
    um = rq.umask()
    rq.valid()
    mode &= 0xffffffff
    os.mknod(name, stat.S_IFMT(mode) | (mode & 0o7777 & ~um),
             dev & 0xffffffff, dir_fd=pfd)
    return rq.ok()


def h_unlinkat(rq, d, p, fl, *_):
    if fl & ~AT_REMOVEDIR:
        raise Err(E.EINVAL)
    pfd, name = rq.entry_op(d, p)
    if CHECK and rq.native:
        return rq.cont_valid()
    rq.valid()
    if fl & AT_REMOVEDIR:
        os.rmdir(name, dir_fd=pfd)
    else:
        os.unlink(name, dir_fd=pfd)
    return rq.ok()


def h_renameat2(rq, od, op, nd, np_, fl, *_):
    p1, n1 = rq.entry_op(od, op)
    p2, n2 = rq.entry_op(nd, np_)
    if CHECK and rq.native:
        return rq.cont_valid()
    rq.valid()
    rq.sys(SYS_renameat2, L(p1), n1, L(p2), n2, L(fl & 0xffffffff))
    return rq.ok()


def h_symlinkat(rq, tp, nd, np_, *_):
    target = rq.cstr(tp)
    pfd, name = rq.entry_op(nd, np_, new=True)
    if CHECK and rq.native:
        return rq.cont_valid()
    rq.valid()
    os.symlink(target, name, dir_fd=pfd)
    return rq.ok()


def h_linkat(rq, od, op, nd, np_, fl, *_):
    if fl & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH):
        raise Err(E.EINVAL)
    if fl & AT_EMPTY_PATH:
        raise Err(E.ENOENT)
    follow = bool(fl & AT_SYMLINK_FOLLOW)
    # The source must be writable too, or a hard link would carry an outside
    # file into an allowed directory.
    if follow:
        o = rq.pin_path(od, op, True)
    else:
        p1, n1 = rq.entry_op(od, op)
    p2, n2 = rq.entry_op(nd, np_)
    if CHECK and rq.native:
        return rq.cont_valid()
    rq.valid()
    if follow:
        os.link(via(o), n2, dst_dir_fd=p2, follow_symlinks=True)
    else:
        os.link(n1, n2, src_dir_fd=p1, dst_dir_fd=p2, follow_symlinks=False)
    return rq.ok()


def h_fchmodat(rq, d, p, mode, *_):
    o = rq.pin_path(d, p, True)
    if CHECK:
        return rq.cont_valid()
    rq.valid()
    os.chmod(via(o), mode & 0o7777)
    return rq.ok()


def h_fchmod(rq, fd, mode, *_):
    o = rq.pin_fd(fd)
    if CHECK:
        return rq.cont_valid()
    rq.valid()
    os.chmod(via(o), mode & 0o7777)
    return rq.ok()


def chown_obj(rq, o, uid, gid):
    if CHECK:
        return rq.cont_valid()
    rq.valid()
    rq.sys(SYS_fchownat, L(o), b"", L(uid & 0xffffffff), L(gid & 0xffffffff),
           L(AT_EMPTY_PATH))
    return rq.ok()


def h_fchownat(rq, d, p, uid, gid, fl, *_):
    o = rq.pin_path(d, p, not fl & AT_SYMLINK_NOFOLLOW, fl & AT_EMPTY_PATH)
    return chown_obj(rq, o, uid, gid)


def h_fchown(rq, fd, uid, gid, *_):
    return chown_obj(rq, rq.pin_fd(fd), uid, gid)


def h_truncate(rq, p, length, *_):
    o = rq.pin_path(AT_FDCWD, p, True)
    if CHECK and rq.native:
        return rq.cont_valid()
    rq.valid()
    os.truncate(via(o), length - (1 << 64) if length >> 63 else length)
    return rq.ok()


def h_utimensat(rq, d, p, tp, fl, *_):
    if p:
        o = rq.pin_path(d, p, not fl & AT_SYMLINK_NOFOLLOW,
                        fl & AT_EMPTY_PATH)
    else:
        o = rq.pin_fd(d)
    times = rq.mem(tp, 32) if tp else None
    if CHECK:
        return rq.cont_valid()
    rq.valid()
    rq.sys(SYS_utimensat, L(o), b"", times, L(AT_EMPTY_PATH))
    return rq.ok()


def h_fallback_path(rq, d, p, follow):
    """Not emulated yet: check, then let the kernel act (raceable)."""
    pfd, name = rq.at(s32(d), p)
    rq.check(rq.entry(pfd, name))
    rq.valid()
    rq.cont()
    return "fallback"


def h_fallback_fd(rq, fd):
    rq.pin_fd(fd)
    rq.valid()
    rq.cont()
    return "fallback"


def read_argv(rq, addr, limit=16):
    """The argv the target is about to exec, for the question only."""
    out = []
    try:
        for i in range(limit):
            p = struct.unpack("=Q", rq.mem(addr + 8 * i, 8))[0]
            if not p:
                break
            out.append(os.fsdecode(rq.cstr(p)[:512]))
    except Err:
        pass
    return out


def h_exec(rq, *a):
    """Resolve what will run, ask when policy says so (a file written in
    this session always asks), then let the kernel exec.  The kernel walks
    the path again after our check, so this gate alone is raceable; R2's
    Landlock domain bounds it and R1's view does the same for files."""
    at = rq.nr == SYSCALLS["execveat"]
    try:
        if at and a[4] & AT_EMPTY_PATH and not rq.cstr(a[1]):
            magic = b"/proc/%d/fd/%d" % (rq.tid, s32(a[0]))
            o = rq.pinned(magic, O_PATH)
            if SUP.host_paths:
                try:
                    os.fstat(o)
                except OSError:         # on the target's FUSE view
                    o = rq.pinned(rq.host_path(magic), O_PATH)
        else:
            pfd, name = rq.at(s32(a[0]) if at else AT_FDCWD,
                              a[1] if at else a[0])
            follow = not (at and a[4] & AT_SYMLINK_NOFOLLOW)
            o = rq.pin(pfd, name, follow)
        t = rq.realpath(o)
        st = os.fstat(o)
    except (Err, OSError) as e:
        code = e.code if isinstance(e, Err) else (e.errno or E.EIO)
        if code in EXEC_KERNEL_FAILS:   # it fails there just the same
            return rq.cont()
        # Anything else means we cannot see what would run: refuse
        # rather than let an unchecked (possibly fresh) file through.
        if DEBUG:
            sb_core.warn("exec: cannot inspect target (%r); refused" % (e,))
        return rq.fail(code if code == E.EACCES else E.EACCES, "deny")
    rq.argv = read_argv(rq, a[2] if at else a[1])
    if SUP.log_exec:
        SUP.execs.append(t)
    if t in SUP.exec_files or any(t.startswith(d) for d in SUP.fuse_exec):
        return rq.cont_valid()
    if not SUP.gate(rq, "exec", t, SUP.fresh(st)):
        return rq.fail(E.EACCES, "deny")
    return rq.cont_valid()


# -- other processes ------------------------------------------------------
def procs():
    """{pid: (ppid, pgrp)} for every process in /proc now."""
    out = {}
    for n in os.listdir(b"/proc"):
        if n.isdigit():
            try:
                f = stat_fields(b"/proc/" + n + b"/stat")
                out[int(n)] = (int(f[1]), int(f[2]))
            except (OSError, IOError, ValueError, IndexError):
                pass
    return out


def tree(ps):
    """The command's processes among ps (in_tree for all at once)."""
    kids = {}
    for p, (pp, _g) in ps.items():
        kids.setdefault(pp, []).append(p)
    out, todo = set(), [SUP.root] + kids.get(SUP.pid, [])
    while todo:
        p = todo.pop()
        if p not in out and p != SUP.pid:
            out.add(p)
            todo.extend(kids.get(p, ()))
    return out


def pgrp_of(tid):
    return int(stat_fields(b"/proc/%d/stat" % tid)[2])


def tgid_of(tid):
    with open(b"/proc/%d/status" % tid, "rb") as f:
        for line in f:
            if line.startswith(b"Tgid:"):
                return int(line.split()[1])
    raise Err(E.ESRCH)


def reach(pid):
    """0 when pid (a process or thread) is the command's own; else what
    the kernel says of one it may not touch (EPERM) or of none (ESRCH)."""
    if pid > 0 and in_tree(pid):
        return 0
    return E.EPERM if os.path.exists(b"/proc/%d" % pid) else E.ESRCH


def group_reach(g):
    """(errno, members of process group g that are the command's own):
    errno is 0 only when the whole group is."""
    ps = procs()
    mine = tree(ps)
    members = [p for p, (_pp, pg) in ps.items() if pg == g]
    own = [p for p in members if p in mine]
    if not members:
        return E.ESRCH, own
    return (0 if len(own) == len(members) else E.EPERM), own


def refuse_proc(rq, what, e):
    """Fail the call; say so once per call and target (bash retries)."""
    if e == E.EPERM:
        SUP.ndenied += 1
        key = (rq.nr, what)
        if key not in SUP.warned:
            SUP.warned.add(key)
            sb_core.warn("refused %s on %s: it is outside the sandbox" % (
                NAMES.get(rq.nr, str(rq.nr)), what))
    return rq.fail(e, "deny" if e == E.EPERM else "err")


def comm(pid):
    try:
        with open(b"/proc/%d/comm" % pid, "rb") as f:
            return f.read().strip().decode("ascii", "replace")
    except (OSError, IOError):
        return "?"


def h_pids(*idx):
    """A handler for calls whose arguments idx name a process or thread.
    A 0 first means the caller; negatives are the kernel's to refuse."""
    def h(rq, *a):
        for i in idx:
            pid = s32(a[i])
            if pid < 0 or (pid == 0 and i == idx[0]):
                continue
            e = reach(pid)
            if e:
                return refuse_proc(rq, "pid %d (%s)" % (pid, comm(pid)), e)
        return rq.cont()
    return h


def h_kill(rq, pid, sig, *_):
    """kill(2): one process is checked; a group is let through when all
    of it is the command's, else signalled member by member, ours only;
    kill(-1) means every process of the user and is always narrowed."""
    pid, sig = s32(pid), s32(sig)
    if pid > 0:
        e = reach(pid)
        if e:
            return refuse_proc(rq, "pid %d (%s)" % (pid, comm(pid)), e)
        return rq.cont()
    if pid == -1:
        me = tgid_of(rq.tid)
        who = [p for p in tree(procs()) if p != me]
        what = "every process"
    else:
        g = -pid if pid else pgrp_of(rq.tid)
        e, who = group_reach(g)
        if not e:
            return rq.cont()
        what = "process group %d" % g
        if not who:
            return refuse_proc(rq, what, e)
    key = (rq.nr, what)
    if key not in SUP.warned:
        SUP.warned.add(key)
        sb_core.warn("kill %s: only the sandbox's own processes signalled"
                     % what)
    rq.valid()
    sent, err = 0, E.ESRCH
    for p in who:
        try:
            os.kill(p, sig)
            sent += 1
        except OSError as x:
            err = x.errno
    return rq.ok(0) if sent else rq.fail(err)


def h_prio(rq, which, who, proc, pgrp, user):
    """setpriority/ioprio_set: a process or group of the command's own;
    never 'every process of this user'."""
    which, who = s32(which), s32(who)
    if which == proc:
        if who == 0:
            return rq.cont()
        e, what = reach(who), "pid %d (%s)" % (who, comm(who))
    elif which == pgrp:
        g = who or pgrp_of(rq.tid)
        e, what = group_reach(g)[0], "process group %d" % g
    elif which == user:
        e, what = E.EPERM, "every process of uid %d" % (who or os.getuid())
    else:
        return rq.cont()
    return refuse_proc(rq, what, e) if e else rq.cont()


def h_perf(rq, attr, pid, cpu, gfd, flags, *_):
    """perf_event_open: the caller or its own tree.  Not a whole CPU
    (pid -1: every process on it) nor a cgroup (pid is then an fd)."""
    pid = s32(pid)
    if flags & PERF_FLAG_PID_CGROUP or pid == -1:
        refuse_proc(rq, "a cgroup or every process on a CPU", E.EPERM)
        return "deny"
    if pid <= 0:
        return rq.cont()
    e = reach(pid)
    return refuse_proc(rq, "pid %d (%s)" % (pid, comm(pid)), e) if e \
        else rq.cont()


def pidfd_target(fd):
    """The pid a pidfd or /proc/PID directory fd names; None if neither."""
    try:
        with open("/proc/self/fdinfo/%d" % fd, "rb") as f:
            for line in f:
                if line.startswith(b"Pid:"):
                    return int(line.split()[1])
        st = os.fstat(fd)
        if st.st_dev == SUP.proc_dev and stat.S_ISDIR(st.st_mode):
            t = os.readlink("/proc/self/fd/%d" % fd)
            if t.startswith("/proc/") and t[6:].isdigit():
                return int(t[6:])
    except (OSError, IOError, ValueError, IndexError):
        pass
    return None


def h_pidfd_signal(rq, pfd, sig, info, flags, *_):
    """Never CONTINUE on an fd number: another thread could dup2 a pidfd
    of an outside process over it between our look and the kernel's.  We
    take our own copy of the object, check whom it names and send
    through the copy.  (With a thread that unshared its fd table the copy
    may come from the leader's: it is still checked, so no escape.)"""
    p = rq.sys(SYSCALLS["pidfd_open"], L(tgid_of(rq.tid)), L(0))
    try:
        fd = rq.sys(SYSCALLS["pidfd_getfd"], L(p), L(s32(pfd)), L(0))
    finally:
        os.close(p)
    rq.fds.append(fd)
    pid = pidfd_target(fd)
    if pid is not None:
        if pid <= 0:
            return rq.fail(E.ESRCH)
        e = reach(pid)
        if e:
            return refuse_proc(rq, "pid %d (%s)" % (pid, comm(pid)), e)
    buf = ctypes.create_string_buffer(rq.mem(info, 128)) if info else None
    rq.valid()
    if libc.syscall(L(SYSCALLS["pidfd_send_signal"]), L(fd), L(s32(sig)),
                    buf, L(flags & 0xffffffff)) < 0:
        return rq.fail(ctypes.get_errno())
    return rq.ok(0)


# -- sockets --------------------------------------------------------------
# A server the user runs (tmux, screen, ssh-agent, the D-Bus session bus,
# VS Code's ipc) acts for the user with no sandbox around it: one connect
# and it runs whatever the command asks.  An AF_UNIX server may be reached
# only if the command bound it or if any local user could reach it (a
# world-writable socket of another owner, as system services have).
# connect and bind are done here, on our own copy of the socket and with
# the address read once, so neither the fd number nor the caller's memory
# can be swapped after the check.
def sock_copy(rq, fd):
    p = rq.sys(SYSCALLS["pidfd_open"], L(tgid_of(rq.tid)), L(0))
    try:
        s = rq.sys(SYSCALLS["pidfd_getfd"], L(p), L(s32(fd)), L(0))
    finally:
        os.close(p)
    rq.fds.append(s)
    return s


def sock_domain(s):
    v, n = ctypes.c_int(0), ctypes.c_uint32(4)
    if libc.getsockopt(L(s), L(SOL_SOCKET), L(SO_DOMAIN), ctypes.byref(v),
                       ctypes.byref(n)) != 0:
        raise Err(ctypes.get_errno())
    return v.value


def sock_addr(rq, addr, alen):
    n = alen & 0xffffffff
    if n > 128:
        raise Err(E.EINVAL)
    return rq.mem(addr, n) if n else b""


def sock_call(name, s, raw):
    """errno of connect or bind of our copy s to raw; 0 on success."""
    buf = ctypes.create_string_buffer(raw, len(raw)) if raw else None
    if libc.syscall(L(SYSCALLS[name]), L(s), buf, L(len(raw))) < 0:
        return ctypes.get_errno()
    return 0


def sock_name(s):
    buf, n = ctypes.create_string_buffer(128), ctypes.c_uint32(128)
    if libc.getsockname(L(s), buf, ctypes.byref(n)) != 0:
        return b""
    return buf.raw[2:min(n.value, 128)]


def sock_file(s):
    """(st_dev, st_ino & 0xffffffff) of the file a bound AF_UNIX socket
    made, asked of the kernel by the socket itself (sock_diag): a lookup
    by path could find whatever another thread renamed there since."""
    req = struct.pack("=BBHIIIII", AF_UNIX, 0, 0, 0xffffffff,
                      os.fstat(s).st_ino & 0xffffffff, UDIAG_SHOW_VFS,
                      0xffffffff, 0xffffffff)
    n = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM,
                      NETLINK_SOCK_DIAG)
    try:
        n.send(struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY,
                           1, 1, 0) + req)
        data = n.recv(8192)
    finally:
        n.close()
    ln, typ = struct.unpack_from("=IH", data)
    end, off = min(ln, len(data)), 32
    while typ == SOCK_DIAG_BY_FAMILY and off + 12 <= end:
        alen, atyp = struct.unpack_from("=HH", data, off)
        if alen < 4:
            break
        if atyp == UNIX_DIAG_VFS:
            ino, dev = struct.unpack_from("=II", data, off + 4)
            return os.makedev(dev >> 20, dev & 0xfffff), ino
        off += (alen + 3) & ~3
    return None


def note_bound(s, at=None):
    """Remember a socket the command bound, as its own to reach, by the
    (st_dev, ino) that stat will give its file.  sock_diag reports the
    superblock's device, which is not what stat says on a btrfs subvolume
    or overlayfs; so the file is stat'ed in its pinned directory (at) and
    trusted only if that is the inode the kernel named."""
    name = sock_name(s)
    if name[:1] == b"\0":
        SUP.abstract[name] = os.fstat(s).st_ino
    elif name:
        try:
            f = sock_file(s)
        except (OSError, struct.error):
            f = None
        if f is None:
            if "sock_diag" not in SUP.warned:
                SUP.warned.add("sock_diag")
                sb_core.warn("cannot tell which file a socket was bound "
                             "to (no sock_diag): the command cannot "
                             "connect to its own path sockets")
        else:
            SUP.bound.add(stat_dev(f, at))


def stat_dev(f, at):
    if at is None:
        return f
    try:
        st = os.stat(at[1], dir_fd=at[0], follow_symlinks=False)
    except OSError:
        return f
    if stat.S_ISSOCK(st.st_mode) and st.st_ino & 0xffffffff == f[1]:
        return st.st_dev, f[1]
    return f


def abstract_held(name, ino):
    """Does our socket ino still hold abstract name?  Once it is closed
    anyone may bind the name, a server outside the sandbox included."""
    want = b"@" + name[1:].replace(b"\0", b"@")
    with open("/proc/net/unix", "rb") as f:
        for line in f:
            parts = line.split(None, 7)
            if len(parts) == 8 and parts[6] == b"%d" % ino:
                return parts[7].rstrip(b"\n") == want
    return False


def shown(b):
    return b.replace(b"\0", b"@").decode("ascii", "replace")


def sock_gate(rq, key, what):
    """A server outside the sandbox: --connect allows it, --sockets ask
    asks, otherwise EACCES, as for a socket file one may not write.  The
    refusal is said once per call and target (clients retry)."""
    if SUP.gate(rq, "connect", key):
        return
    k = (rq.nr, key)
    if k not in SUP.warned:
        SUP.warned.add(k)
        sb_core.warn("refused %s to %s: a server outside the sandbox" % (
            NAMES.get(rq.nr, str(rq.nr)), what))
    raise Denied(E.EACCES)


def reachable(st):
    if (st.st_dev, st.st_ino & 0xffffffff) in SUP.bound:
        return True
    return st.st_uid != SUP.uid and bool(st.st_mode & stat.S_IWOTH)


def unix_dest(rq, raw):
    """The address to give the kernel for an AF_UNIX destination the
    command may reach: a path becomes our pinned copy of the object
    (/proc/self/fd/N), so a rename after the check cannot redirect it.
    Asks or raises Denied for a server outside the sandbox."""
    if len(raw) <= 2 or struct.unpack_from("=H", raw)[0] != AF_UNIX:
        return raw              # unnamed or malformed: the kernel answers
    if len(raw) > SUN_LEN:
        raise Err(E.EINVAL)
    name = raw[2:]
    if name[:1] == b"\0":
        ino = SUP.abstract.get(name)
        if ino is not None and abstract_held(name, ino):
            return raw
        sock_gate(rq, b"@" + name[1:],
                    "abstract socket @" + shown(name[1:]))
        return raw
    p = rewrite(name.split(b"\0", 1)[0], rq.tid)
    o = rq.resolve(p, O_PATH, rq.base(AT_FDCWD, p))
    st = os.fstat(o)
    if stat.S_ISSOCK(st.st_mode) and not reachable(st):
        real = rq.realpath(o)
        sock_gate(rq, real, "socket " + shown(real))
    return struct.pack("=H", AF_UNIX) + b"/proc/self/fd/%d\0" % o


def h_connect(rq, fd, addr, alen, *_):
    s = sock_copy(rq, fd)
    raw = sock_addr(rq, addr, alen)
    if sock_domain(s) == AF_UNIX:
        raw = unix_dest(rq, raw)
    rq.valid()
    wait = not fcntl.fcntl(s, fcntl.F_GETFL) & os.O_NONBLOCK
    if wait:
        SUP.park()
    try:
        e = sock_call("connect", s, raw)
    finally:
        if wait:
            SUP.unpark()
    return rq.fail(e) if e else rq.ok(0)


def h_bind(rq, fd, addr, alen, *_):
    """A path bind makes a file, which no open or mknod of ours saw: gate
    it as a write and make it here, in the pinned directory.  (The name
    the socket reports is then that last component.)"""
    s = sock_copy(rq, fd)
    raw = sock_addr(rq, addr, alen)
    unix = sock_domain(s) == AF_UNIX
    at = None
    if unix and len(raw) > 2 and raw[2:3] != b"\0" and \
            struct.unpack_from("=H", raw)[0] == AF_UNIX:
        if len(raw) > SUN_LEN:
            raise Err(E.EINVAL)
        p = rewrite(raw[2:].split(b"\0", 1)[0], rq.tid)
        pfd, leaf = rq.parent(rq.base(AT_FDCWD, p), p)
        try:
            os.lstat(leaf, dir_fd=pfd)
        except OSError:
            pass
        else:
            raise Err(E.EADDRINUSE)
        rq.check(rq.entry(pfd, leaf))
        um = rq.umask()
        rq.valid()
        sun = struct.pack("=H", AF_UNIX) + leaf + b"\0"
        e = rq.w.in_dir(pfd, um, lambda: sock_call("bind", s, sun))
        at = pfd, leaf
    else:
        rq.valid()
        e = sock_call("bind", s, raw)
    if e:
        return rq.fail(e)
    if unix:
        note_bound(s, at)
    return rq.ok(0)


def unix_check(rq, fd, raws):
    """A datagram's destination is checked, then the call goes on: a
    racing thread could still redirect it (TOCTOU).  Streams take no
    address here; their connect is done by us."""
    s = sock_copy(rq, fd)
    if sock_domain(s) == AF_UNIX:
        for raw in raws:
            unix_dest(rq, raw)
    return rq.cont_valid()


def h_sendto(rq, fd, buf, n, flags, addr, alen):
    return unix_check(rq, fd, [sock_addr(rq, addr, alen)])


def h_sendmsg(rq, fd, msg, *_):
    name, nlen = struct.unpack("=QI", rq.mem(msg, 12))
    if not name or not nlen:
        return rq.cont()
    return unix_check(rq, fd, [sock_addr(rq, name, nlen)])


def h_sendmmsg(rq, fd, vec, vlen, *_):
    raws = []
    for i in range(min(vlen & 0xffffffff, 1024)):
        name, nlen = struct.unpack("=QI", rq.mem(vec + 64 * i, 12))
        if name and nlen:
            raws.append(sock_addr(rq, name, nlen))
    return unix_check(rq, fd, raws) if raws else rq.cont()


H = SYSCALLS
HANDLERS = {
    H["openat"]: h_openat,
    H["open"]: h_open,
    H["creat"]: h_creat,
    H["mkdirat"]: h_mkdirat,
    H["mkdir"]: lambda rq, p, m, *_: h_mkdirat(rq, AT_FDCWD, p, m),
    H["mknodat"]: h_mknodat,
    H["mknod"]: lambda rq, p, m, dev, *_: h_mknodat(rq, AT_FDCWD, p, m, dev),
    H["unlinkat"]: h_unlinkat,
    H["unlink"]: lambda rq, p, *_: h_unlinkat(rq, AT_FDCWD, p, 0),
    H["rmdir"]: lambda rq, p, *_: h_unlinkat(rq, AT_FDCWD, p, AT_REMOVEDIR),
    H["renameat2"]: h_renameat2,
    H["renameat"]: lambda rq, a, b, c, d, *_: h_renameat2(rq, a, b, c, d, 0),
    H["rename"]: lambda rq, a, b, *_: h_renameat2(rq, AT_FDCWD, a,
                                                  AT_FDCWD, b, 0),
    H["symlinkat"]: h_symlinkat,
    H["symlink"]: lambda rq, t, p, *_: h_symlinkat(rq, t, AT_FDCWD, p),
    H["linkat"]: h_linkat,
    H["link"]: lambda rq, a, b, *_: h_linkat(rq, AT_FDCWD, a, AT_FDCWD, b, 0),
    H["fchmodat"]: h_fchmodat,
    H["chmod"]: lambda rq, p, m, *_: h_fchmodat(rq, AT_FDCWD, p, m),
    H["fchmod"]: h_fchmod,
    H["fchownat"]: h_fchownat,
    H["chown"]: lambda rq, p, u, g, *_: h_fchownat(rq, AT_FDCWD, p, u, g, 0),
    H["lchown"]: lambda rq, p, u, g, *_: h_fchownat(
        rq, AT_FDCWD, p, u, g, AT_SYMLINK_NOFOLLOW),
    H["fchown"]: h_fchown,
    H["truncate"]: h_truncate,
    H["utimensat"]: h_utimensat,
    H["utime"]: lambda rq, p, *_: h_fallback_path(rq, AT_FDCWD, p, True),
    H["utimes"]: lambda rq, p, *_: h_fallback_path(rq, AT_FDCWD, p, True),
    H["futimesat"]: lambda rq, d, p, *_: h_fallback_path(rq, d, p, True),
    H["setxattr"]: lambda rq, p, *_: h_fallback_path(rq, AT_FDCWD, p, True),
    H["lsetxattr"]: lambda rq, p, *_: h_fallback_path(rq, AT_FDCWD, p, False),
    H["removexattr"]: lambda rq, p, *_: h_fallback_path(rq, AT_FDCWD, p,
                                                        True),
    H["lremovexattr"]: lambda rq, p, *_: h_fallback_path(rq, AT_FDCWD, p,
                                                         False),
    H["fsetxattr"]: lambda rq, fd, *_: h_fallback_fd(rq, fd),
    H["fremovexattr"]: lambda rq, fd, *_: h_fallback_fd(rq, fd),
    H["execve"]: h_exec,
    H["execveat"]: h_exec,
    H["kill"]: h_kill,
    H["tkill"]: h_pids(0),
    H["tgkill"]: h_pids(0, 1),
    H["rt_sigqueueinfo"]: h_pids(0),
    H["rt_tgsigqueueinfo"]: h_pids(0, 1),
    H["pidfd_send_signal"]: h_pidfd_signal,
    H["setpriority"]: lambda rq, which, who, *_: h_prio(
        rq, which, who, PRIO_PROCESS, PRIO_PGRP, PRIO_USER),
    H["ioprio_set"]: lambda rq, which, who, *_: h_prio(
        rq, which, who, IOPRIO_PROCESS, IOPRIO_PGRP, IOPRIO_USER),
    H["process_vm_readv"]: h_pids(0),
    H["kcmp"]: h_pids(0, 1),
    H["perf_event_open"]: h_perf,
    H["connect"]: h_connect,
    H["bind"]: h_bind,
    H["sendto"]: h_sendto,
    H["sendmsg"]: h_sendmsg,
    H["sendmmsg"]: h_sendmmsg,
}
for _n in PROC_SELF0:
    HANDLERS[H[_n]] = h_pids(0)


# -- BPF filter -----------------------------------------------------------
LD, JEQ, JGE, JSET, RET = 0x20, 0x15, 0x35, 0x45, 0x06


def arg_lo(i):
    return 16 + 8 * i


def assemble(prog):
    pos, n = {}, 0
    for x in prog:
        if isinstance(x, str):
            pos[x] = n
        else:
            n += 1
    out, i = [], 0
    for x in prog:
        if isinstance(x, str):
            continue
        code, k, jt, jf = x
        offs = []
        for t in (jt, jf):
            d = 0 if t is None else pos[t] - (i + 1)
            if not 0 <= d < 256:
                raise ValueError("jump out of range")
            offs.append(d)
        out.append(struct.pack("=HBBI", code, offs[0], offs[1],
                               k & 0xffffffff))
        i += 1
    return out


def build_filter(action, trap_exec, trap_read=False, trap_files=True):
    P = []

    def ins(code, k, jt=None, jf=None):
        P.append((code, k, jt, jf))

    notify = (list(NOTIFY_ALWAYS) if trap_files else []) + (
        list(EXEC) if trap_exec else [])
    ins(LD, 4)
    ins(JEQ, AUDIT_ARCH_X86_64, None, "kill")
    ins(LD, 0)
    ins(JGE, X32_BIT, "enosys")
    for n in DENY_ENOSYS:
        ins(JEQ, SYSCALLS[n], "enosys")
    for n in DENY_EPERM:
        ins(JEQ, SYSCALLS[n], "eperm")
    ins(JEQ, SYSCALLS["openat"], "openat")
    ins(JEQ, SYSCALLS["open"], "open")
    ins(JEQ, SYSCALLS["ioctl"], "ioctl")
    ins(JEQ, SYSCALLS["clone"], "ns")
    ins(JEQ, SYSCALLS["unshare"], "ns")
    for n in notify:
        ins(JEQ, SYSCALLS[n], "notify")
    for n in PROC_SELF0:
        ins(JEQ, SYSCALLS[n], "self0")
    for n in PROC_CALLS + NET_CALLS:
        ins(JEQ, SYSCALLS[n], "notify")
    ins(JEQ, SYSCALLS["sendto"], "sendto")
    ins(RET, RET_ALLOW)
    for lab, arg in (("self0", 0), ("sendto", 4)):
        P.append(lab)           # 64-bit arg == 0: allow
        ins(LD, arg_lo(arg))
        ins(JEQ, 0, None, "notify")
        ins(LD, arg_lo(arg) + 4)
        ins(JEQ, 0, "allow", "notify")
    # O_PATH grants no access to content and drops every other flag.
    for lab, arg in (("openat", 2), ("open", 1)):
        P.append(lab)
        ins(LD, arg_lo(arg))
        if not trap_files and not trap_read:
            ins(RET, RET_ALLOW)
        elif trap_read and not trap_files:
            # R1: write opens go to the kernel, which sends them to the
            # FUSE gate or fails them on the read-only view.
            ins(JSET, O_PATH, "allow")
            ins(JSET, WRMASK, "allow", "notify")
        elif trap_read:
            ins(JSET, O_PATH, "allow", "notify")
        else:
            ins(JSET, O_PATH, "allow")
            ins(JSET, WRMASK, "notify", "allow")
    P.append("ioctl")
    ins(LD, arg_lo(1))
    ins(JEQ, TIOCSTI, "eperm")
    ins(JEQ, TIOCLINUX, "eperm", "allow")
    P.append("ns")
    ins(LD, arg_lo(0))
    ins(JSET, CLONE_NEWUSER, "eperm", "allow")
    P.append("allow")
    ins(RET, RET_ALLOW)
    P.append("notify")
    ins(RET, action)
    P.append("eperm")
    ins(RET, RET_ERRNO | E.EPERM)
    P.append("enosys")
    ins(RET, RET_ERRNO | E.ENOSYS)
    P.append("kill")
    ins(RET, RET_KILL_PROCESS)
    return assemble(P)


def install_filter(insns):
    code = ctypes.create_string_buffer(b"".join(insns))
    fprog = ctypes.create_string_buffer(
        struct.pack("=HxxxxxxQ", len(insns), ctypes.addressof(code)))
    if libc.prctl(PR_SET_NO_NEW_PRIVS, L(1), L(0), L(0), L(0)) != 0:
        raise OSError(ctypes.get_errno(), "prctl(NO_NEW_PRIVS)")
    fd = libc.syscall(L(SYS_seccomp), L(SECCOMP_SET_MODE_FILTER),
                      L(SECCOMP_FILTER_FLAG_NEW_LISTENER), fprog)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "seccomp(SET_MODE_FILTER)")
    return fd


def addfd_send(lfd):
    """Whether the kernel takes SECCOMP_ADDFD_FLAG_SEND (5.14+), which an
    emulated open needs to install its fd and answer in one step; without
    it every emulated open fails with EINVAL, the dynamic loader's first.
    The kernel checks the flags before the source fd, so a source of -1
    gets EBADF where SEND is known and EINVAL where it is not, and no
    notification is touched.  LVSB_NO_ADDFD_SEND=1 says no on any kernel,
    so tests can see the refusal."""
    if os.environ.get("LVSB_NO_ADDFD_SEND"):
        return False
    buf = ctypes.create_string_buffer(ADDFD.size)
    ADDFD.pack_into(buf, 0, 0, ADDFD_FLAG_SEND, 0xffffffff, 0, 0)
    if libc.ioctl(L(lfd), L(NOTIF_ADDFD), buf) >= 0:
        return True
    return ctypes.get_errno() != E.EINVAL


# -- supervisor -----------------------------------------------------------
class Worker(threading.Thread):
    def __init__(self, idx):
        threading.Thread.__init__(self, name="sbx-%d" % idx)
        self.daemon = True
        self.nbuf = ctypes.create_string_buffer(NOTIF.size)
        self.rbuf = ctypes.create_string_buffer(RESP.size)
        self.abuf = ctypes.create_string_buffer(ADDFD.size)
        self.sbuf = ctypes.create_string_buffer(128)  # struct statfs
        self.idv = ctypes.c_uint64(0)
        self.mbuf = ctypes.create_string_buffer(PAGE)
        self.maddr = ctypes.addressof(self.mbuf)
        self.liov = Iovec(self.maddr, 0)
        self.riov = Iovec(None, 0)
        self.stats = {}
        self.own_fs = False

    def in_dir(self, dfd, um, fn):
        """fn() with dfd as cwd and um as umask: bind() makes its file
        relative to both, which threads share until one unshares them."""
        if not self.own_fs:
            if libc.unshare(L(CLONE_FS)) != 0:
                raise Err(ctypes.get_errno())
            self.own_fs = True
        old = os.umask(um)
        try:
            os.fchdir(dfd)
            return fn()
        finally:
            os.umask(old)
            os.chdir("/")

    def run(self):
        lfd = L(SUP.lfd)
        recv = L(NOTIF_RECV)
        nbuf = self.nbuf
        stats = self.stats
        clock = time.perf_counter
        while True:
            ctypes.memset(nbuf, 0, NOTIF.size)
            if libc.ioctl(lfd, recv, nbuf) != 0:
                e = ctypes.get_errno()
                if e in (E.EINTR, E.ENOENT):
                    continue
                SUP.bug("NOTIF_RECV: %s" % os.strerror(e))
                return
            t0 = clock()
            f = NOTIF.unpack(nbuf.raw)
            outcome = Request(self, f).handle()
            dt = clock() - t0
            key = (f[3], outcome)
            s = stats.get(key)
            if s is None:
                stats[key] = [1, dt]
            else:
                s[0] += 1
                s[1] += dt


class Supervisor(object):
    def __init__(self, opts, broker):
        self.mode = opts.mode
        self.log_exec = False
        self.trap_read = opts.trap_read
        # Reads may be trapped for the guard alone, ungated by policy.
        self.gate_reads = getattr(opts, "gate_reads", opts.trap_read)
        self.guard = getattr(opts, "guard", True)
        self.ttys = own_ttys()
        self.proc_dev = os.stat("/proc").st_dev
        self.pid = os.getpid()
        self.selfdir = b"/proc/%d" % self.pid
        self.root = 0
        self.broker = broker
        self.decide = broker.policy.decide
        self.rootfd = os.open("/", O_PATH | O_DIRECTORY | O_CLOEXEC)
        self.lfd = -1
        self.ndenied = 0
        self.warned = set()
        self.uid = os.getuid()
        self.bound = set()      # (dev, ino & 0xffffffff): sockets it bound
        self.abstract = {}      # abstract name it bound: socket inode
        self.bugs = []
        self.execs = []
        self.written = set()
        self.fuse_inos = getattr(opts, "fuse_inos", None)  # R1: gate writes
        if self.fuse_inos is None:
            self.fuse_inos = set()
        self.host_paths = bool(getattr(opts, "host_paths", False))
        # R1: what FUSE serves, it decides to run on the kernel's own open
        # of the file, which no path trick can race; asking here too would
        # ask twice.
        self.fuse_exec = [d.rstrip(b"/") + b"/" for d in
                          getattr(opts, "fuse_exec_dirs", None) or ()]
        self.exec_files = frozenset(getattr(opts, "exec_files", None) or ())
        # R2: which paths the command's Landlock domain may write itself.
        self.kernel_ok = getattr(opts, "kernel_ok", None)
        self.since = getattr(opts, "fresh_since", None)
        self.workers = []
        self.blocked = 0
        self.lock = threading.Lock()

    def spawn(self):
        w = Worker(len(self.workers))
        self.workers.append(w)
        w.start()

    def park(self):
        """A call that may wait holds this thread: keep one free."""
        with self.lock:
            self.blocked += 1
            if self.blocked >= len(self.workers):
                self.spawn()

    def unpark(self):
        with self.lock:
            self.blocked -= 1

    def wrote(self, fd):
        """Remember what this session wrote, by inode, for exec provenance."""
        try:
            st = os.fstat(fd)
            self.written.add((st.st_dev, st.st_ino))
        except OSError:
            pass

    def fresh(self, st):
        """Was this file written during the session?  By inode when we saw
        the write; by ctime when it may have happened out of our sight (R1's
        native dirs, earlier commands), since ctime cannot be set back."""
        if (st.st_dev, st.st_ino) in self.written:
            return True
        if DEBUG:
            sb_core.warn("fresh? dev=%d:%d ino=%d ctime=%.3f since=%r "
                         "fuse_inos=%d" % (os.major(st.st_dev),
                                           os.minor(st.st_dev), st.st_ino,
                                           st.st_ctime, self.since,
                                           len(self.fuse_inos)))
        # R1: the FUSE server records the underlying (dev, ino) it wrote,
        # which is also what we see, resolving on the host.
        if (st.st_dev, st.st_ino) in self.fuse_inos:
            return True
        return self.since is not None and st.st_ctime >= self.since

    def gate(self, rq, kind, path, fresh=False):
        d = self.decide(kind, path, fresh)
        if d == sb_core.ALLOW:
            return True
        op = NAMES.get(rq.nr, str(rq.nr))
        if d == sb_core.DENY:
            self.ndenied += 1
            self.broker.record(kind, path, "deny-policy", {"op": op})
            return False
        info = sb_core.proc_info(rq.tid)
        info["op"] = op
        if rq.argv is not None:
            info["new_argv"] = rq.argv
        self.park()
        try:
            ok = self.broker.gate(kind, path, info, fresh)
        finally:
            self.unpark()
        if not ok:
            self.ndenied += 1
        return ok

    def bug(self, text):
        with self.lock:
            if len(self.bugs) < 20:
                self.bugs.append(text)


def take_fd(sock, pid, check=None, ready=None):
    """The child's listener fd.  It writes the number and holds the fd
    until we have our copy: sending the fd itself (sendmsg) would be a
    call its filter hands to us, who do not have the listener yet.  A
    check that fails kills the child before it is released, so nothing
    of the command has run; that returns -2.  pid None: the writer is not
    our child (bwrap's stub) and the socket's credentials (SO_PASSCRED)
    name it.  ready runs after the check, before the child goes on."""
    d = b""
    while len(d) < 4:
        if pid is None:
            x, anc, _, _ = sock.recvmsg(4 - len(d), socket.CMSG_SPACE(12))
            for lvl, typ, data in anc:
                if (lvl == socket.SOL_SOCKET
                        and typ == socket.SCM_CREDENTIALS):
                    pid = struct.unpack("=iII", data[:12])[0]
        else:
            x = os.read(sock.fileno(), 4 - len(d))
        if not x:
            return -1
        d += x
    if not pid:
        return -1
    p = libc.syscall(L(SYSCALLS["pidfd_open"]), L(pid), L(0))
    if p < 0:
        return -1
    try:
        fd = libc.syscall(L(SYSCALLS["pidfd_getfd"]), L(p),
                          L(struct.unpack("=i", d)[0]), L(0))
    finally:
        os.close(p)
    if fd >= 0 and check is not None and not check(fd):
        os.kill(pid, signal.SIGKILL)
        os.close(fd)
        return -2
    if fd >= 0 and ready is not None:
        ready()
    os.write(sock.fileno(), b"K")
    return fd


NOFILE = None    # the soft fd limit raise_nofile found, once raised


def raise_nofile():
    """Lift the soft fd limit to the hard one where the sandbox is
    served: the fuse rung keeps a backing fd open for every file the
    command has open, which a parallel build takes past the usual 1024.
    child and sb_stub put the old limit back before the command runs."""
    global NOFILE
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if NOFILE is not None or soft == hard:
        return
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    except (OSError, ValueError):
        return
    NOFILE = soft


def restore_nofile():
    if NOFILE is not None:
        resource.setrlimit(resource.RLIMIT_NOFILE,
                           (NOFILE, resource.getrlimit(
                               resource.RLIMIT_NOFILE)[1]))


def child(sock, other, insns, argv, prep=None):
    """The forked command; sb_stub does the same under bwrap."""
    try:
        other.close()
        if prep is not None:
            prep()
        if insns is not None:
            fd = install_filter(insns)
            os.write(sock.fileno(), struct.pack("=i", fd))
            os.read(sock.fileno(), 1)
            os.close(fd)
        sock.close()
        os.closerange(3, 65536)
        for s in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGINT):
            signal.signal(s, signal.SIG_DFL)
        restore_nofile()
        os.execvp(argv[0], argv)
    except BaseException as e:
        try:
            os.write(2, ("libfusebox: cannot start %s: %s\n" % (argv[0], e))
                     .encode())
        finally:
            os._exit(127)


def reap(pid):
    status = 0
    while True:
        try:
            p, st = os.waitpid(-1, 0)
        except ChildProcessError:
            return status
        if p == pid:
            status = st


def report(sup, wall, out, rung):
    agg = {}
    for w in list(sup.workers):
        for (nr, outcome), (n, t) in list(w.stats.items()):
            a = agg.setdefault((NAMES.get(nr, str(nr)), outcome), [0, 0.0])
            a[0] += n
            a[1] += t
    total = sum(v[0] for v in agg.values())
    busy = sum(v[1] for v in agg.values())
    w = sys.stderr.write
    w("libfusebox: rung=%s mode=%s%s threads=%d wall=%.3fs notifications=%d "
      "handler=%.3fs denied=%d\n" % (
          rung, sup.mode, "+read" if sup.trap_read else "",
          len(sup.workers), wall, total, busy, sup.ndenied))
    for (name, outcome), (n, t) in sorted(agg.items(), key=lambda x: -x[1][0]):
        w("libfusebox:   %-12s %-8s %8d  %7.1f us\n" % (name, outcome, n,
                                                      1e6 * t / n))
    w("libfusebox: decisions %s\n" % sup.broker.summary())
    for b in sup.bugs:
        w("libfusebox: BUG %s\n" % b)
    if out:
        import json
        with open(out, "a") as f:
            f.write(json.dumps({
                "rung": rung, "mode": sup.mode, "trap_read": sup.trap_read,
                "threads": len(sup.workers), "wall": wall,
                "notifications": total, "handler_s": busy,
                "denied": sup.ndenied, "bugs": len(sup.bugs),
                "decisions": sup.broker.summary(),
                "per": dict(("%s/%s" % k, v) for k, v in agg.items()),
                "label": os.environ.get("LVSB_LABEL", "")}) + "\n")


def start(opts, broker, prep=None, trap_files=True, launch=None, ready=None):
    """Fork opts.cmd under the filter and start the supervisor threads.
    Returns (pid, t0); the caller reaps and reports.  launch(sock, insns),
    when given, starts the command another way (R1 through bwrap: its
    stub does what child does) and returns the pid to reap, or None;
    ready() runs once the listener is ours, before the command does."""
    global SUP, CHECK
    raise_nofile()
    SUP = Supervisor(opts, broker)
    CHECK = opts.mode == "check"
    insns = None
    if opts.mode != "none":
        action = RET_ALLOW if opts.mode == "allow" else RET_USER_NOTIF
        insns = build_filter(action, opts.trap_exec, opts.trap_read,
                             trap_files)
    libc.prctl(PR_SET_CHILD_SUBREAPER, L(1), L(0), L(0), L(0))
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    t0 = time.time()
    if launch is None:
        pid = stub = os.fork()
        if pid == 0:
            child(b, a, insns, opts.cmd, prep)
    else:
        a.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        pid, stub = launch(b, insns), None
    SUP.root = pid
    b.close()
    if pid is None:
        a.close()
        return None, t0
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if insns is not None:
        emulate = opts.mode == "emulate" and (trap_files or opts.trap_read)
        SUP.lfd = take_fd(a, stub, addfd_send if emulate else None, ready)
        if SUP.lfd == -2:
            sb_core.warn(
                "this kernel cannot answer a call with an fd in one step "
                "(SECCOMP_ADDFD_FLAG_SEND, Linux 5.14+), which %s needs" % (
                    "performing the command's file calls" if trap_files else
                    "gating reads outside the fuse rung's view (home, the "
                    "working directory, --write and --gate trees)"))
        if SUP.lfd < 0:
            a.close()
            reap(pid)
            return None, t0
        if getattr(opts, "host_paths", False) and DEBUG:
            sb_core.warn("R1: resolving target paths on the host")
        for _ in range(max(1, opts.threads)):
            SUP.spawn()
    a.close()
    return pid, t0


def finish(opts, pid, t0, rung):
    os.umask(0)
    st = reap(pid)
    wall = time.time() - t0
    if opts.verbose or opts.stats:
        report(SUP, wall, opts.stats, rung)
    if os.WIFSIGNALED(st):
        return 128 + os.WTERMSIG(st)
    return os.WEXITSTATUS(st)


def run(opts, broker):
    """R3: seccomp only.  Returns the command's exit status."""
    if ctypes is None:
        sb_core.warn("ctypes unavailable; refusing to run")
        return 126
    pid, t0 = start(opts, broker)
    if pid is None:
        sb_core.warn("sandbox setup failed; nothing ran")
        return 126
    return finish(opts, pid, t0, "seccomp")

