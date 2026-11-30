"""R1's view through the system's bubblewrap, where user namespaces are
restricted but bwrap is let through: Ubuntu 25.04 and later, whose
kernel.apparmor_restrict_unprivileged_userns=1 leaves libFUSEbox's own
namespace without capabilities while the bwrap-userns-restrict profile
lets /usr/bin/bwrap mount.  libFUSEbox cannot mount there, so:

- each gate is mounted on the host by the setuid fusermount3, which hands
  the /dev/fuse fd back over a socket (_FUSE_COMMFD), in a private
  directory under the user's runtime dir;
- bwrap builds the view from bind options: / read-only, the gates over
  their directories, the scratch dirs native, a /dev with a devpts of its
  own;
- the stub (sb_stub) installs the filter inside and hands over the listener;
- once it has, bwrap has bound the gates, and their host paths are
  unmounted lazily (fusermount3 -u -z): they live on only in the
  sandbox's mount namespace;
- the FUSE server answers only callers in that namespace (Server.mntns):
  mounted from the host without allow_other, a gate admits any process of
  this user, which could otherwise reach it under /proc/PID/root.

fusermount3's auto_unmount cannot be relied on (Ubuntu's AppArmor profile,
and libfuse before 3.17, leave a dead mount when the server is killed), so
every run first unmounts the gates of runs that died (sweep).
"""
import errno
import fcntl
import json
import os
import select
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

from . import core as sb_core

BWRAP = "/usr/bin/bwrap"
FUSERMOUNTS = ("/usr/bin/fusermount3", "/bin/fusermount3",
               "/usr/bin/fusermount", "/bin/fusermount")
FUSE_OPTS = "nosuid,nodev,fsname=fusegate"     # named as in R1's own view
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
#: What bwrap's --dev provides itself; shm is a scratch dir bound natively.
DEV_OWN = frozenset(["null", "zero", "full", "random", "urandom", "tty",
                     "stdin", "stdout", "stderr", "fd", "core", "pts",
                     "ptmx", "shm", "console"])


def root_owned(path):
    """The real path of path when it, and every directory above it,
    belongs to root and nobody else can write it, else None: a binary the
    user (or the agent) could replace proves nothing.  Callers run the real
    path, so no symlink on the way can be swapped."""
    rp = p = os.path.realpath(path)
    while True:
        try:
            st = os.stat(p)
        except OSError:
            return None
        if st.st_uid != 0 or st.st_mode & 0o022:
            return None
        if p == "/":
            return rp
        p = os.path.dirname(p)


def find_bwrap():
    return root_owned(BWRAP) if os.path.isfile(BWRAP) else None


def find_fusermount():
    for p in FUSERMOUNTS:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_mode & stat.S_ISUID and root_owned(p):
            return root_owned(p)
    return None


def gate_base():
    """Where gates are mounted until bwrap has bound them: the user's
    runtime dir (private and local; Ubuntu's fusermount3 profile allows
    it), else a directory of the user's own in /tmp."""
    uid = os.getuid()
    rd = "/run/user/%d" % uid
    try:
        st = os.lstat(rd)
        if (stat.S_ISDIR(st.st_mode) and st.st_uid == uid
                and not st.st_mode & 0o077):
            return os.path.join(rd, "libfusebox")
    except OSError:
        pass
    return "/tmp/libfusebox-gates-%d" % uid


def private_dir(path):
    """Create path (mode 0700) unless it exists; refuse one that is not
    a directory of this user's, and make it one only they can enter."""
    try:
        os.mkdir(path, 0o700)
    except OSError as e:
        if e.errno != errno.EEXIST:
            raise
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise OSError(errno.EPERM, "not a directory of this user's", path)
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)


def lock(base, timeout=60.0):
    """Hold the gate area while this run has gates mounted on the host.
    bwrap copies every host mount into its view and remounts each
    read-only; a gate another run unmounts meanwhile fails that remount
    (EINVAL) and the sandbox.  Returns the fd; closing it releases."""
    fd = os.open(os.path.join(base, ".lock"),
                 os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    end = time.time() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.EINTR):
                os.close(fd)
                raise
        if time.time() > end:
            os.close(fd)
            raise OSError(errno.ETIMEDOUT, "gate area busy", base)
        time.sleep(0.01)


def mounted_under(top):
    """Mount points below top, from mountinfo (our paths need no
    unescaping: digits, letters and slashes)."""
    pre = os.fsencode(top) + b"/"
    out = []
    with open("/proc/self/mountinfo", "rb") as f:
        for line in f:
            p = line.split(b" ")[4]
            if p.startswith(pre):
                out.append(os.fsdecode(p))
    return out


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def unmount(fm, path):
    """fusermount3 -u -z: detaches by name from the parent directory, so
    it sends the gate no request.  Returns '' or the error."""
    p = subprocess.run([fm, "-u", "-z", "--", path], env=ENV,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE)
    if p.returncode:
        return p.stderr.decode(errors="replace").strip() or (
            "exit %d" % p.returncode)
    return ""


def remove(top):
    """Remove the (now empty) gate directories of one run."""
    try:
        for n in os.listdir(top):
            os.rmdir(os.path.join(top, n))
        os.rmdir(top)
    except OSError:
        pass


def sweep(base, fm):
    """Unmount and remove the gates of runs that died before they could
    (a SIGKILL between the mount and bwrap's bind leaves a dead mount)."""
    try:
        names = os.listdir(base)
    except OSError:
        return
    stale = [n for n in names if n.isdigit() and not alive(int(n))]
    if not stale:
        return
    mounts = mounted_under(base)
    for n in stale:
        top = os.path.join(base, n)
        for m in mounts:
            if m.startswith(top + "/"):
                unmount(fm, m)
        remove(top)


def mount_gate(fm, path):
    """Mount an empty FUSE gate at path through fusermount3; returns the
    /dev/fuse fd (close-on-exec) that serves it."""
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        env = dict(ENV, _FUSE_COMMFD=str(b.fileno()))
        p = subprocess.Popen([fm, "-o", FUSE_OPTS, "--", path], env=env,
                             pass_fds=[b.fileno()], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        b.close()
        fd = -1
        try:
            _, anc, _, _ = a.recvmsg(1, socket.CMSG_SPACE(4))
            for lvl, typ, data in anc:
                if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                    fd = struct.unpack("i", data[:4])[0]
        finally:
            err = p.communicate()[1]
        if fd < 0 or p.returncode:
            if fd >= 0:
                os.close(fd)
            raise OSError(errno.EPERM, "%s: %s" % (fm, err.decode(
                errors="replace").strip() or "exit %d" % p.returncode))
        os.set_inheritable(fd, False)
        return fd
    finally:
        a.close()
        b.close()


def dev_args(private_pts=True):
    """/dev for the view.  The read-only bind of / makes every device node
    unusable (bwrap adds nodev), so /dev is rebuilt: bwrap's --dev gives a
    tmpfs with the basic nodes and, with the guard, a devpts of the
    sandbox's own (the outer terminals get no path, as sb_fuse.private_pts
    does); every other entry the user can use comes back from the host.
    Left out: what the user cannot open (the command could not use it
    either) and device nodes the user owns, which a read-write bind would
    let the command chmod on the host.  Directories the user can write
    (/dev/mqueue) come back read-only, as R1's own view has them."""
    uid = os.getuid()
    out = ["--dev", "/dev"]
    if not private_pts:
        out += ["--dev-bind", "/dev/pts", "/dev/pts"]
    for name in sorted(os.listdir("/dev")):
        if name in DEV_OWN:
            continue
        p = "/dev/" + name
        try:
            st = os.lstat(p)
        except OSError:
            continue
        m = st.st_mode
        if stat.S_ISLNK(m):
            out += ["--symlink", os.readlink(p), p]
        elif stat.S_ISDIR(m):
            if os.access(p, os.X_OK):
                out += ["--ro-bind" if os.access(p, os.W_OK)
                        else "--dev-bind", p, p]
        elif st.st_uid != uid and (os.access(p, os.R_OK)
                                   or os.access(p, os.W_OK)):
            out += ["--dev-bind", p, p]
    return out


def stub_source():
    from . import stub as sb_stub
    loader = getattr(sb_stub, "__loader__", None)
    src = loader.get_source(sb_stub.__name__) if loader is not None else None
    if not src:
        with open(sb_stub.__file__) as f:
            src = f.read()
    return src


def ns_key(pid):
    st = os.stat("/proc/%d/ns/mnt" % pid)
    return (st.st_dev, st.st_ino)


def read_all(fd, timeout=30.0):
    out = b""
    end = time.time() + timeout
    while True:
        left = end - time.time()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise OSError(errno.ETIMEDOUT, "no answer on --info-fd")
        d = os.read(fd, 4096)
        if not d:
            return out
        out += d


class MountNs(object):
    """The sandbox's mount namespace as (st_dev, st_ino) of its nsfs
    inode, known once bwrap has cloned.  bwrap reports its child before it
    lets it set up, but the FUSE server may see the first request before
    the launcher has read the report, so it waits here."""

    def __init__(self):
        self.ev = threading.Event()
        self.key = None

    def set(self, key):
        self.key = key
        self.ev.set()

    def get(self):
        self.ev.wait(30)
        return self.key


class Launch(object):
    """One R1 run through bwrap: the gates' host mounts, bwrap, cleanup.
    o is sb_fuse's View; umask the caller's (the supervisor runs with 0)."""

    def __init__(self, o, cmd, umask):
        self.o, self.cmd, self.umask = o, list(cmd), umask
        self.bwrap, self.fm = find_bwrap(), find_fusermount()
        self.ns = MountNs()
        self.top, self.mounts, self.proc = None, [], None
        self.base, self.lockfd = gate_base(), None

    def mount_gates(self):
        """One gate per gated directory, mounted on the host, and one for
        the execute-only programs (sb_fuse.ExecGate) when there are any;
        returns the fds that serve them, in o.fuse's order, that one last."""
        if self.bwrap is None or self.fm is None:
            raise OSError(errno.ENOENT, "needs a root-owned %s and a setuid "
                          "fusermount3" % BWRAP)
        base = self.base
        private_dir(base)
        self.lockfd = lock(base)
        fds = []
        try:
            sweep(base, self.fm)
            self.top = os.path.join(base, str(os.getpid()))
            private_dir(self.top)
            n = len(self.o.fuse) + (1 if getattr(self.o, "exec_files", None)
                                    else 0)
            for i in range(n):
                p = os.path.join(self.top, "g%d" % i)
                private_dir(p)
                fds.append(mount_gate(self.fm, p))
                self.mounts.append(p)
        except OSError:
            for fd in fds:
                os.close(fd)
            self.release()
            raise
        return fds

    def argv(self, info_fd, sock_fd, code, ssh_binds=()):
        from . import seccomp as sb_seccomp
        o = self.o
        nofile = sb_seccomp.NOFILE
        a = [self.bwrap, "--die-with-parent", "--info-fd", str(info_fd),
             "--ro-bind", "/", "/"]
        a += dev_args(getattr(o, "private_pts", True))
        for fd, dst in ssh_binds:
            a += ["--ro-bind-data", str(fd), os.fsdecode(dst)]
        for src, d in zip(self.mounts, o.fuse):
            a += ["--bind", src, d]
        for src, dst in o.natives:
            a += ["--bind", src, dst]
        if getattr(o, "exec_files", None):      # last: nothing may cover them
            x = self.mounts[len(o.fuse)]
            for i, dst in enumerate(o.exec_files):
                a += ["--ro-bind", os.path.join(x, str(i)), os.fsdecode(dst)]
        # Gates other runs mount later would propagate in (/ is a slave);
        # their servers refuse us, but they need not show either.
        a += ["--tmpfs", self.base, "--remount-ro", self.base]
        probe = (os.fsdecode(o.fuse[0] + b"/" + o.exec_probe)
                 if getattr(o, "exec_probe", None) and o.fuse else "-")
        a += ["--remount-ro", "/dev", "--chdir", os.getcwd(), "--",
              sys.executable, "-I", "-S", "-B", "-c", stub_source(),
              str(sock_fd), code, "-" if nofile is None else str(nofile),
              probe, "--"]
        return a + self.cmd

    def spawn(self, sock, insns):
        """sb_seccomp.start's launch: run the stub under bwrap.  Returns
        bwrap's pid (the process to reap) once the sandbox's mount
        namespace is known, or None when bwrap could not start."""
        from . import fuse as sb_fuse
        code = "-" if insns is None else b"".join(insns).hex()
        r, w = os.pipe()
        ssh_fds = []
        ssh_binds = []
        try:
            skip = list(self.o.fuse) + [dst for _, dst in self.o.natives]
            for dst, _ in sb_fuse.ssh_config_files(os.getuid(),
                                                   skip_trees=skip):
                try:
                    fd = os.open(dst, os.O_RDONLY)
                except OSError:
                    continue
                ssh_fds.append(fd)
                ssh_binds.append((fd, dst))
            args = self.argv(w, sock.fileno(), code, ssh_binds=ssh_binds)
            old = os.umask(self.umask)
            try:
                self.proc = subprocess.Popen(
                    args, pass_fds=(w, sock.fileno()) + tuple(ssh_fds))
            finally:
                os.umask(old)
        except OSError as e:
            sb_core.warn("cannot run %s: %s" % (self.bwrap, e))
            os.close(r)
            self.ns.set(None)
            return None
        finally:
            os.close(w)
            for fd in ssh_fds:
                os.close(fd)
        key = None
        try:
            info = json.loads(read_all(r).decode() or "{}")
            key = ns_key(int(info["child-pid"]))
        except (OSError, ValueError, KeyError, TypeError):
            pass                # bwrap failed and said why on stderr
        finally:
            os.close(r)
        if key is not None and key == ns_key(os.getpid()):
            key = None          # not a namespace of its own: serve nobody
        self.ns.set(key)
        return self.proc.pid

    def release(self):
        """sb_seccomp.start's ready, called once the stub has reported and
        before the command runs: bwrap has bound the gates, so their host
        paths go, where any process of this user could reach them."""
        for p in self.mounts:
            err = unmount(self.fm, p)
            if err:
                sb_core.warn("R1: cannot unmount the gate %s on the host "
                             "(%s); it refuses callers outside the "
                             "sandbox" % (p, err))
        self.mounts = []
        if self.top is not None:
            remove(self.top)
        if self.lockfd is not None:
            os.close(self.lockfd)
            self.lockfd = None

    def close(self):
        self.release()
        if self.proc is not None and self.proc.returncode is None:
            self.proc.returncode = -1       # sb_seccomp.finish reaped it


def check():
    """'ok' when R1 can build its view through bwrap here, else why not:
    runs bwrap once, and mounts and unmounts one gate.  All under the
    gate area's lock, as a launch is: this bwrap copies the host's mounts
    too, and fails on a gate another run unmounts meanwhile."""
    bw, fm = find_bwrap(), find_fusermount()
    if bw is None:
        return "no root-owned %s" % BWRAP
    if fm is None:
        return "no setuid fusermount3"
    true = "/bin/true" if os.path.exists("/bin/true") else "/usr/bin/true"
    try:
        base = gate_base()
        private_dir(base)
        lk = lock(base)
    except OSError as e:
        return "gate: %s" % e
    top = os.path.join(base, str(os.getpid()))
    try:
        sweep(base, fm)
        try:
            p = subprocess.run([bw, "--ro-bind", "/", "/", "--dev", "/dev",
                                "--", true], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            return "%s: %s" % (bw, e)
        if p.returncode:
            return "%s: %s" % (bw, p.stderr.decode(errors="replace").strip()
                               or "exit %d" % p.returncode)
        private_dir(top)
        g = os.path.join(top, "probe")
        private_dir(g)
        os.close(mount_gate(fm, g))
        err = unmount(fm, g)
        if err:
            return "fusermount3 -u: %s" % err
    except OSError as e:
        return "gate: %s" % e
    finally:
        remove(top)
        os.close(lk)
    return "ok"

