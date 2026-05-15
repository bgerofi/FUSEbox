"""What this host lets an unprivileged user build, and which rung to use.

Every check runs the real mechanism (in a throwaway child where it changes
process state) rather than reading version numbers: distributions backport
and restrict features independently of the kernel version.
"""
import errno
import json
import os
import shutil
import struct

try:
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
except Exception:  # pragma: no cover - no ctypes, nothing works
    ctypes = None
    libc = None

CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000
MS_REC = 16384
MS_PRIVATE = 1 << 18
SYS_LANDLOCK_CREATE_RULESET = 444      # same number on every architecture
SYS_MOUNT_SETATTR = 442                # likewise
LANDLOCK_CREATE_RULESET_VERSION = 1

# Rungs whose module is ported to sb_core.Broker; auto picks only these.
IMPLEMENTED = ["seccomp", "fuse", "landlock"]

_USERNS_STEPS = {0: "ok", 10: "unshare", 11: "id maps", 12: "mount",
                 13: "open /dev/fuse", 14: "fuse mount"}


def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except (IOError, OSError):
        return None


def seccomp_user_notif():
    avail = _read("/proc/sys/kernel/seccomp/actions_avail") or ""
    return "user_notif" in avail.split()


def addfd_send():
    """Whether the kernel takes SECCOMP_ADDFD_FLAG_SEND (5.14+), which the
    supervisor needs to perform a call for the command: every open on R2
    and R3, reads gated through seccomp on R1.  Asked of a real listener,
    in a throwaway child, as a filter cannot be removed."""
    if libc is None or not seccomp_user_notif():
        return False
    pid = os.fork()
    if pid == 0:
        try:
            from . import seccomp as sb_seccomp
            ret_allow = struct.pack("=HBBI", 0x06, 0, 0, sb_seccomp.RET_ALLOW)
            fd = sb_seccomp.install_filter([ret_allow])
            os._exit(0 if sb_seccomp.addfd_send(fd) else 1)
        finally:
            os._exit(2)
    _, st = os.waitpid(pid, 0)
    return os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0


def landlock_abi():
    """Landlock ABI version, 0 when absent or disabled."""
    if libc is None:
        return 0
    libc.syscall.restype = ctypes.c_long
    r = libc.syscall(ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET), None,
                     ctypes.c_size_t(0),
                     ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION))
    return int(r) if r > 0 else 0


def mount_setattr():
    """Whether the kernel has mount_setattr (5.12+).  Not a rung condition:
    R1 builds its read-only view without it, one remount per mount."""
    if libc is None:
        return False
    libc.syscall.restype = ctypes.c_long
    r = libc.syscall(ctypes.c_long(SYS_MOUNT_SETATTR), ctypes.c_long(-1),
                     None, ctypes.c_long(0), None, ctypes.c_long(0))
    return not (r < 0 and ctypes.get_errno() == errno.ENOSYS)


def _userns_child(want_fuse):
    uid, gid = os.getuid(), os.getgid()
    if libc.unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0:
        os._exit(10)
    try:
        with open("/proc/self/setgroups", "w") as f:
            f.write("deny")
        with open("/proc/self/uid_map", "w") as f:
            f.write("0 %d 1" % uid)
        with open("/proc/self/gid_map", "w") as f:
            f.write("0 %d 1" % gid)
    except (IOError, OSError):
        os._exit(11)
    # Ubuntu's apparmor_restrict_unprivileged_userns leaves no capabilities
    # in the new namespace: unshare works, this mount does not.
    if libc.mount(b"none", b"/", None, MS_REC | MS_PRIVATE, None) != 0:
        os._exit(12)
    if want_fuse:
        try:
            fd = os.open("/dev/fuse", os.O_RDWR)
        except OSError:
            os._exit(13)
        opts = ("fd=%d,rootmode=40000,user_id=0,group_id=0" % fd).encode()
        # Nothing touches the mount point afterwards, so no server is needed.
        if libc.mount(b"lvsbprobe", b"/tmp", b"fuse", 0, opts) != 0:
            os._exit(14)
    os._exit(0)


def userns(want_fuse=False):
    """'ok', or the first step that failed in a fresh user namespace."""
    if libc is None:
        return "no ctypes"
    pid = os.fork()
    if pid == 0:
        try:
            _userns_child(want_fuse)
        finally:
            os._exit(99)
    _, st = os.waitpid(pid, 0)
    code = os.WEXITSTATUS(st) if os.WIFEXITED(st) else -1
    return _USERNS_STEPS.get(code, "child status %d" % code)


def bwrap():
    """'ok' when R1 can build its view through the system's bubblewrap
    (sb_bwrap), else what is missing."""
    try:
        from . import bwrap as sb_bwrap
        return sb_bwrap.check()
    except Exception as e:  # noqa: BLE001 - a probe reports, never fails
        return "error: %s" % e


def forced_bwrap():
    """LVSB_BWRAP=1: R1 through bwrap wherever that works, so tests can
    hold both launchers to the same view."""
    return os.environ.get("LVSB_BWRAP") == "1"


def r1_launcher(info=None):
    """(how R1 builds its view, why not): 'userns' in a user namespace of
    its own; 'bwrap' through the system's bubblewrap where those are
    restricted but bwrap is let through (Ubuntu 25.04+); None when
    neither works."""
    if info is None:
        u = "no /dev/fuse"
        if os.access("/dev/fuse", os.R_OK | os.W_OK):
            u = userns(True)
        b = ""
    else:
        u = info["userns_fuse"] or (
            "no /dev/fuse" if info["userns"] == "ok" else info["userns"])
        b = info.get("bwrap") or ""
    if u == "ok" and not forced_bwrap():
        return "userns", ""
    b = b or bwrap()
    if b == "ok":
        return "bwrap", ""
    why = "bwrap: %s" % b
    if u != "ok":
        why = "user namespace: %s (%s); %s" % (u, userns_hint(info), why)
    return None, why


def userns_hint(info=None):
    """The host setting that most likely stopped the user namespace."""
    get = (lambda k: info.get(k)) if info else (lambda k: None)
    aa = get("apparmor_restrict_userns") or _read(
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    mx = get("max_user_namespaces") or _read(
        "/proc/sys/user/max_user_namespaces")
    if aa == "1":
        return ("kernel.apparmor_restrict_unprivileged_userns=1; on Ubuntu "
                "25.04+ installing bubblewrap lets R1 through")
    if mx == "0":
        return "user.max_user_namespaces=0"
    return "see fusebox-cli probe"


def probe():
    info = {
        "kernel": os.uname()[2],
        "seccomp_user_notif": seccomp_user_notif(),
        "addfd_send": addfd_send(),
        "landlock_abi": landlock_abi(),
        "mount_setattr": mount_setattr(),
        "userns": userns(False),
        "userns_fuse": "",
        "dev_fuse": os.access("/dev/fuse", os.R_OK | os.W_OK),
        "fusermount": shutil.which("fusermount3") or shutil.which(
            "fusermount") or "",
        "apparmor_restrict_userns": _read(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        "max_user_namespaces": _read("/proc/sys/user/max_user_namespaces"),
        "io_uring_disabled": _read("/proc/sys/kernel/io_uring_disabled"),
        "implemented": list(IMPLEMENTED),
    }
    if info["userns"] == "ok" and info["dev_fuse"]:
        info["userns_fuse"] = userns(True)
    info["bwrap"] = ""
    if info["userns_fuse"] != "ok" or forced_bwrap():
        info["bwrap"] = bwrap()
    info["rungs"] = usable(info)
    info["strongest"] = info["rungs"][0] if info["rungs"] else ""
    return info


def usable(info):
    """Rungs this host supports, strongest first, implemented or not.  R1
    writes through FUSE, so it does without addfd_send unless reads are
    gated outside its view; R2 and R3 perform every open.  R1 builds its
    view itself or through bwrap (r1_launcher)."""
    out = []
    notif, send = info["seccomp_user_notif"], info["addfd_send"]
    view = info["userns_fuse"] == "ok" or info.get("bwrap") == "ok"
    if view and notif:
        out.append("fuse")
    if info["landlock_abi"] >= 1 and notif and send:
        out.append("landlock")
    if notif and send:
        out.append("seccomp")
    return out


def pick(info=None):
    """Strongest rung that is both supported here and implemented."""
    info = info or probe()
    for r in info["rungs"]:
        if r in IMPLEMENTED:
            return r
    return None


def main(as_json=False):
    info = probe()
    if as_json:
        print(json.dumps(info, indent=1, sort_keys=True))
        return 0
    for k in sorted(info):
        print("%-26s %s" % (k, info[k]))
    print("auto would use: %s" % (pick(info) or "nothing"))
    return 0 if info["rungs"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
