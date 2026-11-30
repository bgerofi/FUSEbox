"""R2: Landlock under the R3 seccomp supervisor.

The supervisor still traps every write and exec and asks about them; in the
default emulate mode it performs each allowed write itself, so the command's
Landlock domain is granted no write right at all and the kernel refuses any
write the filter failed to trap (a missed syscall, a CONTINUE path).  What
Landlock adds over R3 is enforcement that does not cost a notification:

  - /proc of processes outside the domain (environ, mem, fd links, ...) is
    refused by Landlock's ptrace scoping, so reads need no trap for that;
  - with the guard, /dev/pts is readable and writable only for the
    terminals the sandbox starts on (other terminals stay out of reach);
  - --read-via landlock refuses the protected read paths (secrets,
    --protect-read) in the kernel, without a question and without trapping
    reads; --read-via seccomp (auto, when reads are gated) asks instead;
  - on ABI 6+, signals and abstract unix sockets outside the domain.

--mode check/allow/none grant the policy's allowed write trees to the
domain, so a CONTINUE'd call that races its path can reach only those.
In check mode the supervisor CONTINUEs a checked write only when those
grants cover it; an approved write anywhere else (an answer, a rule saved
during the run) is performed by the supervisor as in emulate mode.

Landlock only ever allows, so a protected path is cut out by granting the
right on each of its siblings along the way from /.  Entries created later
directly inside those ancestors (~ itself, for secrets in ~) are therefore
not readable during the run; listing stays possible everywhere.

Python 3.6+, standard library plus ctypes, ASCII, no f-strings.
"""
import os
import stat
import struct
import time

from . import core as sb_core

try:
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
except Exception:  # pragma: no cover - no ctypes, no Landlock
    ctypes = None
    libc = None

SYS_create_ruleset = 444        # the same numbers on every architecture
SYS_add_rule = 445
SYS_restrict_self = 446
CREATE_RULESET_VERSION = 1
RULE_PATH_BENEATH = 1
PR_SET_NO_NEW_PRIVS = 38
O_PATH = getattr(os, "O_PATH", 0o10000000)

EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
REFER = 1 << 13                 # ABI 2
TRUNCATE = 1 << 14              # ABI 3
SCOPE_ABSTRACT_UNIX_SOCKET = 1  # ABI 6
SCOPE_SIGNAL = 2

FILE_RIGHTS = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE
WRITE = (WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_CHAR | MAKE_DIR |
         MAKE_REG | MAKE_SOCK | MAKE_FIFO | MAKE_BLOCK | MAKE_SYM | REFER |
         TRUNCATE)
ERRORS = {38: "the kernel has no Landlock (ENOSYS)",
          95: "Landlock is disabled at boot (EOPNOTSUPP; lsm= list)"}


def _sys(nr, *args):
    r = libc.syscall(ctypes.c_long(nr), *args)
    return r if r >= 0 else -ctypes.get_errno()


def abi():
    """Landlock ABI version, or a negative errno when it is unusable."""
    if libc is None:
        return -38
    return _sys(SYS_create_ruleset, None, ctypes.c_size_t(0),
                ctypes.c_uint32(CREATE_RULESET_VERSION))


def fs_rights(version):
    m = (1 << 13) - 1
    if version >= 2:
        m |= REFER
    if version >= 3:
        m |= TRUNCATE
    return m


class Ruleset(object):
    def __init__(self, version, scoped=True):
        self.abi = version
        self.fs = fs_rights(version)
        self.scope = 0
        if scoped and version >= 6:
            self.scope = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        # Trailing fields an older kernel lacks must be zero; they are.
        attr = struct.pack("=QQQ", self.fs, 0, self.scope)
        buf = ctypes.create_string_buffer(attr, len(attr))
        fd = _sys(SYS_create_ruleset, buf, ctypes.c_size_t(len(attr)),
                  ctypes.c_uint32(0))
        if fd < 0:
            raise OSError(-fd, "landlock_create_ruleset: %s" %
                          os.strerror(-fd))
        self.fd = fd
        self.rules = 0
        self.granted = []

    def allow(self, path, access):
        """Grant access beneath path (or on it, when it is not a directory).
        A missing path is skipped; returns whether a rule was added."""
        try:
            o = os.open(path, O_PATH | os.O_CLOEXEC)
        except OSError:
            return False
        try:
            if not stat.S_ISDIR(os.fstat(o).st_mode):
                access &= FILE_RIGHTS
            access &= self.fs
            if not access:
                return False
            attr = struct.pack("=Qi", access, o)
            buf = ctypes.create_string_buffer(attr, len(attr))
            r = _sys(SYS_add_rule, ctypes.c_int(self.fd),
                     ctypes.c_int(RULE_PATH_BENEATH), buf, ctypes.c_uint32(0))
            if r < 0:
                raise OSError(-r, "landlock_add_rule %s: %s" % (
                    sb_core.show(path), os.strerror(-r)))
        finally:
            os.close(o)
        self.rules += 1
        if len(self.granted) < 64:
            self.granted.append((path, access))
        return True

    def restrict(self):
        """In the child: enter the domain (needs no_new_privs)."""
        one, zero = ctypes.c_ulong(1), ctypes.c_ulong(0)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) != 0:
            raise OSError(ctypes.get_errno(), "prctl(NO_NEW_PRIVS)")
        r = _sys(SYS_restrict_self, ctypes.c_int(self.fd), ctypes.c_uint32(0))
        if r < 0:
            raise OSError(-r, "landlock_restrict_self: %s" % os.strerror(-r))

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def _join(a, n):
    return (a.rstrip(b"/") + b"/" + n) if a != b"/" else b"/" + n


def _beneath(p, roots):
    for r in roots:
        if p == r or p.startswith(r.rstrip(b"/") + b"/"):
            return True
    return False


def carve(rs, protected, access):
    """Grant access everywhere except beneath the protected paths, by
    granting it on every sibling along the way to each of them."""
    prot = set(os.path.realpath(p).rstrip(b"/") or b"/" for p in protected)
    if not prot:
        return rs.allow(b"/", access)
    anc = set()
    for p in prot:
        q = p
        while q != b"/":
            q = sb_core.parent(q)
            anc.add(q)
    for a in sorted(anc):
        if _beneath(a, prot):
            continue
        try:
            names = os.listdir(a)
        except OSError:
            continue
        for n in names:
            c = _join(a, n)
            if c in prot or c in anc or os.path.islink(c):
                continue        # a link's target is judged where it lives
            rs.allow(c, access)
    return True


def own_tty_paths():
    """/dev/pts entries of the terminals the sandbox starts on."""
    from . import seccomp as sb_seccomp
    own = sb_seccomp.own_ttys()
    out = []
    try:
        names = os.listdir(b"/dev/pts")
    except OSError:
        return out
    for n in names:
        p = b"/dev/pts/" + n
        try:
            st = os.stat(p)
        except OSError:
            continue
        if stat.S_ISCHR(st.st_mode) and st.st_rdev in own:
            out.append(p)
    return out


def read_protected(policy):
    """Paths the policy does not simply allow reading, and the allowed
    trees inside them (e.g. a scratch dir inside a secret tree)."""
    deny, allow = [], []
    for (kind, p), d in list(policy.tree.items()) + list(
            policy.exact.items()):
        if kind == "read":
            (allow if d == sb_core.ALLOW else deny).append(p)
    return deny, [p for p in allow if _beneath(p, deny)]


def build(opts, policy, version, via):
    guard = getattr(opts, "guard", True)
    rs = Ruleset(version, scoped=guard)
    try:
        rs.allow(b"/", READ_DIR | EXECUTE)
        cut = []
        regrant = []
        if via == "landlock":
            cut, regrant = read_protected(policy)
        ttys = []
        if guard:
            cut.append(b"/dev/pts")
            ttys = own_tty_paths()
        carve(rs, cut, READ_FILE)
        wroots, wexact = [], set()
        for p in regrant:
            rs.allow(p, READ_FILE)
        for p in ttys:
            if rs.allow(p, READ_FILE | WRITE_FILE):
                wexact.add(p)
        for p in sb_core.SYSTEM_WRITE_EXACT:
            if rs.allow(p, READ_FILE | WRITE_FILE):
                wexact.add(p)
        if opts.mode != "emulate":
            for (kind, p), d in list(policy.tree.items()):
                if kind != "write" or d != sb_core.ALLOW:
                    continue
                if guard and _beneath(p, [b"/dev/pts"]):
                    continue
                if rs.allow(p, WRITE):
                    if os.path.isdir(p):
                        wroots.append(p)
                    else:
                        wexact.add(p)
            for (kind, p), d in list(policy.exact.items()):
                if kind == "write" and d == sb_core.ALLOW:
                    if rs.allow(p, WRITE_FILE | TRUNCATE):
                        wexact.add(p)
    except BaseException:
        rs.close()
        raise
    rs.wroots, rs.wexact = wroots, wexact
    return rs


def native_ok(wroots, wexact):
    """Check mode's test of what Landlock will let the child do itself:
    making, removing or renaming an entry needs its parent inside a
    granted tree; writing an object needs the object granted."""
    def ok(t, entry):
        if entry:
            return any(t != r and _beneath(t, [r]) for r in wroots)
        return t in wexact or _beneath(t, wroots)
    return ok


def run(opts, broker):
    """R2.  Returns the command's exit status, 126 when nothing ran."""
    from . import seccomp as sb_seccomp
    if ctypes is None or sb_seccomp.ctypes is None:
        sb_core.warn("R2: ctypes unavailable; nothing ran")
        return 126
    version = abi()
    if version < 1:
        sb_core.warn("R2: %s; nothing ran" % ERRORS.get(
            -version, "Landlock unusable (%s)" % os.strerror(-version)))
        return 126
    via = getattr(opts, "read_via", "auto")
    if via == "fuse":
        sb_core.warn("R2 has no FUSE view; use --read-via seccomp or "
                     "landlock; nothing ran")
        return 126
    if via == "auto":
        via = "seccomp" if opts.gate_reads else "none"
    if via == "landlock":
        opts.trap_read = False   # the kernel refuses; nothing is asked
        opts.gate_reads = False
    if opts.mode == "check" and getattr(opts, "fresh_since", None) is None:
        opts.fresh_since = time.time()   # CONTINUE'd writes go unrecorded
    try:
        rs = build(opts, broker.policy, version, via)
    except OSError as e:
        sb_core.warn("R2: cannot build the Landlock ruleset: %s; nothing "
                     "ran" % e)
        return 126
    if opts.mode == "check":
        opts.kernel_ok = native_ok(list(rs.wroots), set(rs.wexact))
    if opts.verbose:
        sb_core.warn("R2: Landlock ABI %d, %d rules, reads gated by %s, "
                     "scope %s, writes %s" % (
                         version, rs.rules, via, rs.scope or "-",
                         "emulated" if opts.mode == "emulate" else
                         "granted on allowed trees"))
    try:
        pid, t0 = sb_seccomp.start(opts, broker, rs.restrict)
    finally:
        rs.close()
    if pid is None:
        sb_core.warn("sandbox setup failed; nothing ran")
        return 126
    return sb_seccomp.finish(opts, pid, t0, "landlock")
