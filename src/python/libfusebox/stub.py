"""The command's first process inside R1's view when bwrap built it
(sb_bwrap): what sb_seccomp.child does once the view is up -- install the
filter the supervisor built, hand over the listener, exec the command.

The supervisor passes this source with python -c: libFUSEbox may run from
a zip archive, and nothing should be read through the gates before the
filter is in place, so the stub imports nothing of libFUSEbox.

  python3 -I -S -B -c SOURCE SOCK HEX NOFILE [PROBE] -- CMD...

SOCK is the inherited socket to the supervisor; HEX the filter, eight bytes
an instruction, or - for none; NOFILE the soft fd limit to put back (the
supervisor raised it for itself), or - to leave it; PROBE a sentinel path
on the first FUSE gate to test with a failing execve before installing the
filter, or -.  The supervisor learns this process's pid from the socket's
credentials and takes the listener with pidfd_getfd, as sending the fd
itself would be a call the new filter hands to a supervisor that does not
have the listener yet.
"""

import ctypes
import os
import resource
import signal
import struct
import sys

# x86_64 numbers, as in sb_seccomp (a test holds them equal).
SYS_SECCOMP = 317
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_FILTER_FLAG_NEW_LISTENER = 8
PR_SET_NO_NEW_PRIVS = 38
PR_SET_PDEATHSIG = 1
L = ctypes.c_long


def install(libc, code):
    buf = ctypes.create_string_buffer(code, len(code))
    fprog = ctypes.create_string_buffer(
        struct.pack("=HxxxxxxQ", len(code) // 8, ctypes.addressof(buf)))
    if libc.prctl(PR_SET_NO_NEW_PRIVS, L(1), L(0), L(0), L(0)) != 0:
        raise OSError(ctypes.get_errno(), "prctl(NO_NEW_PRIVS)")
    fd = libc.syscall(L(SYS_SECCOMP), L(SECCOMP_SET_MODE_FILTER),
                      L(SECCOMP_FILTER_FLAG_NEW_LISTENER), fprog)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "seccomp(SET_MODE_FILTER)")
    return fd


def main(args):
    if len(args) > 4 and args[4] == "--":
        probe, cmd = "-", args[5:]
    else:
        probe, cmd = args[4], args[6:]
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        parent = os.getppid()
        sock, code = int(args[1]), args[2]
        if probe != "-":
            try:
                os.execve(probe, [probe], {})
            except OSError:
                pass
        if code != "-":
            fd = install(libc, bytes.fromhex(code))
            os.write(sock, struct.pack("=i", fd))
            os.read(sock, 1)
            os.close(fd)
        os.close(sock)
        os.closerange(3, 65536)
        for s in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGINT):
            signal.signal(s, signal.SIG_DFL)
        # bwrap's --die-with-parent does not reach us on Ubuntu (the exec
        # into its AppArmor stack clears it); the command dies with bwrap,
        # which dies with the supervisor.
        libc.prctl(PR_SET_PDEATHSIG, L(signal.SIGKILL), L(0), L(0), L(0))
        if os.getppid() != parent:
            os._exit(137)
        if args[3] != "-":
            resource.setrlimit(resource.RLIMIT_NOFILE, (int(args[3]), (
                resource.getrlimit(resource.RLIMIT_NOFILE)[1])))
        os.execvp(cmd[0], cmd)
    except BaseException as e:
        try:
            os.write(2, ("libfusebox: cannot start %s: %s\n" % (
                cmd[0] if cmd else "?", e)).encode())
        finally:
            os._exit(127)


if __name__ == "__main__":
    main(sys.argv)
