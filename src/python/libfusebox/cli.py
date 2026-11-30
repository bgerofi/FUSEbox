"""Command-line interfaces for libFUSEbox (``fusebox-cli`` and ``python3 -m libfusebox``).

``fusebox-cli`` is a thin consumer of ``libfusebox``'s own Python API
(``libfusebox.start`` / ``libfusebox.run``).  It defaults to R1 (``--rung
fuse``), loads rules and presets from a JSON policy config (``--config FILE``),
and isolates terminal I/O:

- When ``stdin`` and ``stdout`` are TTYs, ``fusebox-cli`` runs the sandboxed
  command on a separate inner PTY while keeping the outer terminal strictly
  for user I/O and approval prompts.
- When stdio is partially redirected (e.g. ``cmd > out.txt``) but a
  controlling terminal is attached, ``fusebox-cli`` runs the child in a new
  session (no controlling TTY) and prompts exclusively on ``/dev/tty``.
- When non-interactive (no TTY) and ``--ask`` is not given, it fails closed
  (``--ask deny``).

  fusebox-cli [--config FILE] [options] -- CMD ...
  fusebox-cli run  [--config FILE] [options] -- CMD ...
  fusebox-cli exec [--config FILE] [options] -- CMD ...
  fusebox-cli probe [--json]
  fusebox-cli prompter SOCK
  fusebox-cli rules --config FILE

Exit status is the command's, 126 when the sandbox or config could not be
set up and nothing ran, 2 for a usage error.

Python 3.6+, standard library only, ASCII, no f-strings.
"""
import argparse
import fcntl
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import tty

from . import config as fb_config
from . import core as sb_core
from . import session as fb_session

RUNGS = ("auto", "seccomp", "fuse", "landlock")
HOLD_CAP = 256 * 1024

CLI_USAGE = """\
Usage:
  fusebox-cli [--config FILE] [options] -- CMD ...
                                    run CMD in the R1 FUSEbox sandbox
                                    (prompts on the terminal when interactive,
                                    else fails closed unless --ask is set)
  fusebox-cli run  [options] -- CMD ...
                                    run CMD with interactive terminal prompts
  fusebox-cli exec [options] -- CMD ...
                                    run the supervisor directly (--ask controls
                                    answers: deny, allow, log, fd:N, unix:SOCK)
  fusebox-cli probe [--json]        show what this host supports
  fusebox-cli prompter SOCK         answer questions sent by --ask unix:SOCK
  fusebox-cli rules --config FILE   validate and print a JSON config file

Pass -h / --help with any form to list all options.
Exit status is CMD's, 126 when setup fails (nothing ran), 2 for usage errors.
"""

PKG_USAGE = """\
libfusebox: run one command with file writes and fresh execs gated.

  libfusebox exec  [options] -- CMD ...   questions go to --ask (deny, allow,
                                          log, or fd:R[,W] JSON lines)
  libfusebox run   [options] -- CMD ...   same, asking on this terminal
  libfusebox prompter SOCK                answer questions sent by
                                          exec --ask unix:SOCK on this tty
  libfusebox probe [--json]               what this host supports
  libfusebox rules --config FILE          validate and print a JSON config

Exit status is the command's, 126 when the sandbox could not be set up and
nothing ran, 2 for a usage error.
"""


def _self_argv():
    """Subprocess prefix that runs this exact libfusebox package.

    FUSEBOX_BIN names another implementation of the same command line
    instead (the C port), so the tests and sessions can drive it."""
    alt = os.environ.get("FUSEBOX_BIN")
    if alt:
        return [alt]
    loader = globals().get("__loader__")
    archive = getattr(loader, "archive", None)
    if archive:
        return [sys.executable, archive]
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    return [sys.executable, pkg_dir]


def exec_parser(prog="libfusebox exec", default_rung="seccomp"):
    ap = argparse.ArgumentParser(prog=prog)
    ap.add_argument("--rung", action=sb_core.TrackStoreAction,
                    default=default_rung, choices=RUNGS,
                    help="enforcement rung (default: %s)" % default_rung)
    ap.add_argument("--mode", default="emulate",
                    choices=("emulate", "check", "allow", "none"),
                    help="emulate: supervisor performs the call (default); "
                    "check: CONTINUE after the check (raceable); allow/none: "
                    "filter without traps / no filter (overhead baselines)")
    ap.add_argument("--trap-read", action=sb_core.TrackStoreConstAction,
                    const=True, default=False,
                    help="also gate reads (needed for --protect-read)")
    ap.add_argument("--no-guard", dest="guard",
                    action=sb_core.TrackStoreConstAction, const=False,
                    default=True,
                    help="R3: do not trap read opens for the guard that "
                    "keeps other terminals and /proc/PID files out "
                    "(overhead baseline; leaks the outer tty)")
    ap.add_argument("--read-via", action=sb_core.TrackStoreAction,
                    choices=("auto", "fuse", "seccomp", "landlock"),
                    default="auto",
                    help="who gates reads; R1 auto: fuse when every "
                    "protected path, the default secrets included, is "
                    "inside the gated view; R2 auto: "
                    "seccomp (asks) when reads are gated; landlock: the "
                    "kernel refuses protected reads, nothing is asked")
    ap.add_argument("--no-trap-exec", dest="trap_exec",
                    action=sb_core.TrackStoreConstAction, const=False,
                    default=True)
    ap.add_argument("--threads", type=int, default=1)
    ap.add_argument("--fuse-threads", type=int, default=1,
                    help="R1: threads reading each FUSE gate (approval "
                    "stays on one thread)")
    ap.add_argument("--fresh-since", type=float, default=None,
                    help="exec of a file changed (ctime) after this epoch "
                    "counts as written in the session (R1 default: start)")
    ap.add_argument("--gate", action="append", default=[],
                    help="R1: also gate this directory through FUSE")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--stats", help="append a JSON summary to this file")
    sb_core.add_policy_args(ap)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    return ap


def parse(ap, argv):
    opts = ap.parse_args(argv)
    if not hasattr(opts, "_explicit"):
        opts._explicit = set()
    raw = list(opts.cmd)
    opts.cmd = raw[1:] if raw[:1] == ["--"] else raw
    if not opts.cmd:
        ap.error("no command given (put it after --)")
    return opts, len(raw)


def _apply_config_if_given(opts):
    """Load ``opts.config`` (if set) and merge its presets into ``opts``.

    Returns True on success, False after warning on error (fail closed).
    """
    cfg_path = getattr(opts, "config", None)
    if not cfg_path:
        return True
    try:
        data = fb_config.load_config(cfg_path, missing_ok=False)
    except fb_config.ConfigError as e:
        sb_core.warn("%s; nothing ran" % e)
        return False
    explicit = getattr(opts, "_explicit", None) or ()
    fb_config.apply_config(opts, data, explicit=explicit)
    return True


def run_exec_opts(opts):
    """Execute one already-parsed Namespace (after config application)."""
    rung = opts.rung
    if rung == "auto":
        from . import caps as sb_probe
        info = sb_probe.probe()
        rung = sb_probe.pick(info)
        if rung is None:
            sb_core.warn("no usable rung on this host; nothing ran")
            return 126
        if rung == "fuse":
            opts.r1_launcher = sb_probe.r1_launcher(info)[0]
    try:
        broker = sb_core.make_broker(opts)  # may add saved read rules' paths
    except SystemExit as e:
        if isinstance(e.code, str):
            sys.stderr.write(e.code + "\n")
            sys.stderr.flush()
            return 126
        return int(e.code) if e.code is not None else 126
    try:
        if opts.trap_read is False and opts.protect_read:
            opts.trap_read = True
        opts.gate_reads = opts.trap_read
        if opts.guard and rung == "seccomp" and opts.mode == "emulate":
            opts.trap_read = True  # the guard sees emulated opens only
        if rung == "seccomp":
            from . import seccomp as sb_seccomp
            return sb_seccomp.run(opts, broker)
        if rung == "fuse":
            from . import fuse as sb_fuse
            return sb_fuse.run(opts, broker)
        from . import landlock as sb_landlock
        return sb_landlock.run(opts, broker)
    finally:
        broker.close()


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def _copy_winsz(src_fd, dst_fd):
    try:
        sz = fcntl.ioctl(src_fd, termios.TIOCGWINSZ, b"\x00" * 8)
        fcntl.ioctl(dst_fd, termios.TIOCSWINSZ, sz)
    except OSError:
        pass


class _TerminalPrompter(object):
    """Drive approval prompts on a user terminal on top of ``Session``.

    Holds output destined for the same terminal while a question is open so
    prompts are never scrambled by child output, and flushes typeahead before
    each question so buffered keys cannot accidentally approve an access.
    """

    def __init__(self, sess, prompt_fd, key_fd, out_fd=None, crlf=True):
        self.sess = sess
        self.prompt_fd = prompt_fd
        self.key_fd = key_fd
        self.out_fd = prompt_fd if out_fd is None else out_fd
        self.eol = "\r\n" if crlf else "\n"
        self.current = None
        self.queue = []
        self.held = []
        self.held_bytes = 0

    def is_prompting(self):
        return self.current is not None

    def holding_full(self):
        return self.current is not None and self.held_bytes >= HOLD_CAP

    def _say(self, text):
        raw = text.replace("\n", self.eol).encode("utf-8", "replace")
        try:
            _write_all(self.prompt_fd, raw)
        except OSError:
            pass

    def _show_next(self):
        if self.current is not None:
            return
        if not self.queue:
            self.flush_held()
            return
        self.current = self.queue.pop(0)
        try:
            termios.tcflush(self.key_fd, termios.TCIFLUSH)
        except (OSError, termios.error):
            pass
        self._say("\n" + fb_session.format_request(self.current))

    def handle_events(self, events):
        for ev in events:
            if isinstance(ev, fb_session.AskRequest):
                if self.current is not None and self.current.id == ev.id:
                    continue
                if any(q.id == ev.id for q in self.queue):
                    continue
                self.queue.append(ev)
                self._show_next()
            elif isinstance(ev, fb_session.CancelEvent):
                if self.current is not None and self.current.id == ev.id:
                    self._say("\n(withdrawn: timed out or settled)\n")
                    self.current = None
                    self._show_next()
                else:
                    self.queue = [q for q in self.queue if q.id != ev.id]

    def handle_output(self, data):
        if not data:
            return
        if self.current is not None:
            self.held.append(data)
            self.held_bytes += len(data)
            return
        try:
            _write_all(self.out_fd, data)
        except OSError:
            pass

    def handle_keys(self, data, child_in_fd=None):
        """Consume user keystrokes.  Returns True if user aborted via Ctrl-C."""
        if not data:
            return False
        if self.current is None:
            if child_in_fd is not None:
                try:
                    _write_all(child_in_fd, data)
                except OSError:
                    pass
            return False
        aborted = False
        for b in data:
            if self.current is None:
                break
            ch = chr(b)
            if ch == "\x03":
                self.sess.reply(self.current.id, fb_session.Decision.deny())
                self._say("  -> deny (once, file)\n")
                self.current = None
                aborted = True
                if child_in_fd is not None:
                    try:
                        _write_all(child_in_fd, b"\x03")
                    except OSError:
                        pass
                self._show_next()
            elif ch in fb_session.PROMPT_KEYS:
                dec, scope, what, _ = fb_session.PROMPT_KEYS[ch]
                self.sess.reply(
                    self.current.id, fb_session.Decision.from_key(ch)
                )
                self._say("  -> %s (%s, %s)\n" % (dec, scope, what))
                self.current = None
                self._show_next()
        return aborted

    def flush_held(self):
        if not self.held:
            return
        buf = b"".join(self.held)
        self.held = []
        self.held_bytes = 0
        try:
            _write_all(self.out_fd, buf)
        except OSError:
            pass


def _exit_code(code):
    return 128 - code if code < 0 else code


def _run_with_inner_pty(head, opts):
    """Run ``opts.cmd`` on an isolated inner PTY, prompting on the outer TTY."""
    stdin_fd = sys.stdin.fileno()
    stdout_fd = sys.stdout.fileno()
    master, slave = pty.openpty()
    _copy_winsz(stdout_fd, slave)

    def _attach_slave():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    try:
        sess = fb_session.start(
            opts.cmd,
            rung=opts.rung,
            opts=head,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            start_new_session=False,
            preexec_fn=_attach_slave,
        )
    except Exception:
        os.close(slave)
        os.close(master)
        raise
    os.close(slave)

    old_tty = None
    try:
        old_tty = termios.tcgetattr(stdin_fd)
        tty.setraw(stdin_fd)
    except (OSError, termios.error):
        old_tty = None

    old_winch = None
    try:
        def _on_winch(_sig, _frame):
            _copy_winsz(stdout_fd, master)
        old_winch = signal.signal(signal.SIGWINCH, _on_winch)
    except (ValueError, OSError, RuntimeError):
        old_winch = None

    prompter = _TerminalPrompter(
        sess, prompt_fd=stdout_fd, key_fd=stdin_fd, out_fd=stdout_fd, crlf=True
    )
    stdin_open = True
    master_open = True
    try:
        while True:
            watch = []
            if stdin_open:
                watch.append(stdin_fd)
            if not sess.eof and sess.ask_fd >= 0:
                watch.append(sess.ask_fd)
            if master_open and not prompter.holding_full():
                watch.append(master)
            try:
                ready = select.select(watch, [], [], 0.05)[0] if watch else []
            except (InterruptedError, OSError, ValueError):
                ready = []
            if sess.ask_fd in ready:
                prompter.handle_events(sess.read_events())
            if stdin_fd in ready:
                try:
                    keys = os.read(stdin_fd, 65536)
                except OSError:
                    keys = b""
                if keys:
                    prompter.handle_keys(keys, child_in_fd=master)
                else:
                    stdin_open = False
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    data = b""
                if data:
                    prompter.handle_output(data)
                    continue
                master_open = False
            if sess.poll() is not None:
                if master_open:
                    # Drain any remaining buffered child output before leaving.
                    while select.select([master], [], [], 0.02)[0]:
                        try:
                            data = os.read(master, 65536)
                        except OSError:
                            break
                        if not data:
                            break
                        prompter.handle_output(data)
                break
        code = sess.wait()
    finally:
        if old_winch is not None:
            try:
                signal.signal(signal.SIGWINCH, old_winch)
            except (ValueError, OSError, RuntimeError):
                pass
        prompter.flush_held()
        if old_tty is not None:
            try:
                termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_tty)
            except (OSError, termios.error):
                pass
        sess.close()
        os.close(master)
    return _exit_code(code)


def _run_with_dev_tty(head, opts, tty_fd):
    """Run ``opts.cmd`` with redirected stdio, prompting solely on ``/dev/tty``.

    The child runs with ``start_new_session=True`` so it has no controlling
    terminal and cannot open ``/dev/tty`` itself.  ``stdin`` and ``stdout``
    remain untouched; ``stderr`` is held during active prompts only when it
    points at a terminal.
    """
    pipe_err = sys.stderr.isatty()
    stderr_out_fd = sys.stderr.fileno() if pipe_err else None
    sess = fb_session.start(
        opts.cmd,
        rung=opts.rung,
        opts=head,
        stdin=None,
        stdout=None,
        stderr=(subprocess.PIPE if pipe_err else None),
        start_new_session=True,
    )
    err_fd = sess.stderr.fileno() if pipe_err and sess.stderr is not None else -1

    old_int = None
    try:
        def _fwd_int(_sig, _frame):
            try:
                os.killpg(sess.pid, signal.SIGINT)
            except OSError:
                pass
        old_int = signal.signal(signal.SIGINT, _fwd_int)
    except (ValueError, OSError, RuntimeError):
        old_int = None

    prompter = _TerminalPrompter(
        sess, prompt_fd=tty_fd, key_fd=tty_fd,
        out_fd=(stderr_out_fd if pipe_err else tty_fd), crlf=False,
    )
    saved_tty = None
    cbreak_on = False

    def _enter_cbreak():
        nonlocal saved_tty, cbreak_on
        if cbreak_on:
            return
        try:
            saved_tty = termios.tcgetattr(tty_fd)
            tty.setcbreak(tty_fd)
            cbreak_on = True
        except (OSError, termios.error):
            saved_tty = None
            cbreak_on = False

    def _leave_cbreak():
        nonlocal cbreak_on
        if not cbreak_on:
            return
        cbreak_on = False
        if saved_tty is not None:
            try:
                termios.tcsetattr(tty_fd, termios.TCSADRAIN, saved_tty)
            except (OSError, termios.error):
                pass

    err_open = err_fd >= 0
    try:
        while True:
            if prompter.is_prompting():
                _enter_cbreak()
            else:
                _leave_cbreak()
            watch = []
            if not sess.eof and sess.ask_fd >= 0:
                watch.append(sess.ask_fd)
            if prompter.is_prompting():
                watch.append(tty_fd)
            if err_open and not prompter.holding_full():
                watch.append(err_fd)
            try:
                ready = select.select(watch, [], [], 0.05)[0] if watch else []
            except (InterruptedError, OSError, ValueError):
                ready = []
            if sess.ask_fd in ready:
                prompter.handle_events(sess.read_events())
            if tty_fd in ready and prompter.is_prompting():
                try:
                    keys = os.read(tty_fd, 64)
                except OSError:
                    keys = b""
                if keys:
                    if prompter.handle_keys(keys):
                        try:
                            os.killpg(sess.pid, signal.SIGINT)
                        except OSError:
                            pass
            if err_fd in ready:
                try:
                    data = os.read(err_fd, 65536)
                except OSError:
                    data = b""
                if data:
                    prompter.handle_output(data)
                    continue
                err_open = False
            if sess.poll() is not None:
                if err_open:
                    while select.select([err_fd], [], [], 0.02)[0]:
                        try:
                            data = os.read(err_fd, 65536)
                        except OSError:
                            break
                        if not data:
                            break
                        prompter.handle_output(data)
                break
        code = sess.wait()
    finally:
        _leave_cbreak()
        prompter.flush_held()
        if old_int is not None:
            try:
                signal.signal(signal.SIGINT, old_int)
            except (ValueError, OSError, RuntimeError):
                pass
        if sess.stderr is not None:
            try:
                sess.stderr.close()
            except OSError:
                pass
        sess.close()
        os.close(tty_fd)
    return _exit_code(code)


def _open_dev_tty():
    try:
        return os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return None


def _run_interactive(argv, default_rung="fuse", prog="fusebox-cli",
                     require_tty=False):
    ap = exec_parser(prog, default_rung=default_rung)
    opts, ncmd = parse(ap, argv)
    explicit = getattr(opts, "_explicit", None) or set()
    if "ask" in explicit:
        ap.error("run answers on the terminal; --ask is for exec")
    if not _apply_config_if_given(opts):
        return 126
    head = argv[:len(argv) - ncmd]
    if head[-1:] == ["--"]:
        head = head[:-1]
    if sys.stdin.isatty() and sys.stdout.isatty():
        return _run_with_inner_pty(head, opts)
    any_tty = sys.stdin.isatty() or sys.stdout.isatty() or sys.stderr.isatty()
    if any_tty or require_tty:
        tty_fd = _open_dev_tty()
        if tty_fd is not None:
            return _run_with_dev_tty(head, opts, tty_fd)
    if require_tty:
        sb_core.warn("no controlling terminal for interactive prompts; "
                     "nothing ran")
        return 126
    return run_exec_opts(opts)


def cmd_exec(argv, default_rung="seccomp", prog="libfusebox exec"):
    opts, _ = parse(exec_parser(prog, default_rung=default_rung), argv)
    if not _apply_config_if_given(opts):
        return 126
    return run_exec_opts(opts)


def cmd_run(argv, default_rung="seccomp", prog="libfusebox run"):
    return _run_interactive(argv, default_rung=default_rung, prog=prog,
                            require_tty=True)


def cmd_probe(argv, prog="fusebox-cli probe"):
    ap = argparse.ArgumentParser(prog=prog)
    ap.add_argument("--json", action="store_true")
    opts = ap.parse_args(argv)
    from . import caps as sb_probe
    return sb_probe.main(opts.json)


def cmd_prompter(argv):
    from . import prompt as sb_prompt
    return sb_prompt.cmd_prompter(argv)


def cmd_rules(argv, prog="fusebox-cli rules"):
    ap = argparse.ArgumentParser(prog=prog)
    ap.add_argument("--config", required=True,
                    help="JSON config file to validate and print")
    opts = ap.parse_args(argv)
    try:
        data = fb_config.load_config(opts.config, missing_ok=False)
    except fb_config.ConfigError as e:
        sb_core.warn(str(e))
        return 1
    print("Config: %s" % opts.config)
    presets = []
    for key in ("rung", "sockets", "read_via", "timeout", "connect", "write",
                "secret", "protect_read", "read_ok", "gate", "protect_write",
                "deny_exec", "ask_exec",
                "trap_read", "no_handoff", "no_guard", "no_trap_exec"):
        if key in data and data[key] is not None:
            presets.append("%s=%r" % (key, data[key]))
    if presets:
        print("Presets: " + ", ".join(presets))
    rules = data.get("rules") or []
    print("Rules (%d):" % len(rules))
    if not rules:
        print("  none")
    for i, rule in enumerate(rules, 1):
        print("  %d. %s" % (i, fb_config.describe_rule(rule)))
    return 0


def main(argv=None):
    """Entry point for ``fusebox-cli`` (R1 ``--rung fuse`` default)."""
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv:
        sys.stderr.write(CLI_USAGE)
        return 2
    if argv[0] in ("-h", "--help"):
        sys.stdout.write(CLI_USAGE + "\n")
        exec_parser("fusebox-cli", default_rung="fuse").print_help(sys.stdout)
        return 0
    sub = argv[0]
    if sub == "exec":
        return cmd_exec(argv[1:], default_rung="fuse", prog="fusebox-cli exec")
    if sub == "run":
        return cmd_run(argv[1:], default_rung="fuse", prog="fusebox-cli run")
    if sub == "probe":
        return cmd_probe(argv[1:], prog="fusebox-cli probe")
    if sub == "prompter":
        return cmd_prompter(argv[1:])
    if sub == "rules":
        return cmd_rules(argv[1:], prog="fusebox-cli rules")

    # Direct form: fusebox-cli [--config FILE] [options] -- CMD ...
    ap = exec_parser("fusebox-cli", default_rung="fuse")
    opts, ncmd = parse(ap, argv)
    explicit = getattr(opts, "_explicit", None) or set()
    if not _apply_config_if_given(opts):
        return 126
    if "ask" in explicit:
        return run_exec_opts(opts)
    head = argv[:len(argv) - ncmd]
    if head[-1:] == ["--"]:
        head = head[:-1]
    if sys.stdin.isatty() and sys.stdout.isatty():
        return _run_with_inner_pty(head, opts)
    if sys.stdin.isatty() or sys.stdout.isatty() or sys.stderr.isatty():
        tty_fd = _open_dev_tty()
        if tty_fd is not None:
            return _run_with_dev_tty(head, opts, tty_fd)
    return run_exec_opts(opts)


def main_package(argv=None):
    """Entry point for ``python3 -m libfusebox`` and ``libfusebox.pyz``.

    Uses the subcommand-based CLI (``exec``, ``run``, ``probe``, ``prompter``,
    ``rules``).
    """
    argv = sys.argv[1:] if argv is None else list(argv)
    cmds = {
        "exec": lambda a: cmd_exec(a, default_rung="seccomp",
                                   prog="libfusebox exec"),
        "run": lambda a: cmd_run(a, default_rung="seccomp",
                                 prog="libfusebox run"),
        "probe": lambda a: cmd_probe(a, prog="libfusebox probe"),
        "prompter": cmd_prompter,
        "rules": lambda a: cmd_rules(a, prog="libfusebox rules"),
    }
    if not argv or argv[0] not in cmds:
        sys.stderr.write(PKG_USAGE)
        return 2
    return cmds[argv[0]](argv[1:])
