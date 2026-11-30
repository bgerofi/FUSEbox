"""Clean, PTY-free Python harness interface for libFUSEbox.

Exposes three integration levels over the supervisor's JSON-lines ``fd:``
approval socketpair, with zero PTY multiplexing or terminal framing:

1. ``run(cmd, ..., on_ask=cb)`` -> ``subprocess.CompletedProcess``:
   High-level synchronous runner mirroring ``subprocess.run()``, calling
   ``on_ask(AskRequest) -> Decision`` for interactive decisions while keeping
   ``stdin``/``stdout``/``stderr`` cleanly piped.
2. ``start(cmd, ...)`` -> ``Session``:
   Event-driven handle exposing ``proc``, selectable ``ask_fd``,
   ``read_events()``, and ``reply(req_id, decision)`` for async harnesses,
   GUIs/TUIs, and ``fusebox-cli``.
3. ``prepare_exec(cmd, ...)`` -> ``ExecSession``:
   Low-level argv + socketpair builder for custom spawners and remote
   terminal helpers.

Python 3.6+, standard library only, ASCII, no f-strings.
"""
import base64
import json
import math
import os
import queue
import signal
import socket
import subprocess
import threading

from . import config as fb_config
from . import core as sb_core

# Single-key prompt bindings shared by fusebox-cli and fusebox-cli prompter.
# Maps key -> (decision, scope, what, label).
# Scopes match libfusebox.core.Broker.answer: once | cmd | session (persisted).
PROMPT_KEYS = {
    "y": ("allow", "once", "file", "once"),
    "f": ("allow", "cmd", "file", "file"),
    "d": ("allow", "cmd", "dir", "dir"),
    "s": ("allow", "session", "dir", "dir, save"),
    "n": ("deny", "once", "file", "deny"),
    "x": ("deny", "cmd", "file", "deny file"),
}

_VALID_DECISIONS = ("allow", "deny")
_VALID_SCOPES = ("once", "cmd", "session")
_VALID_WHATS = ("file", "dir")


def format_request(req):
    """Format an ``AskRequest`` (or raw ask dict) as a readable prompt."""
    q = req.raw if isinstance(req, AskRequest) else req
    kind = q.get("kind", "?")
    raw_path = q.get("path", "")
    path = sb_core.show(raw_path)
    par = sb_core.show(os.fsencode(raw_path).rpartition(b"/")[0] or b"/")
    who = sb_core.show(q.get("exe", "?"))
    lines = ["[fusebox] %s %s" % (kind.upper(), path)]
    lines.append("  by %s (pid %s, %s)" % (
        who, q.get("pid", "?"), q.get("op", "?")
    ))
    if q.get("new_argv"):
        lines.append("  exec argv: %s" % sb_core.show(
            " ".join(q["new_argv"]), 200))
    elif q.get("argv"):
        lines.append("  process argv: %s" % sb_core.show(
            " ".join(q["argv"]), 200))
    if q.get("fresh"):
        lines.append("  written during this session")
    if kind == "connect":
        lines.append("  a server outside the sandbox: it may run what it is sent")
    lines.append(
        "  [y] once  [f] file  [d] dir %s  [s] dir, save  "
        "[n] deny  [x] deny file" % par
    )
    tmo = q.get("timeout")
    if (isinstance(tmo, (int, float)) and not isinstance(tmo, bool)
            and math.isfinite(tmo) and tmo > 0):
        lines.append("  no answer: denies after %gs" % tmo)
    return "\n".join(lines) + "\n"


class AskRequest(object):
    """One access-approval question emitted by the sandbox broker."""

    def __init__(self, id, kind, path, op="", pid=None, exe="", argv=None,
                 new_argv=None, fresh=False, timeout=None, raw=None):
        self.id = int(id)
        self.kind = kind
        self.path = path
        self.op = op
        self.pid = pid
        self.exe = exe
        self.argv = list(argv) if argv else []
        self.new_argv = list(new_argv) if new_argv is not None else None
        self.fresh = bool(fresh)
        self.timeout = timeout
        self.raw = dict(raw) if raw is not None else {
            "t": "ask",
            "id": self.id,
            "kind": self.kind,
            "path": self.path,
            "op": self.op,
            "pid": self.pid,
            "exe": self.exe,
            "argv": list(self.argv),
            "fresh": self.fresh,
        }
        self.cancelled = threading.Event()

    @classmethod
    def from_dict(cls, data):
        return cls(
            id=data["id"],
            kind=data.get("kind", ""),
            path=data.get("path", ""),
            op=data.get("op", ""),
            pid=data.get("pid"),
            exe=data.get("exe", ""),
            argv=data.get("argv"),
            new_argv=data.get("new_argv"),
            fresh=data.get("fresh", False),
            timeout=data.get("timeout"),
            raw=data,
        )

    def to_dict(self):
        return dict(self.raw)

    def __repr__(self):
        return "AskRequest(id=%r, kind=%r, path=%r)" % (
            self.id, self.kind, self.path
        )


class CancelEvent(object):
    """Notification that a previously issued AskRequest is no longer open."""

    def __init__(self, id, raw=None):
        self.id = int(id)
        self.raw = dict(raw) if raw is not None else {
            "t": "cancel",
            "id": self.id,
        }

    def __repr__(self):
        return "CancelEvent(id=%r)" % (self.id,)


class Decision(object):
    """Answer to an ``AskRequest``."""

    def __init__(self, decision, scope="once", what="file"):
        if decision not in _VALID_DECISIONS:
            raise ValueError("invalid decision: %r" % (decision,))
        if scope not in _VALID_SCOPES:
            raise ValueError("invalid scope: %r" % (scope,))
        if what not in _VALID_WHATS:
            raise ValueError("invalid what: %r" % (what,))
        self.decision = decision
        self.scope = scope
        self.what = what

    @classmethod
    def allow_once(cls):
        return cls("allow", "once", "file")

    @classmethod
    def allow_file(cls):
        return cls("allow", "cmd", "file")

    @classmethod
    def allow_dir(cls):
        return cls("allow", "cmd", "dir")

    @classmethod
    def allow_save(cls, what="dir"):
        return cls("allow", "session", what)

    @classmethod
    def deny(cls):
        return cls("deny", "once", "file")

    @classmethod
    def deny_file(cls):
        return cls("deny", "cmd", "file")

    @classmethod
    def deny_dir(cls):
        return cls("deny", "cmd", "dir")

    @classmethod
    def from_key(cls, key):
        dec, scope, what, _ = PROMPT_KEYS[key]
        return cls(dec, scope, what)

    def to_wire(self, req_id):
        return {
            "t": "answer",
            "id": int(req_id),
            "decision": self.decision,
            "scope": self.scope,
            "what": self.what,
        }

    def __eq__(self, other):
        if not isinstance(other, Decision):
            return False
        return (self.decision == other.decision
                and self.scope == other.scope
                and self.what == other.what)

    def __repr__(self):
        return "Decision(%r, %r, %r)" % (
            self.decision, self.scope, self.what
        )


def decode_event(line):
    """Decode one JSON-line wire message into AskRequest, CancelEvent, or None."""
    if isinstance(line, bytes):
        line = line.decode("utf-8", "replace")
    line = line.strip()
    if not line:
        return None
    try:
        msg = json.loads(line)
    except ValueError:
        return None
    if not isinstance(msg, dict) or "id" not in msg:
        return None
    tag = msg.get("t")
    if tag == "ask":
        return AskRequest.from_dict(msg)
    if tag == "cancel":
        return CancelEvent(msg["id"], raw=msg)
    return None


def encode_answer(req_id, decision):
    """Encode an answer for ``req_id`` as a JSON-lines wire frame."""
    if isinstance(decision, Decision):
        wire = decision.to_wire(req_id)
    elif isinstance(decision, tuple) and len(decision) == 3:
        wire = Decision(decision[0], decision[1], decision[2]).to_wire(req_id)
    elif isinstance(decision, dict):
        wire = Decision(
            decision.get("decision", "deny"),
            decision.get("scope", "once"),
            decision.get("what", "file"),
        ).to_wire(req_id)
    else:
        raise TypeError("expected Decision, 3-tuple, or dict; got %r"
                        % (type(decision).__name__,))
    return (json.dumps(wire) + "\n").encode("utf-8")


def flag_args(rung=None, ask=None, config=None, save_config=False,
              write=(), protect_write=(), secret=(), protect_read=(),
              read_ok=(), gate=(), connect=(), sockets=None, ask_timeout=None,
              rules=None, rules_b64=None, guard=True, trap_read=False,
              read_via=None, trap_exec=True, handoff=True, mode=None,
              verbose=False, log=None, stats=None, extra_args=(),
              deny_exec=(), ask_exec=()):
    """Translate Python keyword options into ``libfusebox exec`` CLI flags."""
    args = []
    if config:
        args += ["--config", str(config)]
    if save_config:
        args.append("--save-config")
    if rung is not None:
        args += ["--rung", str(rung)]
    if mode is not None:
        args += ["--mode", str(mode)]
    if ask is not None:
        args += ["--ask", str(ask)]
    if ask_timeout is not None:
        args += ["--timeout", str(ask_timeout)]
    if sockets is not None:
        args += ["--sockets", str(sockets)]
    if read_via is not None:
        args += ["--read-via", str(read_via)]
    for flag, seq in (
        ("--write", write),
        ("--protect-write", protect_write),
        ("--secret", secret),
        ("--protect-read", protect_read),
        ("--read-ok", read_ok),
        ("--gate", gate),
        ("--connect", connect),
        ("--deny-exec", deny_exec),
        ("--ask-exec", ask_exec),
    ):
        for item in seq:
            args += [flag, str(item)]
    if rules is not None and not rules_b64:
        payload = json.dumps({"rules": list(rules)}).encode("utf-8")
        rules_b64 = base64.b64encode(payload).decode("ascii")
    if rules_b64:
        args += ["--rules-b64", str(rules_b64)]
    if not guard:
        args.append("--no-guard")
    if trap_read:
        args.append("--trap-read")
    if not trap_exec:
        args.append("--no-trap-exec")
    if not handoff:
        args.append("--no-handoff")
    if verbose:
        args.append("-v")
    if log:
        args += ["--log", str(log)]
    if stats:
        args += ["--stats", str(stats)]
    args += [str(a) for a in extra_args]
    return args


def _default_rung_for_call(rung, config):
    """Default to R1 (``fuse``) unless ``rung`` or ``config`` selects one."""
    if rung is not None:
        return rung
    if config:
        try:
            data = fb_config.load_config(str(config), missing_ok=False)
        except fb_config.ConfigError:
            # Let the supervisor report the error cleanly on stderr and exit 126.
            return "fuse"
        if data.get("rung") is not None:
            return None
    return "fuse"


def _self_argv():
    from . import cli
    return cli._self_argv()


def build_exec_argv(cmd, rung="fuse", ask="deny", **kwargs):
    """Build a subprocess argv for ``libfusebox exec``."""
    args = flag_args(rung=rung, ask=ask, **kwargs)
    return _self_argv() + ["exec"] + args + ["--"] + list(cmd)


class ExecSession(object):
    """A prepared ``libfusebox exec`` invocation wired to an approval socketpair.

    Callers that manage their own ``subprocess.Popen`` (e.g. a remote
    terminal helper) spawn ``subprocess.Popen(sess.argv,
    pass_fds=(sess.child_fd,), ...)``, call ``sess.close_child()``, and drive
    ``sess.read_events()`` / ``sess.feed_bytes()`` and ``sess.send_answer()``.
    """

    def __init__(self, argv, sock, child_sock):
        self.argv = argv
        self.sock = sock
        self.child_sock = child_sock
        self._buf = b""
        self.eof = False

    @property
    def sock_fd(self):
        return self.sock.fileno() if self.sock is not None else -1

    @property
    def child_fd(self):
        return self.child_sock.fileno() if self.child_sock is not None else -1

    def feed_bytes(self, data):
        """Feed raw bytes read from ``sock_fd`` and return decoded events."""
        self._buf += data
        events = []
        while b"\n" in self._buf:
            line, self._buf = self._buf.split(b"\n", 1)
            ev = decode_event(line)
            if ev is not None:
                events.append(ev)
        return events

    def read_events(self):
        """Read once from ``sock_fd`` and return decoded events (sets ``eof``)."""
        sock = self.sock
        if sock is None or self.eof:
            return []
        try:
            fd = sock.fileno()
            if fd < 0:
                self.eof = True
                return []
            data = os.read(fd, 65536)
        except OSError:
            data = b""
        if not data:
            self.eof = True
            return []
        return self.feed_bytes(data)

    def send_answer(self, req_id, decision):
        """Send an approval answer to the supervisor; False if closed."""
        sock = self.sock
        if sock is None:
            return False
        payload = encode_answer(req_id, decision)
        try:
            sock.sendall(payload)
            return True
        except OSError:
            return False

    def close_child(self):
        if self.child_sock is not None:
            try:
                self.child_sock.close()
            finally:
                self.child_sock = None

    def close(self):
        self.close_child()
        if self.sock is not None:
            sock = self.sock
            self.sock = None
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def prepare_exec(cmd, opts=(), extra=(), rules_b64=None, config=None,
                 save_config=False, rung=None, **kwargs):
    """Prepare a sandboxed ``exec`` invocation with an approval socketpair.

    ``opts`` and ``extra`` accept raw CLI option lists; keyword arguments
    accepted by ``flag_args`` are also supported.  When ``rung`` is omitted,
    ``libfusebox exec``'s own default or ``--config`` / ``opts`` governs the
    rung.
    """
    ours, theirs = socket.socketpair()
    try:
        flag_list = flag_args(
            rung=rung,
            ask="fd:%d" % theirs.fileno(),
            config=config,
            save_config=save_config,
            rules_b64=rules_b64,
            **kwargs
        )
        args = ["exec"] + flag_list + list(extra) + list(opts)
        if args[-1:] != ["--"]:
            args.append("--")
        argv = _self_argv() + args + list(cmd)
    except Exception:
        ours.close()
        theirs.close()
        raise
    return ExecSession(argv, ours, theirs)


class Session(object):
    """A running libFUSEbox process with an event-driven approval channel."""

    def __init__(self, args, exec_session, proc):
        self.args = list(args)
        self._exec = exec_session
        self.proc = proc

    @property
    def argv(self):
        return self._exec.argv

    @property
    def pid(self):
        return self.proc.pid

    @property
    def stdin(self):
        return self.proc.stdin

    @property
    def stdout(self):
        return self.proc.stdout

    @property
    def stderr(self):
        return self.proc.stderr

    @property
    def ask_fd(self):
        return self._exec.sock_fd

    @property
    def eof(self):
        return self._exec.eof

    def read_events(self):
        """Read available ``AskRequest`` / ``CancelEvent`` objects."""
        return self._exec.read_events()

    def reply(self, req_id, decision):
        """Send a ``Decision`` (or 3-tuple) for ``req_id``."""
        return self._exec.send_answer(req_id, decision)

    def poll(self):
        return self.proc.poll()

    def wait(self, timeout=None):
        return self.proc.wait(timeout=timeout)

    def terminate(self):
        self.proc.terminate()

    def kill(self):
        self.proc.kill()

    def close(self):
        """Close the approval socket (causes any waiting ask to fail closed)."""
        self._exec.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        # Close ask channel first so a blocked supervisor unblocks and exits.
        self.close()
        if self.proc.poll() is None:
            if exc_type is not None:
                try:
                    self.proc.terminate()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    self.proc.kill()
                except OSError:
                    pass
                self.proc.wait()


def _popen_text_kwargs(text, encoding, errors):
    kw = {}
    if encoding is not None:
        kw["encoding"] = encoding
    if errors is not None:
        kw["errors"] = errors
    if text:
        # Python 3.6 uses universal_newlines instead of text.
        kw["universal_newlines"] = True
    return kw


def start(cmd, rung=None, config=None, save_config=False,
          stdin=None, stdout=None, stderr=None, cwd=None, env=None,
          text=False, encoding=None, errors=None,
          start_new_session=True, preexec_fn=None, close_fds=True,
          opts=(), extra=(), **kwargs):
    """Start ``cmd`` under libFUSEbox and return an event-driven ``Session``.

    Defaults to R1 (``fuse``) unless overridden by ``rung`` or ``config``,
    and ``start_new_session=True`` so piped harnesses never leak their
    controlling terminal into the sandboxed child.
    """
    eff_rung = _default_rung_for_call(rung, config)
    exec_sess = prepare_exec(
        cmd, opts=opts, extra=extra, config=config,
        save_config=save_config, rung=eff_rung, **kwargs
    )
    popen_kw = _popen_text_kwargs(text, encoding, errors)
    try:
        proc = subprocess.Popen(
            exec_sess.argv,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            cwd=cwd,
            env=env,
            pass_fds=(exec_sess.child_fd,),
            start_new_session=start_new_session,
            preexec_fn=preexec_fn,
            close_fds=close_fds,
            **popen_kw
        )
    except Exception:
        exec_sess.close()
        raise
    finally:
        exec_sess.close_child()
    return Session(cmd, exec_sess, proc)


def _normalize_decision(ans):
    if ans is None:
        return Decision.deny()
    if isinstance(ans, Decision):
        return ans
    if isinstance(ans, tuple) and len(ans) == 3:
        return Decision(ans[0], ans[1], ans[2])
    sb_core.warn("on_ask returned unsupported value %r; denying" % (ans,))
    return Decision.deny()


def _kill_proc(proc, start_new_session):
    if start_new_session:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def run(cmd, rung=None, ask=None, on_ask=None, on_cancel=None,
        config=None, save_config=False,
        stdin=None, input=None, stdout=None, stderr=None,
        capture_output=False, cwd=None, env=None,
        text=False, encoding=None, errors=None,
        check=False, timeout=None, start_new_session=True,
        opts=(), extra=(), **kwargs):
    """Run ``cmd`` inside libFUSEbox and return ``subprocess.CompletedProcess``.

    Mirrors ``subprocess.run()``:

    - Defaults to R1 (``fuse``) unless ``rung`` or ``config`` specifies one.
    - Defaults to ``start_new_session=True`` so piped harnesses never expose
      their controlling terminal to the sandboxed process.
    - Pass ``on_ask=fn`` (``(AskRequest) -> Decision | None``) to handle
      access approvals in Python; returning ``None`` or raising fails closed.
    - Pass ``on_cancel=fn`` (``(req_id) -> None``) to be notified when an
      open request is withdrawn (e.g. on ``ask_timeout``).
    - Without ``on_ask``, uses ``ask`` (default ``"deny"``).
    """
    if on_ask is not None and ask is not None:
        raise ValueError("on_ask and ask arguments may not both be used.")
    if input is not None:
        if stdin is not None:
            raise ValueError("stdin and input arguments may not both be used.")
        stdin = subprocess.PIPE
    if capture_output:
        if stdout is not None or stderr is not None:
            raise ValueError(
                "stdout and stderr arguments may not be used with capture_output."
            )
        stdout = subprocess.PIPE
        stderr = subprocess.PIPE

    cmd_list = list(cmd)
    if on_ask is None:
        eff_rung = _default_rung_for_call(rung, config)
        eff_ask = "deny" if ask is None else ask
        flag_list = flag_args(
            rung=eff_rung,
            ask=eff_ask,
            config=config,
            save_config=save_config,
            **kwargs
        )
        args = ["exec"] + flag_list + list(extra) + list(opts)
        if args[-1:] != ["--"]:
            args.append("--")
        argv = _self_argv() + args + cmd_list
        popen_kw = _popen_text_kwargs(text, encoding, errors)
        proc = subprocess.Popen(
            argv,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            cwd=cwd,
            env=env,
            start_new_session=start_new_session,
            **popen_kw
        )
        try:
            out, err = proc.communicate(input=input, timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_proc(proc, start_new_session)
            out, err = proc.communicate()
            raise subprocess.TimeoutExpired(
                cmd_list, timeout, output=out, stderr=err
            )
        res = subprocess.CompletedProcess(cmd_list, proc.returncode, out, err)
        if check:
            res.check_returncode()
        return res

    # Callback-driven interactive mode via Session + reader/worker threads.
    sess = start(
        cmd_list,
        rung=rung,
        config=config,
        save_config=save_config,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        cwd=cwd,
        env=env,
        text=text,
        encoding=encoding,
        errors=errors,
        start_new_session=start_new_session,
        opts=opts,
        extra=extra,
        **kwargs
    )
    lock = threading.Lock()
    pending = {}
    work_q = queue.Queue()

    def _reader():
        try:
            while not sess.eof:
                events = sess.read_events()
                for ev in events:
                    if isinstance(ev, AskRequest):
                        with lock:
                            pending[ev.id] = ev
                        work_q.put(ev)
                    elif isinstance(ev, CancelEvent):
                        with lock:
                            req = pending.pop(ev.id, None)
                        if req is not None:
                            req.cancelled.set()
                        if on_cancel is not None:
                            try:
                                on_cancel(ev.id)
                            except Exception as e:
                                sb_core.warn("on_cancel failed: %s" % e)
        finally:
            with lock:
                for req in pending.values():
                    req.cancelled.set()
                pending.clear()
            work_q.put(None)

    def _worker():
        while True:
            req = work_q.get()
            if req is None:
                return
            if req.cancelled.is_set():
                continue
            try:
                ans = _normalize_decision(on_ask(req))
            except Exception as e:
                sb_core.warn("on_ask raised %s; denying" % e)
                ans = Decision.deny()
            with lock:
                still_open = (not req.cancelled.is_set()
                              and pending.pop(req.id, None) is not None)
            if still_open:
                sess.reply(req.id, ans)

    t_reader = threading.Thread(target=_reader, daemon=True)
    t_worker = threading.Thread(target=_worker, daemon=True)
    t_reader.start()
    t_worker.start()

    try:
        try:
            out, err = sess.proc.communicate(input=input, timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_proc(sess.proc, start_new_session)
            sess.close()
            out, err = sess.proc.communicate()
            raise subprocess.TimeoutExpired(
                cmd_list, timeout, output=out, stderr=err
            )
    finally:
        sess.close()
        t_reader.join(timeout=1.0)
        t_worker.join(timeout=1.0)

    res = subprocess.CompletedProcess(cmd_list, sess.proc.returncode, out, err)
    if check:
        res.check_returncode()
    return res
