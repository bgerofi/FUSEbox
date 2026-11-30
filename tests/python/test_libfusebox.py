"""Standalone tests for libFUSEbox and fusebox-cli.

Run with ``pytest`` or directly via ``python3 tests/python/test_libfusebox.py``.
"""

import ast
import json
import os
import pty
import select
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

import pytest

# Allow running directly without an editable install
# (python3 tests/python/test_libfusebox.py).
_SRC = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "..",
                                     "src", "python"))
if os.path.isdir(os.path.join(_SRC, "libfusebox")) and _SRC not in sys.path:
    sys.path.insert(0, _SRC)

import libfusebox  # noqa: E402
from libfusebox import cli as fb_cli  # noqa: E402
from libfusebox import config as fb_config  # noqa: E402
from libfusebox import AskRequest, CancelEvent, Decision  # noqa: E402

PY = sys.executable
PROBE = libfusebox.probe()
USABLE = list(PROBE.get("rungs", []))


def _need(rung):
    __tracebackhide__ = True
    if rung not in USABLE:
        pytest.skip("rung %s is not usable on this host (rungs=%r)"
                    % (rung, USABLE))


def _fusebox_cli_argv():
    """Return argv to invoke fusebox-cli via the installed launcher or module."""
    launcher = os.path.join(os.path.dirname(PY), "fusebox-cli")
    if os.path.isfile(launcher) and os.access(launcher, os.X_OK):
        return [launcher]
    return [PY, "-c",
            "import sys, libfusebox.cli; sys.exit(libfusebox.cli.main())"]


class _HomeArea(object):
    """Scratch tree under $HOME so R1 FUSE gates it (unlike /tmp)."""

    def __init__(self):
        self.d = None

    def __enter__(self):
        self.d = os.path.realpath(tempfile.mkdtemp(
            prefix=".libfusebox-test-", dir=os.path.expanduser("~")))
        return self

    def __exit__(self, *exc):
        if self.d:
            shutil.rmtree(self.d, ignore_errors=True)

    def p(self, *parts):
        return os.path.join(self.d, *parts)


def _run_in_pty(argv, answers, cwd=None, timeout=30.0):
    """Run ``argv`` on a real PTY and feed keys from ``answers`` when prompted.

    ``answers`` is a list of byte strings sent one per detected fusebox prompt.
    Returns ``(returncode, output_str, slave_rdev)``.
    """
    master, slave = pty.openpty()
    slave_rdev = os.fstat(slave).st_rdev
    proc = None
    out = b""
    idx = 0
    seen_prompts = 0
    try:
        proc = subprocess.Popen(
            argv, stdin=slave, stdout=slave, stderr=slave,
            cwd=cwd, start_new_session=True,
        )
        os.close(slave)
        slave = -1
        deadline = time.time() + timeout
        while time.time() < deadline:
            r, _, _ = select.select([master], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    chunk = b""
                if chunk:
                    out += chunk
                    count = out.count(b"[y] once")
                    while seen_prompts < count and idx < len(answers):
                        seen_prompts += 1
                        os.write(master, answers[idx])
                        idx += 1
                    continue
            if proc.poll() is not None:
                while select.select([master], [], [], 0.05)[0]:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    out += chunk
                break
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
            raise AssertionError("PTY command timed out:\n%s"
                                 % out.decode("utf-8", errors="replace"))
        return proc.returncode, out.decode("utf-8", errors="replace"), slave_rdev
    finally:
        if slave >= 0:
            os.close(slave)
        os.close(master)


def test_every_module_is_ascii_python36_and_stdlib_only():
    """libFUSEbox must run on Python 3.6+ hosts via .pyz with zero external
    dependencies, pure ASCII source, generic defaults, and a PTY-free
    session library layer."""
    pkg_dir = os.path.dirname(os.path.abspath(libfusebox.__file__))
    files = sorted(f for f in os.listdir(pkg_dir) if f.endswith(".py"))
    assert len(files) >= 12, files
    assert "relay.py" not in files
    assert "session.py" in files
    assert libfusebox.PROTECTED_WRITE == []
    assert set(libfusebox.SECRETS) == {
        ".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud", ".config/gh",
        ".kube", ".docker", ".netrc", ".git-credentials", ".password-store",
        ".pki", ".local/share/keyrings", ".mozilla",
        ".config/google-chrome", ".config/chromium", ".npmrc", ".pypirc",
    }
    stdlib = (set(getattr(sys, "stdlib_module_names", ()))
              | set(sys.builtin_module_names))
    for name in files:
        path = os.path.join(pkg_dir, name)
        raw = open(path, "rb").read()
        text = raw.decode("ascii")
        assert "_lva;" not in text, name
        tree = ast.parse(text, filename=path, feature_version=(3, 6))
        for node in ast.walk(tree):
            assert not isinstance(node, ast.JoinedStr), (
                "f-string in %s:%d" % (name, node.lineno))
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if stdlib:
                        assert top in stdlib or top == "libfusebox", (
                            name, alias.name)
                    if name == "session.py":
                        assert alias.name not in ("pty", "tty", "termios"), alias.name
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top = node.module.split(".", 1)[0]
                if stdlib:
                    assert top in stdlib or top == "libfusebox", (
                        name, node.module)
                if name == "session.py":
                    assert node.module not in ("pty", "tty", "termios"), node.module
    print("every module is ascii python36 and stdlib only: OK")


def test_config_loads_validates_and_rejects_broken_files():
    """--config uses default.json format, reads read-only dirs without making
    lock files, and fails closed on missing or invalid configs."""
    with tempfile.TemporaryDirectory() as d:
        missing = os.path.join(d, "nope.json")
        with pytest.raises(fb_config.ConfigError):
            fb_config.load_config(missing, missing_ok=False)
        assert fb_config.load_config(missing, missing_ok=True) == {"rules": []}

        ro = os.path.join(d, "ro")
        os.makedirs(ro)
        cfg = os.path.join(ro, "policy.json")
        with open(cfg, "w") as f:
            json.dump({
                "rung": "fuse",
                "sockets": "deny",
                "connect": ["/run/user/1000/bus"],
                "timeout": 15,
                "write": ["/tmp/work"],
                "rules": [
                    {"kind": "write", "path": "/data/proj", "sub": True,
                     "decision": "allow"},
                    {"kind": "connect", "path": "@dbus", "decision": "allow"},
                ],
            }, f)
        os.chmod(ro, 0o500)
        try:
            data = fb_config.load_config(cfg)
            assert data["rung"] == "fuse"
            assert len(data["rules"]) == 2
            assert not os.path.exists(cfg + ".lock")
        finally:
            os.chmod(ro, 0o700)

        bad_payloads = [
            "{",
            "[]",
            '{"rules": "bad"}',
            '{"rung": "bogus"}',
            '{"sockets": "allow"}',
            '{"timeout": -1}',
            '{"timeout": true}',
            '{"write": [123]}',
            '{"trap_read": "yes"}',
            json.dumps({"rules": [{"kind": "fly", "path": "/a",
                                   "decision": "allow"}]}),
            json.dumps({"rules": [{"kind": "write", "path": "rel/p",
                                   "decision": "allow"}]}),
        ]
        for i, payload in enumerate(bad_payloads):
            bp = os.path.join(d, "bad-%d.json" % i)
            with open(bp, "w") as f:
                f.write(payload)
            with pytest.raises(fb_config.ConfigError):
                fb_config.load_config(bp)
    print("config loads validates and rejects broken files: OK")


def test_config_add_and_forget_rules_are_private_dated_and_deduplicated():
    """Persisting rules uses 0600 files, deduplicates by content, and
    grant_error refuses overly wide or secret grants."""
    with tempfile.TemporaryDirectory() as d:
        cfg = os.path.join(d, "sub", "policy.json")
        r1 = {"kind": "write", "path": "/data/a", "sub": True,
              "decision": "allow"}
        r2 = {"kind": "write", "path": "/data/b", "sub": False,
              "decision": "deny"}
        assert fb_config.add_rule(cfg, r1) is True
        assert fb_config.add_rule(cfg, dict(r1, saved="2020-01-01")) is False
        assert fb_config.add_rule(cfg, r2) is True
        assert stat.S_IMODE(os.stat(cfg).st_mode) == 0o600
        loaded = fb_config.load_config(cfg)
        assert [r["path"] for r in loaded["rules"]] == ["/data/a", "/data/b"]
        assert "saved" in loaded["rules"][0]
        assert fb_config.forget_rule(cfg, r1) is True
        assert fb_config.forget_rule(cfg, r1) is False
        assert [r["path"] for r in fb_config.load_config(cfg)["rules"]] == [
            "/data/b"]

        home = "/home/u"
        assert fb_config.grant_error(
            {"kind": "write", "path": home + "/proj", "sub": True,
             "decision": "allow"}, home) == ""
        for bad in (
            {"kind": "write", "path": home, "sub": True, "decision": "allow"},
            {"kind": "write", "path": "/", "sub": True, "decision": "allow"},
            {"kind": "write", "path": home + "/.ssh/k", "sub": False,
             "decision": "allow"},
            {"kind": "exec", "path": "/usr/bin/curl", "sub": False,
             "decision": "allow"},
        ):
            assert fb_config.grant_error(bad, home), bad
    print("config add and forget rules are private dated and deduplicated: OK")


def test_apply_config_lets_cli_flags_override_config_presets():
    """Explicit CLI scalars win over --config presets; list options prepend
    config entries before CLI entries."""
    ap = fb_cli.exec_parser("fusebox-cli", default_rung="fuse")
    data = {
        "rung": "seccomp",
        "sockets": "ask",
        "timeout": 12,
        "write": ["/cfg/a"],
        "rules": [{"kind": "write", "path": "/cfg/b", "sub": True,
                   "decision": "allow"}],
    }
    opts1, _ = fb_cli.parse(ap, ["--write", "/cli/w", "--", "true"])
    fb_config.apply_config(opts1, data, explicit=opts1._explicit)
    assert opts1.rung == "seccomp"
    assert opts1.sockets == "ask"
    assert opts1.timeout == 12.0
    assert opts1.write == ["/cfg/a", "/cli/w"]
    assert len(opts1._config_rules) == 1

    opts2, _ = fb_cli.parse(
        ap, ["--rung", "fuse", "--sockets", "deny", "--timeout", "0",
             "--write", "/cli/w", "--", "true"])
    fb_config.apply_config(opts2, data, explicit=opts2._explicit)
    assert opts2.rung == "fuse"
    assert opts2.sockets == "deny"
    assert opts2.timeout == 0.0
    assert opts2.write == ["/cfg/a", "/cli/w"]
    print("apply config lets cli flags override config presets: OK")


def test_build_pyz_is_deterministic_runnable_and_importable():
    """libfusebox.pyz is byte-reproducible, runs as a zipapp, and can be
    imported from sys.path by a host Python without libfusebox installed."""
    a, b = libfusebox.build_pyz(), libfusebox.build_pyz()
    assert a == b
    assert a.startswith(b"#!/usr/bin/env python3\n")
    host_py = shutil.which("python3") or PY
    with tempfile.TemporaryDirectory() as d:
        pyz = os.path.join(d, "libfusebox.pyz")
        with open(pyz, "wb") as f:
            f.write(a)
        r = subprocess.run([host_py, pyz, "probe", "--json"],
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r
        info = json.loads(r.stdout)
        assert "rungs" in info

        r = subprocess.run(
            [host_py, "-c",
             "import sys; sys.path.insert(0, sys.argv[1]); "
             "import libfusebox, libfusebox.bwrap; "
             "print(libfusebox.VERSION, "
             "bool(libfusebox.bwrap.stub_source()))", pyz],
            capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        assert libfusebox.VERSION in r.stdout and "True" in r.stdout, r.stdout
    print("build pyz is deterministic runnable and importable: OK")


def test_library_probe_and_rung_helpers():
    """Top-level probe/usable_rungs/pick_rung agree with each other."""
    info = libfusebox.probe()
    rungs = libfusebox.usable_rungs(info)
    picked = libfusebox.pick_rung(info)
    assert isinstance(info, dict) and "rungs" in info
    assert rungs == info["rungs"]
    assert picked == (rungs[0] if rungs else None)
    print("library probe and rung helpers: OK")


def test_library_run_returns_completed_process_enforces_config_and_isolates_tty():
    """libfusebox.run mimics subprocess.run (returns CompletedProcess),
    defaults to R1 (fuse) and start_new_session=True (no /dev/tty leak),
    enforces --config rules, and write-protects the config file itself."""
    _need("fuse")
    with _HomeArea() as a:
        allowed = a.p("allowed")
        blocked = a.p("allowed", "blocked")
        denied_dir = a.p("outside")
        os.makedirs(blocked)
        os.makedirs(denied_dir)
        secret = a.p("secret.txt")
        with open(secret, "w") as f:
            f.write("topsecret\n")
        cfg = os.path.join(allowed, "policy.json")
        orig_cfg = {
            "rules": [
                {"kind": "write", "path": allowed, "sub": True,
                 "decision": "allow"},
                {"kind": "write", "path": blocked, "sub": True,
                 "decision": "deny"},
                {"kind": "read", "path": secret, "sub": False,
                 "decision": "deny"},
            ]
        }
        with open(cfg, "w") as f:
            json.dump(orig_cfg, f)

        # 1. Allowed write + capture_output + text + stdin input.
        ok_file = os.path.join(allowed, "ok.txt")
        res = libfusebox.run(
            ["/bin/sh", "-c", "cat > " + ok_file + " && echo done"],
            config=cfg, input="from-stdin\n", capture_output=True, text=True,
        )
        assert isinstance(res, subprocess.CompletedProcess)
        assert res.returncode == 0
        assert res.stdout == "done\n"
        assert open(ok_file).read() == "from-stdin\n"

        # 2. Explicitly denied subtree inside allowed dir fails; check=True raises.
        bad_file = os.path.join(blocked, "no.txt")
        with pytest.raises(subprocess.CalledProcessError):
            libfusebox.run(
                ["/bin/sh", "-c", "echo bad > " + bad_file],
                config=cfg, capture_output=True, check=True,
            )
        assert not os.path.exists(bad_file)

        # 3. Unlisted dir fails closed under default ask="deny".
        out_file = os.path.join(denied_dir, "no.txt")
        res = libfusebox.run(
            ["/bin/sh", "-c", "echo bad > " + out_file],
            config=cfg, capture_output=True,
        )
        assert res.returncode != 0 and not os.path.exists(out_file)

        # 4. Denied read fails.
        res = libfusebox.run(
            ["/bin/sh", "-c", "cat " + secret + " >/dev/null"],
            config=cfg, capture_output=True,
        )
        assert res.returncode != 0

        # 5. The config file itself is write-protected even inside allowed/.
        res = libfusebox.run(
            ["/bin/sh", "-c", "echo pwned > " + cfg],
            config=cfg, capture_output=True,
        )
        assert res.returncode != 0
        assert json.load(open(cfg)) == orig_cfg

        # 6. Missing config returns exit 126 cleanly without running anything.
        res = libfusebox.run(
            ["/bin/echo", "should-not-run"],
            config=a.p("missing.json"), capture_output=True, text=True,
        )
        assert res.returncode == 126
        assert "should-not-run" not in res.stdout
        assert "nothing ran" in res.stderr

        # 7. Default start_new_session=True detaches /dev/tty so piped
        #    harnesses never expose their terminal to the sandboxed process.
        res = libfusebox.run(
            [PY, "-c",
             "import errno\n"
             "try:\n"
             "  open('/dev/tty', 'r')\n"
             "  print('OPENED')\n"
             "except OSError as e:\n"
             "  print('NO_TTY', e.errno == errno.ENXIO)\n"],
            capture_output=True, text=True,
        )
        assert res.returncode == 0
        assert "NO_TTY True" in res.stdout, res.stdout
    print("library run returns completed process enforces config and isolates tty: OK")


def test_library_run_with_on_ask_callback_and_cancel_timeout():
    """libfusebox.run(on_ask=...) delivers structured AskRequests while
    piping stdio cleanly, fails closed on None/exception, and signals
    req.cancelled + on_cancel on ask_timeout."""
    _need("fuse")
    with _HomeArea() as a:
        # 1. Allow via callback while capturing stdout cleanly.
        target_ok = a.p("cb-allow.txt")
        seen = []

        def allow_cb(req):
            seen.append(req)
            assert isinstance(req, AskRequest)
            if req.kind == "write" and req.path == target_ok:
                return Decision.allow_once()
            return Decision.deny()

        res = libfusebox.run(
            ["/bin/sh", "-c", "echo cb-ok > " + target_ok + " && echo printed"],
            on_ask=allow_cb, capture_output=True, text=True,
        )
        assert res.returncode == 0, res
        assert res.stdout == "printed\n"
        assert open(target_ok).read().strip() == "cb-ok"
        assert any(r.kind == "write" and r.path == target_ok for r in seen)

        # 2. Callback returning None or raising fails closed (denies).
        for bad_cb in (lambda req: None, lambda req: 1 / 0):
            t_deny = a.p("cb-deny-%d.txt" % id(bad_cb))
            res = libfusebox.run(
                ["/bin/sh", "-c", "echo bad > " + t_deny],
                on_ask=bad_cb, capture_output=True, text=True,
            )
            assert res.returncode != 0 and not os.path.exists(t_deny)

        # 3. Unanswered callback receives req.cancelled and on_cancel on timeout.
        t_tmo = a.p("cb-tmo.txt")
        cancelled_ids = []
        event_fired = []

        def slow_cb(req):
            event_fired.append(req.cancelled.wait(5.0))
            return Decision.allow_once()

        t0 = time.time()
        res = libfusebox.run(
            ["/bin/sh", "-c", "echo late > " + t_tmo],
            on_ask=slow_cb,
            on_cancel=lambda qid: cancelled_ids.append(qid),
            ask_timeout=0.4,
            capture_output=True,
            text=True,
        )
        elapsed = time.time() - t0
        assert res.returncode != 0 and not os.path.exists(t_tmo)
        assert elapsed < 5.0, elapsed
        assert cancelled_ids and event_fired == [True], (
            cancelled_ids, event_fired)
    print("library run with on_ask callback and cancel timeout: OK")


def test_library_start_and_prepare_exec_event_loops():
    """Both start() (Session) and prepare_exec() (ExecSession) expose a
    clean event-driven fd loop for async harnesses and custom spawners."""
    _need("fuse")
    with _HomeArea() as a:
        # 1. High-level event-driven Session via libfusebox.start().
        t1 = a.p("start-ok.txt")
        with libfusebox.start(
            ["/bin/sh", "-c", "echo hi > " + t1 + " && echo from-start"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as sess:
            asked = []
            while sess.poll() is None or not sess.eof:
                watch = [sess.ask_fd] if not sess.eof else []
                if watch and select.select(watch, [], [], 0.1)[0]:
                    for ev in sess.read_events():
                        if isinstance(ev, AskRequest):
                            asked.append(ev)
                            sess.reply(ev.id, Decision.allow_once())
                elif sess.poll() is not None:
                    break
            out = sess.stdout.read().decode("utf-8")
            rc = sess.wait(timeout=10)
        assert rc == 0 and out == "from-start\n"
        assert open(t1).read().strip() == "hi"
        assert any(r.kind == "write" and r.path == t1 for r in asked)

        # 2. Low-level ExecSession via libfusebox.prepare_exec().
        for dec, want_ok in ((Decision.allow_once(), True),
                             (Decision.deny(), False)):
            target = a.p("prep-%s.txt" % dec.decision)
            with libfusebox.prepare_exec(
                ["/bin/sh", "-c", "echo ok > " + target],
                opts=["--rung", "fuse"],
            ) as exec_sess:
                proc = subprocess.Popen(
                    exec_sess.argv, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    pass_fds=(exec_sess.child_fd,),
                )
                exec_sess.close_child()
                seen = []
                deadline = time.time() + 30
                while time.time() < deadline and not exec_sess.eof:
                    if select.select([exec_sess.sock_fd], [], [], 0.1)[0]:
                        for ev in exec_sess.read_events():
                            if isinstance(ev, AskRequest):
                                seen.append(ev)
                                exec_sess.send_answer(ev.id, dec)
                    elif proc.poll() is not None:
                        break
                out, err = proc.communicate(timeout=15)
            assert seen and any(q.kind == "write" for q in seen), (
                seen, out, err)
            if want_ok:
                assert proc.returncode == 0, (out, err)
                assert open(target).read().strip() == "ok"
            else:
                assert proc.returncode != 0
                assert not os.path.exists(target)
    print("library start and prepare_exec event loops: OK")


def test_fusebox_cli_subcommands_config_errors_and_overrides():
    """fusebox-cli probe/rules, missing/broken --config fail closed (exit
    126), -- disambiguates commands matching subcommand names, --strict /
    --frames are absent, and CLI flags override --config."""
    cli = _fusebox_cli_argv()

    # probe --json
    r = subprocess.run(cli + ["probe", "--json"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and '"rungs"' in r.stdout, r

    # --strict and --frames are not part of fusebox-cli.
    for removed in ("--strict", "--frames"):
        r = subprocess.run(cli + [removed, "--", "true"],
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 2, (removed, r)

    with _HomeArea() as a:
        # Missing --config -> exit 126, nothing runs.
        mark = a.p("should-not-exist")
        r = subprocess.run(
            cli + ["--config", a.p("missing.json"), "--",
                   "/bin/sh", "-c", "touch " + mark],
            capture_output=True, text=True, timeout=30)
        assert r.returncode == 126, r
        assert not os.path.exists(mark)

        # Broken --config -> exit 126, nothing runs.
        bad = a.p("broken.json")
        with open(bad, "w") as f:
            f.write("{not json")
        r = subprocess.run(
            cli + ["--config", bad, "--", "/bin/sh", "-c", "touch " + mark],
            capture_output=True, text=True, timeout=30)
        assert r.returncode == 126, r
        assert not os.path.exists(mark)

        # fusebox-cli rules --config FILE validates and prints rules.
        allowed = a.p("ok")
        extra = a.p("extra")
        os.makedirs(allowed)
        os.makedirs(extra)
        cfg = a.p("policy.json")
        with open(cfg, "w") as f:
            json.dump({
                "rung": "fuse",
                "rules": [{"kind": "write", "path": allowed, "sub": True,
                           "decision": "allow"}],
            }, f)
        r = subprocess.run(cli + ["rules", "--config", cfg],
                           capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r
        assert "allow write " + allowed in r.stdout, r.stdout

        _need("fuse")
        # Direct non-TTY run without --ask fails closed on unlisted writes,
        # allows listed writes, and lets CLI --write add extra write paths.
        f_ok = os.path.join(allowed, "a.txt")
        f_extra = os.path.join(extra, "b.txt")
        f_no = a.p("denied.txt")
        r = subprocess.run(
            cli + ["--config", cfg, "--write", extra, "--",
                   "/bin/sh", "-c",
                   "echo 1 > %s && echo 2 > %s" % (f_ok, f_extra)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=60)
        assert r.returncode == 0, r
        assert open(f_ok).read().strip() == "1"
        assert open(f_extra).read().strip() == "2"

        r = subprocess.run(
            cli + ["--config", cfg, "--",
                   "/bin/sh", "-c", "echo 3 > " + f_no],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=60)
        assert r.returncode != 0 and not os.path.exists(f_no), r

        # `--` disambiguates a command whose name matches a subcommand.
        r = subprocess.run(
            cli + ["--", "/bin/echo", "probe"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=60)
        assert r.returncode == 0 and r.stdout.strip() == "probe", r
    print("fusebox-cli subcommands config errors and overrides: OK")


@pytest.mark.slow
def test_fusebox_cli_interactive_inner_pty_isolation_and_save_config():
    """On a TTY, fusebox-cli isolates the child on a separate inner PTY while
    keeping the outer terminal for prompts: [n] denies, [y] allows once, [s]
    persists only with --save-config, and no protocol frames appear."""
    _need("fuse")
    cli = _fusebox_cli_argv()
    with _HomeArea() as a:
        work = a.p("work")
        os.makedirs(work)
        cfg = a.p("policy.json")
        with open(cfg, "w") as f:
            json.dump({"rung": "fuse", "rules": []}, f)

        # 0. Verify child runs on a SEPARATE inner PTY, not the outer terminal.
        rc, out, outer_rdev = _run_in_pty(
            cli + ["--config", cfg, "--", PY, "-c",
                   "import fcntl, os, struct; "
                   "r0 = os.fstat(0).st_rdev; "
                   "f = open('/dev/tty', 'r'); "
                   "dev = struct.unpack('I', fcntl.ioctl(f, 0x80045432, b'\\0'*4))[0]; "
                   "f.close(); "
                   "print('CHILD_RDEV=%d SAME=%s TTY=%s' % "
                   "(r0, r0 == dev, os.isatty(0)))"],
            answers=[],
        )
        assert rc == 0, (rc, out)
        assert "SAME=True TTY=True" in out, out
        child_rdev = int([ln.split("CHILD_RDEV=", 1)[1].split()[0]
                          for ln in out.splitlines() if "CHILD_RDEV=" in ln][0])
        assert child_rdev != outer_rdev, (child_rdev, outer_rdev)

        # 1. [n] denies the write; no protocol frames in output.
        f1 = os.path.join(work, "one.txt")
        rc, out, _ = _run_in_pty(
            cli + ["--config", cfg, "--", "/bin/sh", "-c", "echo no > " + f1],
            answers=[b"n"],
        )
        assert rc != 0 and not os.path.exists(f1), (rc, out)
        assert "[y] once" in out and "<<<" not in out, out

        # 2. [y] allows the write once.
        f2 = os.path.join(work, "two.txt")
        rc, out, _ = _run_in_pty(
            cli + ["--config", cfg, "--", "/bin/sh", "-c", "echo yes > " + f2],
            answers=[b"y"],
        )
        assert rc == 0 and open(f2).read().strip() == "yes", (rc, out)

        # 3. [s] WITHOUT --save-config allows the write but leaves config empty.
        f3 = os.path.join(work, "three.txt")
        rc, out, _ = _run_in_pty(
            cli + ["--config", cfg, "--", "/bin/sh", "-c", "echo tmp > " + f3],
            answers=[b"s"],
        )
        assert rc == 0 and open(f3).read().strip() == "tmp", (rc, out)
        assert fb_config.load_config(cfg)["rules"] == []

        # 4. [s] WITH --save-config persists the directory rule so a later
        #    non-interactive run succeeds without asking.
        f4 = os.path.join(work, "four.txt")
        rc, out, _ = _run_in_pty(
            cli + ["--config", cfg, "--save-config", "--",
                   "/bin/sh", "-c", "echo saved > " + f4],
            answers=[b"s"],
        )
        assert rc == 0 and open(f4).read().strip() == "saved", (rc, out)
        saved_rules = fb_config.load_config(cfg)["rules"]
        assert len(saved_rules) == 1, saved_rules
        assert saved_rules[0]["kind"] == "write"
        assert saved_rules[0]["path"] == work
        assert saved_rules[0]["sub"] is True
        assert saved_rules[0]["decision"] == "allow"

        f5 = os.path.join(work, "five.txt")
        r = subprocess.run(
            cli + ["--config", cfg, "--", "/bin/sh", "-c", "echo next > " + f5],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=60)
        assert r.returncode == 0 and open(f5).read().strip() == "next", r
    print("fusebox-cli interactive inner pty isolation and save-config: OK")


@pytest.mark.slow
def test_fusebox_cli_redirected_stdout_prompts_on_dev_tty_cleanly():
    """When stdout is redirected (cmd > out.txt) from a terminal, fusebox-cli
    keeps stdout byte-exact, detaches the child from /dev/tty, and prompts
    only on /dev/tty."""
    _need("fuse")
    cli = _fusebox_cli_argv()
    with _HomeArea() as a:
        cfg = a.p("policy.json")
        with open(cfg, "w") as f:
            json.dump({"rung": "fuse", "rules": []}, f)
        out_file = a.p("stdout.txt")
        target = a.p("written.txt")
        cli_cmd = " ".join(shlex.quote(x) for x in cli)
        inner_py = (
            "import errno\n"
            "try:\n"
            "  open('/dev/tty', 'r')\n"
            "  print('LEAKED_TTY')\n"
            "except OSError as e:\n"
            "  print('DETACHED', e.errno == errno.ENXIO)\n"
            "open(%r, 'w').write('ok\\n')\n"
            "print('PURE_PAYLOAD')\n" % target
        )
        shell_cmd = "%s --config %s -- %s -c %s > %s" % (
            cli_cmd,
            shlex.quote(cfg),
            shlex.quote(PY),
            shlex.quote(inner_py),
            shlex.quote(out_file),
        )
        rc, tty_out, _ = _run_in_pty(
            ["/bin/sh", "-c", shell_cmd], answers=[b"y"],
        )
        assert rc == 0, (rc, tty_out)
        assert "[y] once" in tty_out, tty_out
        assert open(target).read() == "ok\n"
        captured = open(out_file).read()
        assert captured == "DETACHED True\nPURE_PAYLOAD\n", repr(captured)
    print("fusebox-cli redirected stdout prompts on /dev/tty cleanly: OK")


def test_fusebox_cli_prompter_answers_unix_socket_requests():
    """fusebox-cli prompter SOCK answers questions sent by --ask unix:SOCK
    from a separate terminal (design C)."""
    _need("fuse")
    cli = _fusebox_cli_argv()
    with _HomeArea() as a, tempfile.TemporaryDirectory() as sdir:
        sock = os.path.join(sdir, "ask.sock")
        master, slave = pty.openpty()
        p = subprocess.Popen(
            cli + ["prompter", sock],
            stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
        )
        os.close(slave)
        try:
            deadline = time.time() + 10.0
            while not os.path.exists(sock) and time.time() < deadline:
                time.sleep(0.05)
            assert os.path.exists(sock), "prompter socket did not appear"

            target = a.p("unix-ok.txt")
            child = subprocess.Popen(
                libfusebox.build_exec_argv(
                    ["/bin/sh", "-c", "echo via-unix > " + target],
                    rung="fuse", ask="unix:" + sock,
                ),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            out = b""
            answered = False
            deadline = time.time() + 20.0
            while time.time() < deadline:
                if select.select([master], [], [], 0.1)[0]:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        chunk = b""
                    if chunk:
                        out += chunk
                        if not answered and b"[y] once" in out:
                            os.write(master, b"y")
                            answered = True
                if child.poll() is not None:
                    break
            cout, cerr = child.communicate(timeout=10)
            assert answered, out.decode("utf-8", errors="replace")
            assert child.returncode == 0, (cout, cerr)
            assert open(target).read().strip() == "via-unix"
        finally:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
            os.close(master)
    print("fusebox-cli prompter answers unix socket requests: OK")


def test_r1_shadows_system_ssh_configs_read_only_as_user():
    """In an unprivileged userns root maps to 65534, so OpenSSH rejects
    root-owned system config includes unless R1 shadows them with user-owned
    read-only copies (in both direct userns and bwrap launchers)."""
    from libfusebox import caps as fb_caps
    from libfusebox import fuse as fb_fuse

    # Include directive parser handles indentation, =, quotes, and comments.
    pats = fb_fuse._parse_ssh_includes(
        b"# Include /ignored\n"
        b"Include /etc/ssh/ssh_config.d/*.conf\n"
        b"\tInclude /etc/crypto-policies/back-ends/openssh.config\n"
        b'include="/etc/ssh/with space.conf" ssh_config.local\n'
        b"IncludeOther /not-an-include\n"
    )
    assert pats == [
        "/etc/ssh/ssh_config.d/*.conf",
        "/etc/crypto-policies/back-ends/openssh.config",
        "/etc/ssh/with space.conf",
        "ssh_config.local",
    ], pats

    _need("fuse")
    uid = os.getuid()
    configs = fb_fuse.ssh_config_files(uid)
    assert fb_fuse.ssh_config_files(uid, skip_trees=(b"/etc", b"/usr")) == []

    launchers = []
    if PROBE.get("userns_fuse") == "ok":
        launchers.append("0")
    if PROBE.get("bwrap") == "ok" or (
            os.path.exists("/usr/bin/bwrap") and fb_caps.bwrap() == "ok"):
        launchers.append("1")
    assert launchers

    paths = [os.fsdecode(p) for p, _ in configs]
    ssh_bin = shutil.which("ssh")
    check_py = (
        "import errno, os, stat, sys\n"
        "uid = os.getuid()\n"
        "for p in sys.argv[1:]:\n"
        "  st = os.stat(p)\n"
        "  assert st.st_uid == uid, (p, st.st_uid, uid)\n"
        "  assert (st.st_mode & 0o022) == 0, (p, oct(st.st_mode))\n"
        "  try:\n"
        "    open(p, 'ab').close()\n"
        "    raise AssertionError('writable: ' + p)\n"
        "  except OSError as e:\n"
        "    assert e.errno in (errno.EROFS, errno.EACCES), (p, e)\n"
        "print('SHADOW_OK', len(sys.argv) - 1)\n"
    )
    for bw in launchers:
        env = dict(os.environ, LVSB_BWRAP=bw)
        if paths:
            res = libfusebox.run(
                [PY, "-c", check_py] + paths,
                capture_output=True, text=True, env=env,
            )
            assert res.returncode == 0, (bw, res.stdout, res.stderr)
            assert ("SHADOW_OK %d" % len(paths)) in res.stdout, res.stdout
        if ssh_bin and os.path.isfile("/etc/ssh/ssh_config"):
            res = libfusebox.run(
                [ssh_bin, "-G", "localhost"],
                capture_output=True, text=True, env=env,
            )
            assert res.returncode == 0, (bw, res.stderr)
            assert "Bad owner or permissions" not in res.stderr, res.stderr
    print("r1 shadows system ssh configs read-only as user: OK")


def test_extra_secrets_and_protect_write_options():
    """Callers can protect application-specific secret dirs via --secret and
    read-only dirs via --protect-write without turning on global trap_read."""
    with _HomeArea() as a:
        vault = a.p("vault")
        cfg_dir = os.path.join(vault, "secure")
        os.makedirs(cfg_dir)
        secret_file = os.path.join(vault, "token.txt")
        with open(secret_file, "w") as f:
            f.write("topsecret\n")
        home = os.path.realpath(os.path.expanduser("~"))
        rel_vault = os.path.relpath(vault, home)

        pol = libfusebox.Policy(
            extra_secrets=(rel_vault,),
            protect_write=[cfg_dir],
        )
        secret_b = os.fsencode(secret_file)
        cfg_file_b = os.fsencode(os.path.join(cfg_dir, "a.json"))
        assert pol.decide("read", secret_b) == libfusebox.ASK
        assert pol.decide("write", secret_b) == libfusebox.ASK
        assert pol.decide("write", cfg_file_b) == libfusebox.DENY
        # Persisted/config allow rules under a secret or protect_write are refused.
        assert not pol._grantable("read", secret_b, True)
        assert not pol._grantable("read", secret_b, False)
        assert not pol._grantable("write", cfg_file_b, True)
        assert not pol._grantable("write", cfg_file_b, False)
        assert pol.load_rules([
            {"kind": "read", "path": vault, "sub": True, "decision": "allow"},
            {"kind": "write", "path": cfg_dir, "sub": True, "decision": "allow"},
        ]) == 2

        rule = {"kind": "read", "path": vault, "sub": True, "decision": "allow"}
        assert fb_config.grant_error(rule, home=home) == ""
        assert fb_config.grant_error(
            rule, home=home, extra_secrets=(rel_vault,)) != ""

        _need("fuse")
        asked = []

        def deny_all(req):
            asked.append((req.kind, req.path))
            return Decision.deny()

        res = libfusebox.run(
            [PY, "-c", "open(%r).read()" % secret_file],
            secret=[rel_vault],
            trap_read=True,
            on_ask=deny_all,
            capture_output=True, text=True,
        )
        assert res.returncode != 0, res
        assert any(k == "read" and p == secret_file for k, p in asked), asked

        res = libfusebox.run(
            [PY, "-c", "print(open(%r).read().strip())" % secret_file],
            secret=[rel_vault],
            trap_read=True,
            on_ask=lambda req: Decision.allow_once(),
            capture_output=True, text=True,
        )
        assert res.returncode == 0 and res.stdout.strip() == "topsecret", res

        # Even if on_ask tries to allow the directory, protect_write blocks it.
        out_cfg = os.path.join(cfg_dir, "x.json")
        res = libfusebox.run(
            [PY, "-c", "open(%r, 'w').write('bad')" % out_cfg],
            protect_write=[cfg_dir],
            on_ask=lambda req: Decision.allow_dir(),
            capture_output=True, text=True,
        )
        assert res.returncode != 0 and not os.path.exists(out_cfg), res
    print("extra secrets and protect-write options: OK")


def test_deny_and_ask_exec_serve_programs_execute_only():
    """--deny-exec/--ask-exec are decided on the kernel's own open of the
    program, which R1 serves execute-only, so no loader, copy or symlink
    race gets past them; a loader keeps its rule in the exec trap, as the
    kernel opens it the same way for every dynamic program."""
    from libfusebox import session as fb_session
    with _HomeArea() as a:
        prog, asked_prog, d = a.p("prog"), a.p("asked"), a.p("dir")
        loader = a.p("ld-linux-x86-64.so.2")
        for p in (prog, asked_prog, loader):
            shutil.copy(shutil.which("true"), p)
        os.makedirs(d)
        pol = libfusebox.Policy(deny_exec=[prog, loader, d],
                                ask_exec=[asked_prog])
        bp, ba = os.fsencode(prog), os.fsencode(asked_prog)
        assert pol.decide("exec", bp) == libfusebox.DENY
        assert pol.decide("exec", bp, True) == libfusebox.DENY
        assert pol.decide("exec", ba) == libfusebox.ASK
        assert pol.exec_only() == sorted([bp, ba]), pol.exec_only()
        args = fb_session.flag_args(deny_exec=[prog], ask_exec=[asked_prog])
        assert args == ["--deny-exec", prog, "--ask-exec", asked_prog], args

        _need("fuse")
        tru = os.path.realpath(shutil.which("true"))
        asked = []

        def deny_all(req):
            asked.append((req.kind, req.path))
            return Decision.deny()

        res = libfusebox.run(
            ["sh", "-c", "%s; echo run=$?; cat %s >/dev/null; echo cat=$?"
             % (tru, tru)],
            rung="fuse", deny_exec=[tru], on_ask=deny_all,
            capture_output=True, text=True)
        assert "run=126" in res.stdout and "cat=1" in res.stdout, res
        res = libfusebox.run(
            ["sh", "-c", "%s && echo ran" % tru],
            rung="fuse", ask_exec=[tru],
            on_ask=lambda req: asked.append(req.kind) or Decision.allow_once(),
            capture_output=True, text=True)
        assert res.stdout.strip() == "ran" and "exec" in asked, (res, asked)
        # A program written in this session asks before it runs, decided by
        # the gate that served the write.
        fresh = a.p("fresh")
        res = libfusebox.run(
            ["sh", "-c", "cp %s %s && %s; echo run=$?" % (tru, fresh, fresh)],
            rung="fuse", write=[os.path.dirname(fresh)], on_ask=deny_all,
            capture_output=True, text=True)
        assert "run=126" in res.stdout, res
        assert ("exec", fresh) in asked, asked
    print("deny and ask exec serve programs execute-only: OK")


def test_exec_probe_falls_back_to_seccomp_when_fmode_exec_absent():
    """Startup probes FUSE gate 0 with a failing execve to verify
    FMODE_EXEC arrives.  When it does not (simulated via
    LVSB_NO_FMODE_EXEC=1), R1 warns and falls back to seccomp for both
    gated-tree fresh execs and --deny-exec/--ask-exec (switching ExecGate
    to read-only pass-through so allowed runs still work), under both
    userns and bwrap launchers."""
    from libfusebox import caps as fb_caps
    _need("fuse")
    launchers = []
    if PROBE.get("userns_fuse") == "ok":
        launchers.append("0")
    if PROBE.get("bwrap") == "ok" or (
            os.path.exists("/usr/bin/bwrap") and fb_caps.bwrap() == "ok"):
        launchers.append("1")
    assert launchers
    tru = os.path.realpath(shutil.which("true"))
    with _HomeArea() as a:
        script = a.p("hello.sh")
        with open(script, "w") as f:
            f.write("#!/bin/sh\necho script-ok\n")
        os.chmod(script, 0o755)
        for bw in launchers:
            # 1. Normal kernel: probe succeeds, no fallback warning.
            env_ok = dict(os.environ, LVSB_BWRAP=bw)
            env_ok.pop("LVSB_NO_FMODE_EXEC", None)
            res = libfusebox.run(
                ["sh", "-c", "%s; echo run=$?; cat %s >/dev/null; echo cat=$?"
                 % (tru, tru)],
                rung="fuse", deny_exec=[tru], ask="deny",
                capture_output=True, text=True, env=env_ok)
            assert "run=126" in res.stdout and "cat=1" in res.stdout, (bw, res)
            assert "falling back to seccomp" not in res.stderr, (bw, res)

            # 2. Simulated missing FMODE_EXEC: warns and falls back to seccomp.
            env_fb = dict(env_ok, LVSB_NO_FMODE_EXEC="1")

            # 2a. --deny-exec denied by seccomp.
            res = libfusebox.run(
                ["sh", "-c", "%s; echo run=$?" % tru],
                rung="fuse", deny_exec=[tru], ask="deny",
                capture_output=True, text=True, env=env_fb)
            assert "run=126" in res.stdout, (bw, res)
            assert "falling back to seccomp" in res.stderr, (bw, res)

            # 2b. --ask-exec denied then allowed (asked once, runs cleanly).
            asked = []
            res = libfusebox.run(
                ["sh", "-c", "%s; echo run=$?" % tru],
                rung="fuse", ask_exec=[tru],
                on_ask=lambda req: asked.append((req.kind, req.path))
                or Decision.deny(),
                capture_output=True, text=True, env=env_fb)
            assert "run=126" in res.stdout, (bw, res)
            assert ("exec", tru) in asked, (bw, asked)
            assert "falling back to seccomp" in res.stderr, (bw, res)

            asked = []
            res = libfusebox.run(
                ["sh", "-c", "%s && echo ran" % tru],
                rung="fuse", ask_exec=[tru],
                on_ask=lambda req: asked.append((req.kind, req.path))
                or Decision.allow_once(),
                capture_output=True, text=True, env=env_fb)
            assert res.stdout.strip() == "ran", (bw, res)
            assert asked.count(("exec", tru)) == 1, (bw, asked)

            # 2c. --ask-exec on a #! script runs when allowed.
            asked = []
            res = libfusebox.run(
                [script],
                rung="fuse", ask_exec=[script],
                on_ask=lambda req: asked.append((req.kind, req.path))
                or Decision.allow_once(),
                capture_output=True, text=True, env=env_fb)
            assert res.returncode == 0 and res.stdout.strip() == "script-ok", (
                bw, res)
            assert ("exec", script) in asked, (bw, asked)

            # 2d. Fresh file in gated tree asks via seccomp (denied & allowed).
            fresh = a.p("fresh-" + bw)
            asked = []
            res = libfusebox.run(
                ["sh", "-c", "cp %s %s && %s; echo run=$?"
                 % (tru, fresh, fresh)],
                rung="fuse", write=[os.path.dirname(fresh)],
                on_ask=lambda req: asked.append((req.kind, req.path))
                or Decision.deny(),
                capture_output=True, text=True, env=env_fb)
            assert "run=126" in res.stdout, (bw, res)
            assert ("exec", fresh) in asked, (bw, asked)

            fresh2 = a.p("fresh-ok-" + bw)
            asked = []
            res = libfusebox.run(
                ["sh", "-c", "cp %s %s && %s && echo fresh-ran"
                 % (tru, fresh2, fresh2)],
                rung="fuse", write=[os.path.dirname(fresh2)],
                on_ask=lambda req: asked.append((req.kind, req.path))
                or Decision.allow_once(),
                capture_output=True, text=True, env=env_fb)
            assert res.returncode == 0 and res.stdout.strip() == "fresh-ran", (
                bw, res)
            assert asked.count(("exec", fresh2)) == 1, (bw, asked)
    print("exec probe falls back to seccomp when FMODE_EXEC absent: OK")


_HOLD_FILES = r"""
import os, resource, sys
path, n, k = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
r, w = os.pipe()
go_r, go_w = os.pipe()
kids = []
for _ in range(k):
    pid = os.fork()
    if pid == 0:
        os.close(r)
        os.close(go_w)
        fds = [os.open(path, os.O_RDONLY) for _ in range(n)]
        os.write(w, b"x")
        os.close(w)
        os.read(go_r, 1)
        os._exit(0)
    kids.append(pid)
os.close(w)
os.close(go_r)
got = b""
while True:
    b = os.read(r, 64)
    if not b:
        break
    got += b
os.close(go_w)
ok = all(os.waitpid(p, 0)[1] == 0 for p in kids)
print(resource.getrlimit(resource.RLIMIT_NOFILE)[0], len(got), ok)
"""


def test_commands_hold_more_files_than_the_soft_fd_limit_yet_keep_it():
    """The fuse rung keeps a backing fd for every file the command has
    open, so a parallel build (make -j224) holds more than the usual soft
    limit of 1024 at once; the sandbox ran out, and the compilers got
    EMFILE and execs were denied.  It raises its own limit now, but the
    command must still start with the limit it was given."""
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard < 4096:
        pytest.skip("hard fd limit %d is too low to test" % hard)
    rungs = [r for r in ("seccomp", "fuse") if r in USABLE]
    if not rungs:
        pytest.skip("no seccomp or fuse rung (rungs=%r)" % USABLE)
    with _HomeArea() as a:
        f = a.p("held.txt")
        with open(f, "w") as fh:
            fh.write("x\n")
        resource.setrlimit(resource.RLIMIT_NOFILE, (1024, hard))
        try:
            for rung in rungs:
                res = libfusebox.run(
                    [PY, "-c", _HOLD_FILES, f, "400", "4"], rung=rung,
                    capture_output=True, text=True)
                assert res.returncode == 0, (rung, res)
                assert res.stdout.split() == ["1024", "4", "True"], (
                    rung, res)
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    print("commands hold more files than the soft fd limit yet keep it: OK")


def main():
    test_every_module_is_ascii_python36_and_stdlib_only()
    test_config_loads_validates_and_rejects_broken_files()
    test_config_add_and_forget_rules_are_private_dated_and_deduplicated()
    test_apply_config_lets_cli_flags_override_config_presets()
    test_build_pyz_is_deterministic_runnable_and_importable()
    test_library_probe_and_rung_helpers()
    for t in (
        test_library_run_returns_completed_process_enforces_config_and_isolates_tty,
        test_library_run_with_on_ask_callback_and_cancel_timeout,
        test_library_start_and_prepare_exec_event_loops,
        test_fusebox_cli_subcommands_config_errors_and_overrides,
        test_fusebox_cli_interactive_inner_pty_isolation_and_save_config,
        test_fusebox_cli_redirected_stdout_prompts_on_dev_tty_cleanly,
        test_fusebox_cli_prompter_answers_unix_socket_requests,
        test_r1_shadows_system_ssh_configs_read_only_as_user,
        test_extra_secrets_and_protect_write_options,
        test_deny_and_ask_exec_serve_programs_execute_only,
        test_exec_probe_falls_back_to_seccomp_when_fmode_exec_absent,
        test_commands_hold_more_files_than_the_soft_fd_limit_yet_keep_it,
    ):
        try:
            t()
        except pytest.skip.Exception as e:
            print("skipped: %s" % e.msg)


if __name__ == "__main__":
    main()
