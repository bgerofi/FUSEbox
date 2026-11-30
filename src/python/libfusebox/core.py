"""Policy and approval broker shared by every libFUSEbox rung.

A rule names a kind (read, write, exec), a path, and whether it covers the
subtree.  The most specific rule wins, so "allow ~/proj" and "ask
~/proj/.git/hooks" can stand side by side.  Handoff patterns (files that run
later outside the sandbox: hooks, editor tasks, shell rc files) are asked even
inside an allowed tree, unless a rule names that exact file.  A file written
during this session asks before it is executed (provenance).

Undecided accesses go to an asker.  Requests for the same access share one
question, so a syscall restarted by a signal while its question is pending
joins it instead of asking twice.  An answer that adds a rule settles every
other pending question that rule now decides.

Python 3.6+, standard library only, ASCII, no f-strings.
"""
import argparse
import base64
import fnmatch
import json
import math
import os
import re
import socket
import sys
import threading
import time

ALLOW, DENY, ASK = "allow", "deny", "ask"
DECISIONS = (ALLOW, DENY, ASK)
KINDS = ("read", "write", "exec", "connect")
#: ELF program interpreters by name (ld-linux-x86-64.so.2, ld64.so.2,
#: ld-musl-x86_64.so.1, ld-2.31.so).
LOADER = re.compile(br"ld(64)?([-.][^/]*)?\.so(\.[0-9]+)*$")
DEFAULT_TIMEOUT = 30.0


class TrackStoreAction(argparse.Action):
    """Store an option value and record its dest in ``namespace._explicit``.

    Lets ``--config`` fill defaults for options the caller omitted on the
    command line while preserving real default values on the parser.
    """

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        seen = getattr(namespace, "_explicit", None)
        if seen is None:
            seen = set()
            namespace._explicit = seen
        seen.add(self.dest)


class TrackStoreConstAction(argparse.Action):
    """Store a constant flag value and record its dest in ``_explicit``."""

    def __init__(self, option_strings, dest, const=True, default=False,
                 help=None):
        super(TrackStoreConstAction, self).__init__(
            option_strings=option_strings, dest=dest, nargs=0,
            const=const, default=default, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, self.const)
        seen = getattr(namespace, "_explicit", None)
        if seen is None:
            seen = set()
            namespace._explicit = seen
        seen.add(self.dest)

HOME = os.path.realpath(os.path.expanduser("~")).encode()

SYSTEM_WRITE = [b"/tmp", b"/var/tmp", b"/dev/shm", b"/dev/pts"]
SYSTEM_WRITE_EXACT = [b"/dev/null", b"/dev/zero", b"/dev/full", b"/dev/tty",
                      b"/dev/ptmx", b"/dev/random", b"/dev/urandom"]
SECRETS = [".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud", ".config/gh",
           ".kube", ".docker", ".netrc", ".git-credentials", ".password-store",
           ".pki", ".local/share/keyrings", ".mozilla",
           ".config/google-chrome", ".config/chromium", ".npmrc", ".pypirc"]
HANDOFF = [
    br"/\.git/hooks(/|$)", br"/\.git/config$", br"/\.gitmodules$",
    br"/\.vscode/(tasks|launch|settings)\.json$", br"/\.claude/",
    br"/\.cursor/", br"/\.envrc$", br"/\.github/workflows/",
    br"/(\.?venv|env)/bin/", br"/\.pth$",
]
HOME_HANDOFF = [
    br"\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|"
    br"zprofile|zlogin|tcshrc|cshrc|kshrc|inputrc)$",
    br"\.config/(autostart|systemd/user|fish)/", br"\.gitconfig$",
    br"\.ssh/", br"\.local/bin/", br"bin/",
]
# Paths under HOME that may never be written; integrators add theirs via
# --protect-write (and --config automatically adds the config file itself).
PROTECTED_WRITE = []
HOST = socket.gethostname()


def b(p):
    return p if isinstance(p, bytes) else os.fsencode(p)


def show(p, limit=300):
    """Printable ASCII for a path or argv shown to a human: escapes control
    and non-ASCII bytes so a crafted name cannot drive the terminal."""
    if isinstance(p, str):
        p = os.fsencode(p)
    out = []
    for c in bytearray(p[:limit]):
        if 0x20 <= c < 0x7f and c != 0x5c:
            out.append(chr(c))
        else:
            out.append("\\x%02x" % c)
    if len(p) > limit:
        out.append("...")
    return "".join(out)


def parent(path):
    i = path.rfind(b"/")
    return path[:i] or b"/"


class Policy(object):
    def __init__(self, write=(), protect_read=(), read_default=ALLOW,
                 write_default=ASK, exec_default=ALLOW, store=None,
                 handoff=True, secrets=True, read_ok=(), connect=(),
                 connect_default=DENY, protect_write=(), save_config=None,
                 extra_secrets=(), deny_exec=(), ask_exec=()):
        self.lock = threading.Lock()
        self.exact = {}
        self.tree = {}
        self.default = {"read": read_default, "write": write_default,
                        "exec": exec_default, "connect": connect_default}
        self.store = store
        self.save_config = save_config
        self.persisted = []
        self.protected = ([HOME + b"/" + s.encode() for s in PROTECTED_WRITE]
                          + [self.canon(p) for p in protect_write])
        self.extra_secret_paths = []
        for s in extra_secrets:
            sb = os.fsencode(os.path.expanduser(s)) if isinstance(s, str) else s
            if not sb.startswith(b"/"):
                sb = HOME + b"/" + sb
            self.extra_secret_paths.append(self.canon(sb))
        self.rule_write_roots = []
        self.rule_read_roots = []
        for p in SYSTEM_WRITE:
            self.tree[("write", p)] = ALLOW
        for p in SYSTEM_WRITE_EXACT:
            self.exact[("write", p)] = ALLOW
        if secrets:
            for s in SECRETS:
                p = HOME + b"/" + s.encode()
                self.tree[("read", p)] = ASK
                self.tree[("write", p)] = ASK
        for p in self.extra_secret_paths:
            self.tree[("read", p)] = ASK
            self.tree[("write", p)] = ASK
        for p in protect_read:
            self.tree[("read", self.canon(p))] = ASK
        # A tree inside a secret one that is not secret (e.g. a scratch or
        # work dir inside an agent's config dir); a deeper rule still wins.
        for p in read_ok:
            self.tree[("read", self.canon(p))] = ALLOW
        for p in write:
            self.tree[("write", self.canon(p))] = ALLOW
        for p in ask_exec:
            self.exact[("exec", self.canon(p))] = ASK
        for p in deny_exec:
            self.exact[("exec", self.canon(p))] = DENY
        # Servers outside the sandbox it may use: a socket, a directory of
        # them, or @NAME for an abstract one.
        for p in connect:
            if b(p)[:1] == b"@":
                self.exact[("connect", b(p))] = ALLOW
            else:
                self.tree[("connect", self.canon(p))] = ALLOW
        pats = []
        if handoff:
            pats.extend(HANDOFF)
            pats.extend(re.escape(HOME + b"/") + h for h in HOME_HANDOFF)
        self.handoff = re.compile(b"|".join(pats)) if pats else None
        if store and os.path.exists(store):
            self.load(store)

    @staticmethod
    def canon(p):
        return os.path.realpath(b(p)).rstrip(b"/") or b"/"

    def load(self, path):
        with open(path) as f:
            data = json.load(f)
        for r in data.get("rules", []):
            self._put(r["kind"], os.fsencode(r["path"]), r.get("sub", True),
                      r["decision"])
            self.persisted.append(r)

    def load_rules(self, rules):
        """Take rules from a policy config, for this run only.

        A rule naming hosts applies only on those (fnmatch on this host's
        name, full or short); a leading ~ is this host's home. An allow
        never covers what must keep asking: a handoff or secret file, a
        tree at or above home, a fresh file to run (an exact exec rule).
        Returns how many rules were unusable here."""
        names = (HOST, HOST.split(".")[0])
        skipped = 0
        for r in rules if isinstance(rules, list) else ():
            try:
                kind, path, decision = r["kind"], r["path"], r["decision"]
                hosts = r.get("hosts") or ()
                sub = bool(r.get("sub", False))
            except (KeyError, TypeError, AttributeError):
                skipped += 1
                continue
            if (kind not in KINDS or decision not in (ALLOW, DENY, ASK)
                    or not isinstance(path, str) or not path
                    or not isinstance(hosts, (list, tuple))):
                skipped += 1
                continue
            if hosts and not any(fnmatch.fnmatchcase(n, str(h))
                                 for h in hosts for n in names):
                continue
            if kind == "connect" and path[:1] == "@":
                p, sub = os.fsencode(path), False
            else:
                path = os.path.expanduser(path)
                if not path.startswith("/"):
                    skipped += 1
                    continue
                p = self.canon(path)
            if decision == ALLOW and not self._grantable(kind, p, sub):
                skipped += 1
                continue
            self._put(kind, p, sub, decision)
            if kind == "write" and sub and decision == ALLOW:
                self.rule_write_roots.append(p)
            if kind == "read" and decision in (ASK, DENY):
                self.rule_read_roots.append(p)
        return skipped

    def _grantable(self, kind, p, sub):
        if kind == "exec" and not sub:
            return False
        if sub and (p == HOME or HOME.startswith(p.rstrip(b"/") + b"/")):
            return False
        if (kind == "write" and not sub and self.handoff is not None
                and self.handoff.search(p)):
            return False
        for s in SECRETS:
            q = HOME + b"/" + s.encode()
            if p == q or p.startswith(q + b"/"):
                return False
        for q in self.extra_secret_paths:
            if p == q or p.startswith(q + b"/"):
                return False
        return not self._protected(p)

    def _protected(self, path):
        return any(path == p or path.startswith(p + b"/")
                   for p in self.protected)

    def _put(self, kind, path, sub, decision):
        (self.tree if sub else self.exact)[(kind, path)] = decision

    def add(self, kind, path, sub, decision, persist=False):
        with self.lock:
            self._put(kind, path, sub, decision)
            if persist and self.save_config:
                if decision != ALLOW or self._grantable(kind, path, sub):
                    from . import config as fb_config
                    rule = {"kind": kind, "path": os.fsdecode(path),
                            "sub": bool(sub), "decision": decision,
                            "hosts": [HOST]}
                    try:
                        fb_config.add_rule(self.save_config, rule)
                    except (OSError, fb_config.ConfigError) as e:
                        warn("cannot save rule to %s: %s"
                             % (self.save_config, e))
                else:
                    warn("refused to save unsafe rule for %s" % show(path))
            elif persist and self.store:
                self.persisted.append({"kind": kind, "path": os.fsdecode(path),
                                       "sub": sub, "decision": decision})
                tmp = self.store + ".tmp"
                with open(tmp, "w") as f:
                    json.dump({"rules": self.persisted}, f, indent=1)
                os.rename(tmp, self.store)

    def decide(self, kind, path, fresh=False):
        """ALLOW, DENY or ASK for kind on the canonical bytes path.

        A deny rule holds even where a question is otherwise forced (a
        handoff file, a fresh file to run): the user said no in advance."""
        if kind == "write" and self._protected(path):
            return DENY
        r = self.exact.get((kind, path))
        if r is not None:
            return r
        if kind == "connect" and path[:1] == b"@":
            return self.default[kind]       # abstract: no directories
        r = self._tree_rule(kind, path)
        if r == DENY:
            return r
        if kind == "exec" and fresh:
            return ASK
        if kind == "write" and self.handoff is not None and \
                self.handoff.search(path):
            return ASK
        return self.default[kind] if r is None else r

    def exec_only(self):
        """The programs a rule keeps from running unasked (deny or ask on
        one file): R1 serves each of them execute-only.  Not a loader: the
        kernel opens it the same way to run every dynamic program, so its
        rule stays with the exec trap."""
        with self.lock:
            paths = [p for (k, p), d in self.exact.items()
                     if k == "exec" and d != ALLOW]
        return sorted(p for p in paths if os.path.isfile(p)
                      and not LOADER.match(os.path.basename(p)))

    def _tree_rule(self, kind, path):
        tree = self.tree
        p = path
        while True:
            r = tree.get((kind, p))
            if r is not None or p == b"/":
                return r
            p = parent(p)




class Pending(object):
    __slots__ = ("q", "key", "event", "result", "callbacks", "t0", "timer")

    def __init__(self, q, key):
        self.q = q
        self.key = key
        self.event = threading.Event()
        self.result = None
        self.callbacks = []
        self.t0 = time.time()
        self.timer = None


class Broker(object):
    """Decides accesses; undecided ones become questions to an asker.

    request() never blocks: it returns True/False when policy decides, or
    None after registering cb(allowed) for later.  gate() is the blocking
    form for supervisor threads."""

    def __init__(self, policy, asker=None, log=None, timeout=None):
        self.policy = policy
        self.asker = asker
        self.timeout = (float(timeout)
                        if (timeout is not None and math.isfinite(timeout)
                            and timeout > 0)
                        else None)
        self.lock = threading.Lock()
        self.pending = {}
        self.byid = {}
        self.next_id = 1
        self.closed = False
        self.logf = open(log, "a") if log else None
        self.counts = {}

    def record(self, kind, path, outcome, info=None, wait=None):
        key = (kind, outcome)
        self.counts[key] = self.counts.get(key, 0) + 1
        if self.logf is None:
            return
        ev = {"t": round(time.time(), 6), "kind": kind,
              "path": os.fsdecode(path), "outcome": outcome}
        if info:
            for k in ("op", "pid", "exe"):
                if k in info:
                    ev[k] = info[k]
        if wait is not None:
            ev["wait"] = round(wait, 6)
        with self.lock:
            self.logf.write(json.dumps(ev) + "\n")
            self.logf.flush()

    def request(self, kind, path, info=None, cb=None, fresh=False):
        d = self.policy.decide(kind, path, fresh)
        if d == ALLOW:
            return True
        if d == DENY:
            self.record(kind, path, "deny-policy", info)
            return False
        with self.lock:
            if self.closed or self.asker is None:
                d = None
            else:
                key = (kind, path)
                p = self.pending.get(key)
                new = p is None
                if new:
                    qid = self.next_id
                    self.next_id += 1
                    q = {"id": qid, "kind": kind, "path": os.fsdecode(path),
                         "fresh": bool(fresh), "host": HOST,
                         "home": os.fsdecode(HOME)}
                    if info:
                        q.update(info)
                    if self.timeout is not None:
                        q["timeout"] = self.timeout
                    p = Pending(q, key)
                    self.pending[key] = p
                    self.byid[qid] = p
                if cb is not None:
                    p.callbacks.append(cb)
        if d is None and (self.closed or self.asker is None):
            self.record(kind, path, "deny-noasker", info)
            return False
        if new:
            self.asker.submit(p.q)
            if self.timeout is not None:
                t = None
                with self.lock:
                    if p.q["id"] in self.byid:
                        t = threading.Timer(self.timeout, self._expire,
                                            (p.q["id"],))
                        t.daemon = True
                        p.timer = t
                if t is not None:
                    t.start()
        return p if cb is None else None

    def gate(self, kind, path, info=None, fresh=False):
        r = self.request(kind, path, info, None, fresh)
        if r is True or r is False:
            return r
        if not r.event.wait(self.timeout):
            self._expire(r.q["id"])
            r.event.wait()
        return bool(r.result)

    def _expire(self, qid):
        """--timeout ran out: deny, and take the question down from
        whoever shows it (parked FUSE requests wait on no thread)."""
        took = self.answer(qid, DENY, "once", "file", source="timeout")
        if took is not False and self.asker is not None:
            self.asker.cancel(qid)

    def answer(self, qid, decision, scope="once", what="file", source="ask"):
        """Apply an answer: scope once|cmd|session, what file|dir."""
        with self.lock:
            p = self.byid.pop(qid, None)
            if p is None:
                return False
            self.pending.pop(p.key, None)
            timer, p.timer = p.timer, None
        if timer is not None:
            timer.cancel()
        kind, path = p.key
        if path[:1] == b"@":
            what = "file"                   # an abstract socket name
        if decision != ALLOW and scope == "once":
            # Programs retry a refused call (bash reopens a failed
            # redirection); asking again would repeat the same question.
            scope = "cmd"
        if scope != "once":
            target = path if what == "file" else parent(path)
            self.policy.add(kind, target, what != "file", decision,
                            persist=(scope == "session"))
        self.record(kind, path, "%s-%s" % (decision, source), p.q,
                    time.time() - p.t0)
        self._settle(p, decision == ALLOW)
        if scope != "once":
            self.resettle()
        return True

    def _settle(self, p, allowed):
        p.result = allowed
        p.event.set()
        for cb in p.callbacks:
            try:
                cb(allowed)
            except Exception:
                pass

    def resettle(self):
        """Settle pending questions a newly added rule now decides."""
        done = []
        with self.lock:
            for key, p in list(self.pending.items()):
                d = self.policy.decide(key[0], key[1], p.q.get("fresh"))
                if d != ASK:
                    del self.pending[key]
                    self.byid.pop(p.q["id"], None)
                    timer, p.timer = p.timer, None
                    done.append((p, d == ALLOW, timer))
        for p, allowed, timer in done:
            if timer is not None:
                timer.cancel()
            if self.asker is not None:
                self.asker.cancel(p.q["id"])
            self.record(p.key[0], p.key[1],
                        ("allow" if allowed else "deny") + "-rule", p.q,
                        time.time() - p.t0)
            self._settle(p, allowed)

    def close(self):
        """No asker any more: deny what is pending and everything after."""
        with self.lock:
            self.closed = True
            items = []
            for p in self.pending.values():
                timer, p.timer = p.timer, None
                items.append((p, timer))
            self.pending.clear()
            self.byid.clear()
        for p, timer in items:
            if timer is not None:
                timer.cancel()
            self.record(p.key[0], p.key[1], "deny-closed", p.q)
            self._settle(p, False)

    def summary(self):
        return dict(("%s/%s" % k, v) for k, v in sorted(self.counts.items()))


class AutoAsker(object):
    """Answers at once: deny, allow, or log (allow and record: trace mode)."""

    def __init__(self, mode):
        self.mode = mode
        self.broker = None

    def submit(self, q):
        d = DENY if self.mode == "deny" else ALLOW
        threading.Thread(target=self.broker.answer,
                         args=(q["id"], d, "once", "file", self.mode)).start()

    def cancel(self, qid):
        pass


class FdAsker(object):
    """Questions and answers as JSON lines over a socket or pipe pair.

    Out:  {"t": "ask", "id": N, "kind": ..., "path": ..., ...}
          {"t": "cancel", "id": N}
    In:   {"t": "answer", "id": N, "decision": "allow"|"deny",
           "scope": "once"|"cmd"|"session", "what": "file"|"dir"}
    End of input denies everything pending and later."""

    def __init__(self, rfd, wfd):
        self.rf = os.fdopen(rfd, "rb", 0)
        self.wfd = wfd
        self.wlock = threading.Lock()
        self.broker = None

    def start(self):
        t = threading.Thread(target=self._reader, name="lvsb-asker")
        t.daemon = True
        t.start()

    def _send(self, obj):
        data = (json.dumps(obj) + "\n").encode()
        with self.wlock:
            try:
                while data:
                    n = os.write(self.wfd, data)
                    data = data[n:]
            except OSError:
                pass

    def submit(self, q):
        m = dict(q)
        m["t"] = "ask"
        self._send(m)

    def cancel(self, qid):
        self._send({"t": "cancel", "id": qid})

    def _reader(self):
        buf = b""
        while True:
            try:
                d = os.read(self.rf.fileno(), 4096)
            except OSError:
                d = b""
            if not d:
                break
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    m = json.loads(line.decode())
                except ValueError:
                    continue
                if m.get("t") == "answer":
                    self.broker.answer(
                        int(m["id"]),
                        ALLOW if m.get("decision") == ALLOW else DENY,
                        m.get("scope", "once"), m.get("what", "file"),
                        source=m.get("source", "ask"))
        self.broker.close()


def proc_info(pid):
    """What the question shows about the asker: the kernel's exe link is a
    fact; argv is the program's own claim and is shown escaped."""
    info = {"pid": pid}
    try:
        info["exe"] = os.fsdecode(os.readlink("/proc/%d/exe" % pid))
    except OSError:
        pass
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            argv = f.read(2048).rstrip(b"\0").split(b"\0")
        info["argv"] = [os.fsdecode(a) for a in argv[:16]]
    except (IOError, OSError):
        pass
    return info


def make_broker(opts):
    protect_write = list(getattr(opts, "protect_write", None) or [])
    cfg_path = getattr(opts, "config", None)
    cfg_rules = getattr(opts, "_config_rules", None)
    cfg_real = None
    if cfg_path:
        cfg_real = os.path.realpath(cfg_path)
        cfg_abs = os.path.abspath(cfg_path)
        for p in (cfg_real, cfg_abs):
            protect_write.extend([p, p + ".lock", p + ".tmp"])
        if cfg_rules is None:
            from . import config as fb_config
            try:
                cfg_rules = fb_config.load_config(
                    cfg_real, missing_ok=False)["rules"]
            except fb_config.ConfigError as e:
                raise SystemExit("libfusebox: %s; nothing ran" % e)
    save_config = (cfg_real
                   if cfg_real and getattr(opts, "save_config", False)
                   else None)
    pol = Policy(write=opts.write, protect_read=opts.protect_read,
                 store=opts.policy, handoff=not opts.no_handoff,
                 read_ok=getattr(opts, "read_ok", None) or (),
                 connect=getattr(opts, "connect", None) or (),
                 connect_default=getattr(opts, "sockets", None) or DENY,
                 protect_write=protect_write,
                 save_config=save_config,
                 extra_secrets=getattr(opts, "secret", None) or (),
                 deny_exec=getattr(opts, "deny_exec", None) or (),
                 ask_exec=getattr(opts, "ask_exec", None) or ())
    unused = 0
    for p in (list(getattr(opts, "deny_exec", None) or [])
              + list(getattr(opts, "ask_exec", None) or [])):
        if os.path.isdir(p):
            warn("--deny-exec/--ask-exec names programs; %s is a "
                 "directory and is not covered" % p)
    if cfg_rules:
        unused += pol.load_rules(cfg_rules)
    rules = getattr(opts, "rules_b64", None)
    if rules:
        try:
            rules = json.loads(base64.b64decode(
                rules, validate=True).decode("utf-8"))["rules"]
        except Exception:
            raise SystemExit("libfusebox: --rules-b64 is not base64 JSON with "
                             "a rules list; nothing ran")
        unused += pol.load_rules(rules)
    if unused:
        warn("%d rule(s) of the secure config not used here" % unused)
    if pol.rule_write_roots:
        # R1 gates only the trees it mounts: a granted one must be among them.
        opts.gate = list(getattr(opts, "gate", None) or []) + \
            pol.rule_write_roots
    if pol.rule_read_roots:
        # A saved read rule that protects turns read gating on, as
        # --protect-read does; R1 then serves its directory through FUSE.
        opts.protect_read = list(opts.protect_read or []) + \
            pol.rule_read_roots
    ask = opts.ask
    if ask.startswith("fd:"):
        rfd, _, wfd = ask[3:].partition(",")
        asker = FdAsker(int(rfd), int(wfd or rfd))
    elif ask.startswith("unix:"):
        from . import prompt as sb_prompt
        # Never a question about the prompter itself: one the command
        # raised by connecting to it could be answered yes by mistake.
        pol.exact[("connect", Policy.canon(ask[5:]))] = DENY
        fd = sb_prompt.connect(ask[5:], opts)
        asker = FdAsker(fd, fd)
    elif ask in ("deny", "allow", "log"):
        asker = AutoAsker(ask)
    else:
        raise SystemExit("libfusebox: unknown --ask %r" % ask)
    # AutoAsker answers at once; a timer per question would only pile up
    # threads in headless and benchmark runs.
    timeout = opts.timeout if isinstance(asker, FdAsker) else None
    br = Broker(pol, asker, log=opts.log, timeout=timeout)
    asker.broker = br
    if isinstance(asker, FdAsker):
        asker.start()
    return br


def _timeout_arg(value):
    try:
        secs = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid float value: %r" % value)
    if not math.isfinite(secs) or secs < 0:
        raise argparse.ArgumentTypeError("must be >= 0 (0 waits forever)")
    return secs


def add_policy_args(ap):
    ap.add_argument("--config",
                    help="JSON policy config file (rules and option presets)")
    ap.add_argument("--save-config", action="store_true",
                    help="with --config, persist [s] save answers into it "
                    "(default: config file is read-only)")
    ap.add_argument("--write", action="append", default=[],
                    help="directory writable without asking")
    ap.add_argument("--protect-write", action="append", default=[],
                    help="path or directory that may never be written, even "
                    "inside a --write tree")
    ap.add_argument("--secret", action="append", default=[],
                    help="extra secret path (relative to ~ or absolute): "
                    "reads and writes ask and cannot be permanently granted")
    ap.add_argument("--protect-read", action="append", default=[],
                    help="directory whose reads are asked")
    ap.add_argument("--read-ok", action="append", default=[],
                    help="directory readable without asking even inside "
                    "a secret one (e.g. a scratch or work dir)")
    ap.add_argument("--deny-exec", action="append", default=[],
                    help="program that may never run (e.g. /usr/bin/ssh); "
                    "the fuse rung also keeps it from being read or copied")
    ap.add_argument("--ask-exec", action="append", default=[],
                    help="program that asks each time it is run; "
                    "the fuse rung also keeps it from being read or copied")
    ap.add_argument("--policy", help="JSON rule file; session answers saved")
    ap.add_argument("--rules-b64", help="base64 JSON {\"rules\": [...]}: "
                    "rules for this run only")
    ap.add_argument("--ask", action=TrackStoreAction, default="deny",
                    help="deny | allow | log | fd:R[,W] (JSON lines) | "
                         "unix:PATH (a libfusebox prompter)")
    ap.add_argument("--timeout", action=TrackStoreAction, type=_timeout_arg,
                    default=DEFAULT_TIMEOUT,
                    help="deny an unanswered question after this many s "
                         "(default %g; 0 waits forever)" % DEFAULT_TIMEOUT)
    ap.add_argument("--log", help="append decisions as JSON lines")
    ap.add_argument("--no-handoff", action=TrackStoreConstAction, const=True,
                    default=False,
                    help="do not ask for handoff files inside allowed dirs")
    ap.add_argument("--connect", action="append", default=[],
                    help="server outside the sandbox the command may use: "
                    "a socket, a directory of them, or @NAME (abstract)")
    ap.add_argument("--sockets", action=TrackStoreAction,
                    choices=(DENY, ASK), default=DENY,
                    help="any other server of the user's: refused (deny) "
                    "or asked about (ask)")


def warn(msg):
    sys.stderr.write("libfusebox: %s\n" % msg)
    sys.stderr.flush()
