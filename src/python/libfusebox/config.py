"""JSON policy and option config files for libFUSEbox.

Example schema:

    {
      "rung": "fuse",
      "sockets": "deny",
      "connect": ["/run/user/1000/bus"],
      "timeout": 30,
      "write": ["/path/to/workspace"],
      "rules": [
        {
          "kind": "write",
          "path": "/path/to/project",
          "sub": true,
          "decision": "allow",
          "hosts": ["myhost"],
          "saved": "2026-11-28"
        }
      ]
    }

Python 3.6+, standard library only, ASCII, no f-strings.
"""
import contextlib
import fcntl
import json
import math
import os
import time

from . import core

KINDS = core.KINDS
DECISIONS = (core.ALLOW, core.DENY, core.ASK)
RUNGS = ("auto", "fuse", "landlock", "seccomp")
READ_VIAS = ("auto", "fuse", "seccomp", "landlock")
#: Core preset options supported in policy config files.
OPTIONS = ("rung", "sockets", "connect")
#: Rule fields carried across hosts; ``saved`` is metadata added on persist.
RULE_KEYS = ("kind", "path", "sub", "decision", "hosts")
#: Credentials and agent state trees that may never be granted by keypress.
SECRETS = tuple(core.SECRETS)

_LIST_OPTIONS = ("connect", "write", "secret", "protect_read", "read_ok",
                 "gate", "protect_write", "deny_exec", "ask_exec")
_BOOL_OPTIONS = ("trap_read", "no_handoff", "no_guard", "no_trap_exec")


class ConfigError(Exception):
    """A config file is missing (when required), unreadable, or invalid."""


def rule_error(rule):
    """Why ``rule`` is not a well-formed libFUSEbox rule; ``""`` if valid."""
    if not isinstance(rule, dict):
        return "not an object"
    if rule.get("kind") not in KINDS:
        return "kind must be one of %s" % ", ".join(KINDS)
    if rule.get("decision") not in DECISIONS:
        return "decision must be one of %s" % ", ".join(DECISIONS)
    path = rule.get("path")
    if not isinstance(path, str) or not path:
        return "path must be a non-empty string"
    if not (path.startswith(("/", "~"))
            or (rule["kind"] == "connect" and path.startswith("@"))):
        return "path must be absolute or start with ~"
    if not isinstance(rule.get("sub", False), bool):
        return "sub must be true or false"
    hosts = rule.get("hosts")
    if hosts is not None and not (
            isinstance(hosts, list)
            and all(isinstance(h, str) and h for h in hosts)):
        return "hosts must be a list of host names"
    return ""


def grant_error(rule, home="", extra_secrets=()):
    """Why an interactive keypress may not grant ``rule``; ``""`` when it may.

    Mirrors ``Policy._grantable`` so unsafe rules are kept out of the config.
    ``extra_secrets`` may list additional secret subpaths (relative to ``home``)
    or absolute paths owned by the embedding harness.
    """
    bad = rule_error(rule)
    if bad or rule["decision"] != core.ALLOW:
        return bad
    kind, path, sub = rule["kind"], rule["path"], rule.get("sub", False)
    if kind == "exec" and not sub:
        return "a single program is never allowed to run unasked"
    if not path.startswith("/"):
        return ""
    path = path.rstrip("/") or "/"
    wide = "a grant on the home directory or above it is too wide"
    secret = "credentials and agent config files are never granted"
    if sub and path == "/":
        return wide
    rel_secrets = list(SECRETS)
    abs_secrets = []
    for s in extra_secrets:
        if s.startswith("/"):
            abs_secrets.append(s.rstrip("/") or "/")
        else:
            rel_secrets.append(s.strip("/"))
    for prefix in abs_secrets:
        if path == prefix or path.startswith(prefix + "/"):
            return secret
    if not home:
        if any("/" + s + "/" in path + "/" for s in rel_secrets):
            return secret
        return ""
    home = home.rstrip("/")
    if sub and (path == home or home.startswith(path.rstrip("/") + "/")):
        return wide
    for s in rel_secrets:
        prefix = home + "/" + s
        if path == prefix or path.startswith(prefix + "/"):
            return secret
    return ""


def same_rule(a, b):
    """Whether ``a`` and ``b`` say the same, regardless of ``saved`` date."""
    def key(r):
        return (r["kind"], r["path"], bool(r.get("sub")), r["decision"],
                tuple(sorted(r.get("hosts") or ())))
    return key(a) == key(b)


def describe_rule(rule):
    """One plain-text line describing a rule."""
    where = rule["path"]
    if rule.get("sub"):
        where = where.rstrip("/") + "/ and below"
    text = "%s %s %s" % (rule["decision"], rule["kind"], where)
    if rule.get("hosts"):
        text += " on " + ", ".join(rule["hosts"])
    if rule.get("saved"):
        text += " (saved %s)" % rule["saved"]
    return text


def _as_str_list(value, key, path):
    if value is None:
        return []
    if isinstance(value, str):
        if not value:
            raise ConfigError("%s: %r must not be empty" % (path, key))
        return [value]
    if (isinstance(value, list)
            and all(isinstance(v, str) and v for v in value)):
        return list(value)
    raise ConfigError("%s: %r must be a non-empty string or list of strings"
                      % (path, key))


def validate_config(data, path="<config>"):
    """Validate a parsed config JSON object; returns ``data`` or raises."""
    if not isinstance(data, dict):
        raise ConfigError("%s: not a JSON object" % path)
    rules = data.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ConfigError('%s: "rules" is not a list' % path)
    for i, rule in enumerate(rules, 1):
        bad = rule_error(rule)
        if bad:
            raise ConfigError("%s: rule %d: %s" % (path, i, bad))
    if "rung" in data and data["rung"] is not None:
        if data["rung"] not in RUNGS:
            raise ConfigError("%s: \"rung\" must be one of %s"
                              % (path, ", ".join(RUNGS)))
    if "sockets" in data and data["sockets"] is not None:
        if data["sockets"] not in (core.DENY, core.ASK):
            raise ConfigError('%s: "sockets" must be "deny" or "ask"' % path)
    if "read_via" in data and data["read_via"] is not None:
        if data["read_via"] not in READ_VIAS:
            raise ConfigError("%s: \"read_via\" must be one of %s"
                              % (path, ", ".join(READ_VIAS)))
    if "timeout" in data and data["timeout"] is not None:
        tmo = data["timeout"]
        if (isinstance(tmo, bool) or not isinstance(tmo, (int, float))
                or not math.isfinite(tmo) or tmo < 0):
            raise ConfigError(
                '%s: "timeout" must be a finite number >= 0' % path)
    for key in _LIST_OPTIONS:
        if key in data and data[key] is not None:
            _as_str_list(data[key], key, path)
    for key in _BOOL_OPTIONS:
        if key in data and data[key] is not None:
            if not isinstance(data[key], bool):
                raise ConfigError("%s: %r must be true or false" % (path, key))
    return data


def load_config(path, missing_ok=False):
    """Load and validate a config JSON file without creating lock files.

    Read-only directories (e.g. ``/etc/fusebox/policy.json``) work cleanly.
    When ``missing_ok`` is False (the default for ``--config``), a missing
    file raises ``ConfigError`` so a typo never silently runs with no rules.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as e:
        if missing_ok and getattr(e, "errno", None) == 2:
            return {"rules": []}
        raise ConfigError("%s: %s" % (path, e))
    except ValueError as e:
        raise ConfigError("%s: %s" % (path, e))
    return validate_config(data, path)


@contextlib.contextmanager
def locked_config(path, exclusive=False):
    """Acquire an advisory flock beside ``path``, creating its dir (0700)."""
    parent_dir = os.path.dirname(os.path.abspath(path))
    if parent_dir:
        os.makedirs(parent_dir, mode=0o700, exist_ok=True)
    fd = os.open(path + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


def _write_config(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    os.replace(tmp, path)


def load_locked(path, missing_ok=True):
    """Load a mutable config file under a shared lock."""
    with locked_config(path, False):
        return load_config(path, missing_ok=missing_ok)


def add_rule(path, rule):
    """Save ``rule`` (dated) into ``path`` unless an equal one exists."""
    bad = rule_error(rule)
    if bad:
        raise ConfigError("%s: %s" % (path, bad))
    with locked_config(path, True):
        data = load_config(path, missing_ok=True)
        if any(same_rule(r, rule) for r in data["rules"]):
            return False
        entry = dict(rule)
        entry["saved"] = time.strftime("%Y-%m-%d")
        data["rules"].append(entry)
        _write_config(path, data)
    return True


def forget_rule(path, rule):
    """Remove the rule equal to ``rule`` from ``path``; True if removed."""
    with locked_config(path, True):
        data = load_config(path, missing_ok=True)
        for i, r in enumerate(data["rules"]):
            if same_rule(r, rule):
                del data["rules"][i]
                _write_config(path, data)
                return True
    return False


def apply_config(opts, data, explicit=None):
    """Apply validated config presets onto parsed CLI ``opts``.

    Options listed in ``explicit`` were supplied on the command line and win
    over the config's scalars.  List options prepend the config's values
    before the CLI's so both take effect.
    """
    explicit = set(explicit or ())
    if "rung" in data and data["rung"] is not None and "rung" not in explicit:
        opts.rung = data["rung"]
    if ("sockets" in data and data["sockets"] is not None
            and "sockets" not in explicit):
        opts.sockets = data["sockets"]
    if ("read_via" in data and data["read_via"] is not None
            and "read_via" not in explicit):
        opts.read_via = data["read_via"]
    if ("timeout" in data and data["timeout"] is not None
            and "timeout" not in explicit):
        opts.timeout = float(data["timeout"])
    for key in _LIST_OPTIONS:
        if key in data and data[key] is not None:
            vals = _as_str_list(data[key], key, "<config>")
            cur = list(getattr(opts, key, None) or [])
            setattr(opts, key, vals + cur)
    if data.get("trap_read") is True and "trap_read" not in explicit:
        opts.trap_read = True
    if data.get("no_handoff") is True and "no_handoff" not in explicit:
        opts.no_handoff = True
    if data.get("no_guard") is True and "guard" not in explicit:
        opts.guard = False
    if data.get("no_trap_exec") is True and "trap_exec" not in explicit:
        opts.trap_exec = False
    opts._config_rules = list(data.get("rules") or [])
    return opts
