"""libFUSEbox: unprivileged Linux FUSE + seccomp-unotify sandboxing library.

Runs untrusted commands inside a read-only mount namespace with FUSE-gated
writable trees (R1, via unprivileged user namespaces or bubblewrap), plus
Landlock (R2) and seccomp-unotify (R3) fallback rungs, sharing one policy
and in-place approval broker.

Public harness API (zero PTY or terminal framing):

- ``run(cmd, ..., on_ask=cb)`` -> ``subprocess.CompletedProcess``
- ``start(cmd, ...)`` -> ``Session`` (``proc``, ``ask_fd``, ``read_events()``,
  ``reply()``)
- ``prepare_exec(cmd, ...)`` -> ``ExecSession`` (low-level custom spawners)
- ``AskRequest``, ``CancelEvent``, ``Decision``, ``PROMPT_KEYS``,
  ``format_request``
- ``probe()``, ``usable_rungs()``, ``pick_rung()``, ``build_pyz()``

Python 3.6+, standard library only, ASCII, no f-strings.
"""
import io
import os
import zipfile

from . import caps
from . import cli
from . import config
from . import core
from . import session
from .cli import RUNGS, exec_parser
from .config import (
    OPTIONS,
    RULE_KEYS,
    ConfigError,
    add_rule,
    apply_config,
    describe_rule,
    forget_rule,
    grant_error,
    load_config,
    load_locked,
    rule_error,
    same_rule,
    validate_config,
)
from .core import (
    ALLOW,
    ASK,
    DECISIONS,
    DEFAULT_TIMEOUT,
    DENY,
    HANDOFF,
    HOME,
    HOME_HANDOFF,
    HOST,
    KINDS,
    PROTECTED_WRITE,
    SECRETS,
    SYSTEM_WRITE,
    SYSTEM_WRITE_EXACT,
    AutoAsker,
    Broker,
    FdAsker,
    Policy,
    proc_info,
    show,
)
from .session import (
    PROMPT_KEYS,
    AskRequest,
    CancelEvent,
    Decision,
    ExecSession,
    Session,
    build_exec_argv,
    decode_event,
    encode_answer,
    format_request,
    prepare_exec,
    run,
    start,
)

VERSION = "0.1.0"
_EPOCH = (1980, 1, 1, 0, 0, 0)
_ZIP_MAIN = (
    b"import sys\n"
    b"from libfusebox.__main__ import main\n"
    b"sys.exit(main())\n"
)


def probe():
    """Probe this Linux host's sandboxing capabilities."""
    return caps.probe()


def usable_rungs(info=None):
    """Usable rungs on this host, strongest first."""
    return caps.usable(info or caps.probe())


def pick_rung(info=None):
    """Strongest usable rung on this host, or None."""
    return caps.pick(info)


def self_argv():
    """Subprocess argv prefix that launches this exact libfusebox package.

    Works identically whether libfusebox was imported from site-packages, an
    editable checkout, a custom sys.path directory, or a ``.pyz`` zipapp,
    without modifying ``PYTHONPATH`` in the child's environment.
    """
    return cli._self_argv()


def build_pyz():
    """Build a deterministic runnable/importable zipapp of ``libfusebox``.

    The archive carries a shebang, a top-level ``__main__.py``, and every
    module under ``libfusebox/`` with fixed timestamps and sorted order so
    identical sources always produce the same md5 checksum.
    """
    loader = globals().get("__loader__")
    archive = getattr(loader, "archive", None)
    if archive and os.path.isfile(archive):
        with open(archive, "rb") as f:
            return f.read()
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    buf = io.BytesIO()
    buf.write(b"#!/usr/bin/env python3\n")
    with zipfile.ZipFile(buf, "w") as z:
        main_info = zipfile.ZipInfo("__main__.py", date_time=_EPOCH)
        main_info.compress_type = zipfile.ZIP_DEFLATED
        main_info.external_attr = 0o644 << 16
        z.writestr(main_info, _ZIP_MAIN)
        for name in sorted(os.listdir(pkg_dir)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(pkg_dir, name), "rb") as f:
                data = f.read()
            info = zipfile.ZipInfo("libfusebox/" + name, date_time=_EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    return buf.getvalue()


__all__ = [
    "ALLOW",
    "ASK",
    "AskRequest",
    "AutoAsker",
    "Broker",
    "CancelEvent",
    "ConfigError",
    "DECISIONS",
    "DEFAULT_TIMEOUT",
    "DENY",
    "Decision",
    "ExecSession",
    "FdAsker",
    "HANDOFF",
    "HOME",
    "HOME_HANDOFF",
    "HOST",
    "KINDS",
    "OPTIONS",
    "PROMPT_KEYS",
    "PROTECTED_WRITE",
    "Policy",
    "RULE_KEYS",
    "RUNGS",
    "SECRETS",
    "SYSTEM_WRITE",
    "SYSTEM_WRITE_EXACT",
    "Session",
    "VERSION",
    "add_rule",
    "apply_config",
    "build_exec_argv",
    "build_pyz",
    "caps",
    "cli",
    "config",
    "core",
    "decode_event",
    "describe_rule",
    "encode_answer",
    "exec_parser",
    "forget_rule",
    "format_request",
    "grant_error",
    "load_config",
    "load_locked",
    "pick_rung",
    "prepare_exec",
    "probe",
    "proc_info",
    "rule_error",
    "run",
    "same_rule",
    "self_argv",
    "session",
    "show",
    "start",
    "usable_rungs",
    "validate_config",
]
