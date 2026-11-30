"""Package entry point for ``python3 -m libfusebox`` and ``libfusebox.pyz``.

Python 3.6+, standard library only, ASCII, no f-strings.
"""
import os
import sys

if __name__ == "__main__" and not __package__:
    _here = os.path.dirname(os.path.abspath(__file__))
    _parent = os.path.dirname(_here)
    if sys.path and os.path.abspath(sys.path[0]) == _here:
        sys.path[0] = _parent
    elif _parent not in sys.path:
        sys.path.insert(0, _parent)

from libfusebox.cli import (  # noqa: E402
    RUNGS,
    cmd_exec,
    cmd_probe,
    cmd_prompter,
    cmd_rules,
    cmd_run,
    exec_parser,
    main_package as main,
    parse,
)

__all__ = [
    "RUNGS",
    "cmd_exec",
    "cmd_probe",
    "cmd_prompter",
    "cmd_rules",
    "cmd_run",
    "exec_parser",
    "main",
    "parse",
]

if __name__ == "__main__":
    sys.exit(main())
