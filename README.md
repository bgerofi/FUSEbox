# libFUSEbox

Standalone Linux sandboxing library and CLI (`fusebox-cli`) built around a
per-tree FUSE overlay (R1) with Landlock (R2) and seccomp-unotify (R3)
fallbacks. Pure Python (3.6+, stdlib-only) so it runs both as an installed
package and as a single self-contained `.pyz` zipapp on remote hosts.

The library itself is PTY-free and framing-free, exposing a structured
approval channel (`AskRequest`, `CancelEvent`, `Decision`) designed for easy
integration into AI agent harnesses. `fusebox-cli` consumes that library API
directly.

## Install

```sh
pip install git+https://github.com/bgerofi/FUSEbox.git
# or from a local checkout:
pip install -e .
```

This installs the `libfusebox` Python package and the `fusebox-cli` command.
No external dependencies are required.

## `fusebox-cli`

Run a command inside the R1 FUSE sandbox using a JSON policy config:

```sh
fusebox-cli --config policy.json -- bash -c 'ls; echo hi > out.txt'
```

Common options and subcommands:

- `--config FILE` - load policy rules and options from a JSON file (fail
  closed if missing or invalid; the config file itself is automatically
  write-protected inside the sandbox).
- `--save-config` - allow `[s]` (save) answers during interactive approval to
  append durable rules back to `--config` (read-only by default).
- `--rung {fuse,landlock,seccomp,auto}` - select sandbox rung (default `fuse`
  unless overridden by `--config`).
- `--write PATH` / `--protect-read PATH` / `--read-ok PATH` - extra path rules.
- `--secret NAME` / `--protect-write PATH` - mark additional home-relative
  secret directories (e.g. `.myagent`) or write-protected paths that cannot be
  granted writable via interactive approval.
- `--ask {deny,allow,log,fd:N,unix:PATH}` - handle accesses not covered by
  static rules (for direct `exec` / non-interactive use).
- `--timeout SECONDS` - auto-deny unanswered prompts after N seconds (default
  30; 0 disables).
- `--sockets {deny,ask}` / `--connect PATH` - Unix-domain socket policy
  (`@name` for abstract sockets).
- `fusebox-cli probe [--json]` - report kernel/FUSE/bwrap/Landlock/seccomp
  capabilities on this host.
- `fusebox-cli rules --config FILE` - validate and print a JSON config file.
- `fusebox-cli exec ... -- CMD` - low-level direct sandbox exec.
- `fusebox-cli prompter SOCK` - answer `--ask unix:SOCK` questions in a
  separate terminal.

Precedence: explicit CLI flags override `--config` presets, which override
built-in defaults. List options (`--write`, `--protect-read`, `--read-ok`,
`--connect`, `--gate`, `--protect-write`, `--secret`) combine config entries
followed by CLI entries.

Interactive isolation in `fusebox-cli`:

- When `stdin` and `stdout` are TTYs, `fusebox-cli` runs the child on a
  separate inner PTY and reserves the outer terminal for user I/O and
  approval prompts.
- When stdio is redirected (e.g. `cmd > out.txt`) from a terminal, the child
  runs in a new session (detached from `/dev/tty`), stdout stays byte-exact,
  and prompts appear only on `/dev/tty`.
- When non-interactive (no TTY) without `--ask`, it fails closed (`--ask
  deny`).

## Config JSON format

Example `policy.json`:

```json
{
  "rung": "fuse",
  "sockets": "deny",
  "connect": ["/run/user/1000/bus"],
  "timeout": 30,
  "write": ["/tmp"],
  "rules": [
    {
      "kind": "write",
      "path": "/home/user/project",
      "sub": true,
      "decision": "allow"
    },
    {
      "kind": "read",
      "path": "/home/user/.ssh",
      "sub": true,
      "decision": "deny"
    },
    {
      "kind": "connect",
      "path": "@dbus-session",
      "decision": "allow"
    }
  ]
}
```

Supported rule kinds: `read`, `write`, `exec`, `connect`.
Supported decisions: `allow`, `deny`, `ask`.
Optional rule fields: `sub` (boolean, subtree match), `hosts` (list of
hostnames), `saved` (date metadata added when persisted).

## Python library API

Three integration levels, all PTY-free and defaulting to R1 (`fuse`) plus
`start_new_session=True` so piped agent harnesses never leak their terminal:

```python
import select
import subprocess
import libfusebox
from libfusebox import AskRequest, Decision

# 1. High-level synchronous runner (returns subprocess.CompletedProcess)
def handle_ask(req: AskRequest) -> Decision:
    if req.kind == "write" and req.path.startswith("/home/user/project/"):
        return Decision.allow_dir()
    return Decision.deny()

res = libfusebox.run(
    ["sh", "-c", "echo ok > out.txt && echo done"],
    config="policy.json",
    on_ask=handle_ask,
    capture_output=True,
    text=True,
)
print(res.returncode, res.stdout)

# 2. Event-driven Session (for async loops, GUIs/TUIs, and fusebox-cli)
with libfusebox.start(
    ["sh", "-c", "echo hi > out.txt"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
) as sess:
    while sess.poll() is None or not sess.eof:
        if not sess.eof and select.select([sess.ask_fd], [], [], 0.1)[0]:
            for ev in sess.read_events():
                if isinstance(ev, AskRequest):
                    sess.reply(ev.id, Decision.allow_once())
    rc = sess.wait()

# 3. Low-level ExecSession (for custom spawners and PTY harnesses)
exec_sess = libfusebox.prepare_exec(
    ["sh", "-c", "echo hi > out.txt"],
    opts=["--rung", "fuse", "--write", "."],
)
# Spawn exec_sess.argv with pass_fds=(exec_sess.child_fd,), close child_fd,
# decode events via exec_sess.read_events()/feed_bytes(), reply via
# exec_sess.send_answer(req_id, Decision.allow_once()).

# Probe host capabilities or build a deterministic single-file .pyz zipapp
caps = libfusebox.probe()
rung = libfusebox.pick_rung(caps)
pyz_bytes = libfusebox.build_pyz()
```

## License

MIT. See `LICENSE`.
