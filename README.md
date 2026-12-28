# FUSEbox

Unprivileged Linux sandboxing with **real-time, in-place approvals**, provided
as a pure-Python library (`libFUSEbox` / `import libfusebox`) and standalone
CLI (`fusebox-cli`).

Static sandboxes force you to predict every writable path, secret read, or
socket connection before a command starts: missing a path fails the run, while
broad allowlists over-privilege it. FUSEbox combines a read-only mount
namespace, an unprivileged FUSE passthrough overlay over gated directories,
and seccomp user notification so that accesses outside the static policy pause
transparently in the kernel and ask a human (or host application) for approval
in real time.

Key properties:

- **Real-time in-place approvals:** When a sandboxed command attempts an
  undecided write, secret read, socket connection, or execution of a file it
  just wrote, the calling thread blocks in the kernel while the supervisor
  asks the user or caller. Approving lets the exact operation proceed without
  failure, retry, or TOCTOU path races; denying returns `EACCES`. Unanswered
  prompts fail closed after a configurable timeout (default 30 s).
- **Out-of-band approval channel:** Approval requests (`AskRequest`) and
  decisions (`Decision`) travel as JSON lines over a dedicated socket,
  completely separate from the sandboxed command's stdin/stdout/stderr and
  terminal, so the sandboxed process cannot spoof or answer its own prompts.
- **Layered enforcement backends (`--rung`):** Defaults to the FUSE overlay +
  seccomp backend (`fuse`, automatically using `fusermount3` + `bwrap` on
  AppArmor userns-restricted distros such as Ubuntu 24.04+), with **Landlock**
  (`landlock`) and **seccomp-only** (`seccomp`) fallbacks (`--rung auto`
  probes the host and selects the strongest backend available).
- **Zero external runtime dependencies:** Pure Python 3.6+ standard library,
  installable as a standard package or bundled into a deterministic
  single-file `.pyz` zipapp (`libfusebox.build_pyz()`).

## Architecture and real-time approval flow

```text
+--------------------------------------------------------------------------+
| CALLER / APPROVER   (fusebox-cli, prompter, or host app via libfusebox)  |
|  - Starts command with static policy (JSON config + CLI/API options)     |
|  - Prompts the user (or runs a callback) on an out-of-band channel       |
|  - Replies live: allow once / path / dir / save / deny (timeout -> deny) |
+--------+----------------------------+-----------------+------------------+
         | start command              ^ (3) AskRequest  | (4) Decision
         | (stdio/PTY isolated)       | (JSON line)     | (allow / save /
         v                            |                 v  deny / timeout)
+--------+----------------------------+-----------------+------------------+
| SUPERVISOR  (one unprivileged process per command, in host namespaces)   |
|                                                                          |
|  +--------------------+   +---------------------+   +-----------------+  |
|  | FUSE Server        |   | Policy + Broker     |   | Seccomp Notify  |  |
|  | Serves gated dirs. |<->| Evaluates rules &   |<->| Handler         |  |
|  | On ASK: parks the  |   | secrets. (2) Sends  |   | Traps exec of   |  |
|  | op until answered. |   | undecided ops up;   |   | new files,      |  |
|  | On ALLOW: acts on  |   | merges duplicates & |   | sockets, cross- |  |
|  | real host files.   |   | caches/saves grants |   | sandbox signals |  |
|  +---------+----------+   +---------------------+   +--------+--------+  |
|            | (5) act on host / EACCES     (5) emulate / deny |           |
+------------+-------------------------------------------------+-----------+
             ^ /dev/fuse fd per gate               listener fd ^
             | (1) FS op / (5) reply      (1) trap / (5) reply |
             v                                                 v
=============+===================== KERNEL ====================+============
             ^   calling thread stays blocked in kernel        ^
             |   during (2)-(4): no failure, no retry,         |
             v   no TOCTOU race on path or arguments           v
+------------+-------------------------------------------------+-----------+
| SANDBOXED COMMAND  (private user + mount namespace, seccomp filter)      |
|                                                                          |
|   /, /usr, /etc, ...    host filesystem, read-only (kernel EROFS floor)  |
|   ~, cwd, --write dirs  FUSE-gated trees (writes/secrets checked live)   |
|   /tmp, /var/tmp, ...   native writable scratch dirs; private /dev/pts   |
|   command & children    seccomp filter (blocks ptrace, io_uring, ...)    |
+--------------------------------------------------------------------------+
```

How a live approval works end to end:

1. **Intercept in the kernel:** A sandboxed process attempts a gated
   filesystem operation (creating, modifying, renaming, or unlinking a file
   under `~` or `cwd`) or a trapped syscall (executing a file written during
   the run, connecting a socket, signaling outside the sandbox, or reading a
   protected file). The kernel delivers the request to the supervisor over
   `/dev/fuse` or the seccomp listener and pauses the calling thread.
2. **Consult policy and broker:** The FUSE server or seccomp handler checks
   the shared policy (static rules, saved grants, built-in and `--secret`
   sensitive paths, write-protected paths, and handoff paths such as git hooks
   and shell rc files). Clear `allow` or `deny` decisions complete at once; an
   undecided (`ask`) operation is parked in the supervisor while concurrent
   requests for the same path are merged.
3. **Ask out of band:** The broker emits a structured `AskRequest` JSON line
   over the approval socket (or Unix socket via `--ask unix:PATH`) carrying
   the operation kind and target path. Because the sandboxed process has no
   access to this channel, it cannot inject or forge responses.
4. **Decide in real time:** The human (in `fusebox-cli` or a separate
   `fusebox-cli prompter` terminal) or an embedding application's `on_ask`
   callback returns a `Decision`: allow once, allow this path or directory for
   the run, allow and persist to `--config` (when `--save-config` is set and
   the path is not a protected secret), or deny. If nobody answers before
   `--timeout`, the broker denies the request and emits a `CancelEvent`.
5. **Resume in place:** On approval, the supervisor performs the operation on
   the real host file (or emulates/continues the syscall) and unparks the
   kernel request; on denial, it returns `EACCES`. Outside the gated trees and
   writable scratch directories, the read-only mount namespace enforces
   `EROFS` directly in the kernel as a hard backstop.

On Linux distributions where AppArmor restricts unprivileged user namespaces
(such as Ubuntu 24.04+), the FUSE backend automatically uses `fusermount3` to
mount the gates and `/usr/bin/bwrap` to assemble the read-only mount
namespace, keeping the exact same supervisor, policy, and real-time approval
flow.

## Running programs

`--deny-exec PROGRAM` refuses to run a program and `--ask-exec PROGRAM` asks
first; an `exec` rule on one file in `--config` does the same. With the
`fuse` rung the program is served execute-only through FUSE over its own
path. The kernel's own open to run it carries `FMODE_EXEC` and is decided
there, on the very file; any other open fails with `EACCES`. So the program
can be neither copied nor run through the dynamic loader (`ld.so
/usr/bin/ssh`), and no symlink swap gets past the check. A process allowed
to run a script may open it once more, for its interpreter to read it. A
loader (`ld-linux*.so*`) keeps its rule in the seccomp exec trap, as the
kernel opens it the same way for every dynamic program.

A file written during the run asks before it runs. In the gated trees the
FUSE server decides this on the same exec open, by the inode it wrote or a
ctime after the start, which no process can set back. Elsewhere (the native
scratch dirs such as `/tmp`) the seccomp exec trap checks the path before
the kernel resolves it again, which a racing symlink swap can defeat. At
startup the `fuse` rung probes its first gate with a failing `execve` to
verify `FMODE_EXEC` arrives; if a kernel ever stops passing it, FUSEbox
warns and falls back to the seccomp exec trap.

Limits: a file written before the run counts as old; an interpreter run
directly (`sh x.sh`, `python3 x.py`, `ld.so ./x`) reads new code without an
exec; an existing hard link to a protected program under another name is
not covered; with the `landlock` and `seccomp` rungs both checks are the
seccomp trap's alone.

## Install

```sh
pip install git+https://github.com/bgerofi/FUSEbox.git
# or from a local checkout:
pip install -e .
```

This installs the `libfusebox` Python package and the `fusebox-cli` command.
No external dependencies are required.

## Repository layout

```
src/python/libfusebox/  the Python library and fusebox-cli (pip install)
src/c/                  fusebox, a C port of the same CLI (README.md there)
tests/python/           pytest suite; FUSEBOX_BIN=build/fusebox runs it on C
tests/c/                cmp.sh, ptycmp.py: the C port must behave as Python
bench/                  bench.py, perf.py: Python vs C vs native timings
Makefile                make -> build/fusebox; make test runs all the above
```

## `fusebox-cli`

Run a command inside the FUSE sandbox using a JSON policy config:

```sh
fusebox-cli --config policy.json -- bash -c 'ls; echo hi > out.txt'
```

Common options and subcommands:

- `--config FILE` - load policy rules and options from a JSON file (fail
  closed if missing or invalid; the config file itself is automatically
  write-protected inside the sandbox).
- `--save-config` - allow `[s]` (save) answers during interactive approval to
  append durable rules back to `--config` (read-only by default).
- `--rung {fuse,landlock,seccomp,auto}` - select the enforcement backend
  (default `fuse`, or `auto` to pick the strongest supported on this host; can
  also be set in `--config`).
- `--write PATH` / `--protect-read PATH` / `--read-ok PATH` - extra path rules.
- `--write-native DIR` - (fuse rung) make DIR writable directly on the host's
  file system, with no FUSE gate, even inside a gated tree such as `~` (e.g. a
  build directory). Programs created there during the run still ask before
  they run. Refused when DIR holds `~` or a `--gate` root, contains or lies in
  a secret or protected path, or holds handed-off files (e.g. `.git/hooks`).
- `--secret PATH` / `--protect-write PATH` - mark extra secret paths (relative
  to `~` or absolute, e.g. `.myagent`) that require approval and cannot be
  permanently granted, or paths that are always write-denied.
- `--deny-exec PROGRAM` / `--ask-exec PROGRAM` - refuse to run a program, or
  ask first (see [Running programs](#running-programs)).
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
`--connect`, `--gate`, `--protect-write`, `--secret`, `--deny-exec`,
`--ask-exec`) combine config entries followed by CLI entries.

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

Three integration levels, all using an out-of-band approval socket (leaving
child stdio untouched) and defaulting to the `fuse` backend with
`start_new_session=True` so sandboxed commands stay detached from the caller's
controlling terminal:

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

# 3. Low-level ExecSession (for custom spawners and PTY wrappers)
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
