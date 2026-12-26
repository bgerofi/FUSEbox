#!/bin/sh
# One-shot runs (fusebox exec) end when the command does, as a shell's
# command line does, while what the command started in the background
# goes on, still sandboxed (a server, nohup make &).  FUSEBOX_WAIT=all
# waits for the whole tree instead.  The scratch tree lives under
# $SESSION_TMPDIR (default $HOME), away from the dirs R1 leaves native.
top=$(cd "$(dirname "$0")/../.." && pwd)
F=${FBX_C:-$top/build/fusebox}
[ -x "$F" ] || { echo "background: no $F (make)"; exit 1; }
if ! "$F" probe --json | grep -q '"fuse"'; then
    echo "background: SKIPPED, this host has no fuse rung"
    exit 0
fi
root=${SESSION_TMPDIR:-$HOME}
T=$(mktemp -d "$root/fbx-bg.XXXXXX") || exit 1
me=$(id -u)
X=$root/fbx-bg-escape.$$
trap 'pkill -u "$me" -f "sleep 30[0-9][0-9]$"; rm -rf "$T" "$X"' EXIT
n=0 fail=0
ok() { n=$((n + 1)); echo "ok: $1"; }
bad() { n=$((n + 1)); fail=$((fail + 1)); echo "FAIL: $1"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2', want '$3'"; fi; }
E() { timeout -k 2 30 "$F" exec --rung fuse --ask deny --write "$T" -- "$@"; }
cd "$T" || exit 1

echo "== background jobs"
s=$(date +%s)
out=$(E sh -c 'sleep 3011 >/dev/null 2>&1 & echo started; exit 5')
rc=$?
e=$(date +%s)
is "exec with a background job ends with its command" "$out $rc" "started 5"
[ $((e - s)) -lt 5 ] && ok "and does not wait for the job" ||
    bad "and does not wait for the job: $((e - s)) s"
is "the job goes on" "$(pgrep -u "$me" -fc 'sleep 3011$')" 1
E sh -c '(sleep 1; echo late > late) >/dev/null 2>&1 &'
sleep 2
is "the sandbox still serves the job after exec ended" "$(cat late 2>&1)" late
E sh -c '(sleep 1; echo out > "$1") >/dev/null 2>&1 &' sh "$X"
sleep 2
[ -e "$X" ] && bad "and still gates it" || ok "and still gates it"
s=$(date +%s)
E sh -c 'sleep 2 &' | cat
e=$(date +%s)
[ $((e - s)) -ge 2 ] && ok "a job that keeps stdout open is waited for, as in a shell" ||
    bad "a job that keeps stdout open is waited for, as in a shell: $((e - s)) s"

echo "== status and signals"
E sh -c 'kill -TERM $$'
is "a command killed by a signal gives 128+signal" $? 143
"$F" exec --rung fuse --ask deny --write "$T" -- sleep 3012 & P=$!
sleep 1; kill -TERM $P; wait $P
is "SIGTERM to exec ends it with 143, as before" $? 143

echo "== FUSEBOX_WAIT=all"
s=$(date +%s)
FUSEBOX_WAIT=all E sh -c 'sleep 2 >/dev/null 2>&1 & exit 4'
rc=$?
e=$(date +%s)
is "it gives the command's status" $rc 4
[ $((e - s)) -ge 2 ] && ok "it waits for the background job" ||
    bad "it waits for the background job: $((e - s)) s"

echo "background: $((n - fail)) ok, $fail failed"
[ $fail -eq 0 ] || exit 1
exit 0
