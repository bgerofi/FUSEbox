#!/bin/sh
# Sessions of the C fusebox (session start/exec/stop/list): one R1 view
# kept for many commands.  Checks a call's exit code and stdio, writes and
# gates added on the fly (an explicit --write overriding denials answered
# before), stats, parallel calls and sessions, the hidden control socket,
# signals, and that nothing outlives a session, whether it is stopped or
# its daemon killed.  Usage: sh tests/c/session.sh  (needs build/fusebox:
# make; FBX_C overrides).  The scratch tree lives under $SESSION_TMPDIR
# (default $HOME), away from the scratch dirs R1 leaves native, and the
# sessions run with HOME inside it, so the rest of the tree is outside
# every gate.
top=$(cd "$(dirname "$0")/../.." && pwd)
F=${FBX_C:-$top/build/fusebox}
[ -x "$F" ] || { echo "session: no $F (make)"; exit 1; }
if ! "$F" probe --json | grep -q '"fuse"'; then
    echo "session: SKIPPED, this host has no fuse rung"
    exit 0
fi
root=${SESSION_TMPDIR:-$HOME}
case $root in
/tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*)
    echo "session: SESSION_TMPDIR must not be a native scratch dir"; exit 1;;
esac
T=$(mktemp -d "$root/fbx-session.XXXXXX") || exit 1
D=$T/run
export HOME="$T/home" FUSEBOX_SESSION_DIR="$D"
unset FUSEBOX_SESSION
mkdir -p "$HOME" "$T/a" "$T/b" "$T/c" "$T/d"
echo hi > "$T/c/r"
cleanup() {
    for s in t1 t2 t3; do "$F" session stop --session $s >/dev/null 2>&1; done
    rm -rf "$T"
}
trap cleanup EXIT
n=0 fail=0
ok() { n=$((n + 1)); echo "ok: $1"; }
bad() { n=$((n + 1)); fail=$((fail + 1)); echo "FAIL: $1"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2', want '$3'"; fi; }
X() { timeout -k 2 30 "$F" session exec "$@"; }
pid_of() {
    "$F" session list | tr '{' '\n' | grep "\"$1\"" |
        sed -n 's/.*"pid": \([0-9]*\).*/\1/p'
}
zygote_of() {
    sed -n 's/.*ready: daemon [0-9]*, zygote \([0-9]*\).*/\1/p' "$D/$1.log"
}
cd "$T/a" || exit 1

echo "== calls"
id=$(timeout 30 "$F" session start --id t1 --ask deny --write "$T/a")
is "start prints the session id" "$id" t1
"$F" session list | grep -q '"t1"' && ok "list shows it" || bad "list shows it"
out=$(X --session t1 -- sh -c 'echo out; exit 7'); rc=$?
is "exec passes the output" "$out" out
is "exec returns the exit code" $rc 7
out=$(echo piped | X --session t1 -- cat)
is "exec passes stdin" "$out" piped
X --session t1 -- /no/such/command
is "a missing command gives 127" $? 127
out=$(FUSEBOX_SESSION=t1 X -- sh -c 'echo $FUSEBOX_SESSION')
is "FUSEBOX_SESSION names the session" "$out" t1
X --session t1 --stats "$T/call.json" -- true
is "exec --stats writes the call's stats" "$(head -c 1 "$T/call.json")" "{"

echo "== writes and gates"
X --session t1 -- sh -c "echo x > $T/a/f"
is "writes under start's --write" "$?:$(cat "$T/a/f")" "0:x"
X --session t1 -- sh -c "echo x > $T/b/f"; rc=$?
[ $rc -ne 0 ] && [ ! -e "$T/b/f" ] && ok "outside the gates is read-only" ||
    bad "outside the gates is read-only (rc $rc)"
X --session t1 --write "$T/b" -- sh -c "echo x > $T/b/f"
is "exec --write gates a new directory" "$?:$(cat "$T/b/f")" "0:x"
X --session t1 -- sh -c "echo y > $T/b/g"
is "the new gate stays for later calls" "$?:$(cat "$T/b/g")" "0:y"
out=$(X --session t1 --gate "$T/c" -- sh -c "cat $T/c/r; echo x > $T/c/w")
rc=$?
is "exec --gate reads" "$out" hi
[ $rc -ne 0 ] && [ ! -e "$T/c/w" ] && ok "exec --gate writes are asked (denied)" ||
    bad "exec --gate writes are asked (rc $rc)"
X --session t1 --write "$T/c" -- sh -c "echo x > $T/c/w"
is "an explicit --write beats the earlier denial" "$?:$(cat "$T/c/w")" "0:x"
out=$(cd "$T/d" && X --session t1 -- sh -c "pwd; echo x > f"); rc=$?
is "a cwd outside the gates is kept" "$out" "$T/d"
[ $rc -ne 0 ] && [ ! -e "$T/d/f" ] && ok "and stays read-only" ||
    bad "and stays read-only (rc $rc)"

echo "== parallel sessions and calls"
id=$(timeout 30 "$F" session start --id t2 --ask allow --write "$T/a")
is "a second session starts" "$id" t2
s=$(date +%s%N)
X --session t1 -- sleep 1 & X --session t1 -- sleep 1 &
X --session t2 -- sleep 1 & X --session t2 -- sleep 1 &
wait
ms=$((($(date +%s%N) - s) / 1000000))
[ $ms -lt 2500 ] && ok "4 x sleep 1 in 2 sessions run at once (${ms} ms)" ||
    bad "4 x sleep 1 in 2 sessions run at once (${ms} ms)"

echo "== the control socket"
DP=$(pid_of t1)
X --session t1 -- ls "$D"
[ $? -ne 0 ] && ok "the socket dir is masked inside" ||
    bad "the socket dir is masked inside"
out=$(X --session t1 -- env FUSEBOX_SESSION_DIR=/proc/$DP/root$D \
    "$F" session exec --session t2 -- echo ESCAPED)
[ "$out" != ESCAPED ] && ok "the daemon refuses its own sandbox via /proc" ||
    bad "the daemon refuses its own sandbox via /proc"

echo "== background jobs"
s=$(date +%s)
out=$(X --session t1 -- sh -c 'sleep 3006 >/dev/null 2>&1 & echo started; exit 5')
rc=$?
e=$(date +%s)
is "a call with a background job ends with its command" "$out $rc" "started 5"
[ $((e - s)) -lt 5 ] && ok "and does not wait for the job" ||
    bad "and does not wait for the job: $((e - s)) s"
is "the job goes on in the session" "$(pgrep -u "$(id -u)" -fc 'sleep 3006$')" 1
X --session t1 -- sh -c '(sleep 1; echo late > late) >/dev/null 2>&1 &'
sleep 2
is "the session serves the job after its call ended" "$(cat "$T/a/late" 2>&1)" late
id=$(FUSEBOX_WAIT=all timeout 30 "$F" session start --id t3 --ask deny --write "$T/a")
s=$(date +%s)
X --session t3 -- sh -c 'sleep 2 >/dev/null 2>&1 & exit 4'
rc=$?
e=$(date +%s)
is "FUSEBOX_WAIT=all at start: the call gives its command's status" $rc 4
[ $((e - s)) -ge 2 ] && ok "and waits for the job" || bad "and waits for the job: $((e - s)) s"
"$F" session stop --session t3 >/dev/null 2>&1

echo "== signals"
"$F" session exec --session t1 -- sleep 30 & P=$!
sleep 1; kill -INT $P; wait $P
is "SIGINT reaches the command" $? 130
"$F" session exec --session t1 -- sh -c 'trap "exit 3" TERM; sleep 30 & wait' &
P=$!
sleep 1; kill -TERM $P; wait $P
is "SIGTERM reaches the command's trap" $? 3
sleep 0.3
is "no sleep 30 is left" "$(pgrep -u "$(id -u)" -fc 'sleep 30$')" 0

echo "== stop"
Z2=$(zygote_of t2)
X --session t2 -- sh -c 'sleep 3004 & setsid sleep 3005 & wait' & P=$!
sleep 1
"$F" session stop --session t2 --stats "$T/session.json"
is "stop succeeds" $? 0
wait $P
is "stop writes the session's stats" "$(head -c 1 "$T/session.json")" "{"
"$F" session list | grep -q '"t2"' && bad "list forgets it" || ok "list forgets it"
X --session t2 -- true
is "exec after stop gives 126" $? 126
is "stop leaves no process of the call" "$(pgrep -u "$(id -u)" -fc 'sleep 300[45]$')" 0
kill -0 "$Z2" 2>/dev/null && bad "stop ends the zygote" || ok "stop ends the zygote"

echo "== the daemon killed"
Z1=$(zygote_of t1)
"$F" session exec --session t1 -- sh -c 'sleep 3001 & setsid sleep 3002 & sleep 3003' &
P=$!
sleep 1
kill -9 "$DP"; wait $P
is "a running call gives 126" $? 126
X --session t1 -- true
is "so does the next call" $? 126
sleep 1
is "the watchdog kills what ran in the sandbox" \
    "$(pgrep -u "$(id -u)" -fc 'sleep 300[1236]$')" 0
kill -0 "$Z1" 2>/dev/null && bad "and the zygote" || ok "and the zygote"
grep -q "the daemon is gone: killed" "$D/t1.log" && ok "the watchdog logs it" ||
    bad "the watchdog logs it"

echo "session: $((n - fail)) ok, $fail failed"
[ $fail -eq 0 ] || exit 1
exit 0
