#!/bin/sh
# FUSEBOX_FUSE=rootrw makes the view's root mount writable again (for
# measured tasks that create entries in /) and nothing else: every other
# mount the view made read-only stays so.  Read from /proc/self/mountinfo
# inside the view; the scratch tree lives under $SESSION_TMPDIR (default
# $HOME), away from the dirs R1 leaves native.
top=$(cd "$(dirname "$0")/../.." && pwd)
F=${FBX_C:-$top/build/fusebox}
[ -x "$F" ] || { echo "rootrw: no $F (make)"; exit 1; }
if ! "$F" probe --json | grep -q '"fuse"'; then
    echo "rootrw: SKIPPED, this host has no fuse rung"
    exit 0
fi
root=${SESSION_TMPDIR:-$HOME}
T=$(mktemp -d "$root/fbx-rootrw.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
n=0 fail=0
ok() { n=$((n + 1)); echo "ok: $1"; }
bad() { n=$((n + 1)); fail=$((fail + 1)); echo "FAIL: $1"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2', want '$3'"; fi; }
E() { timeout -k 2 30 "$F" exec --rung fuse --ask deny --write "$T" -- "$@"; }
# the root mount's own read-only flag, and how many other mounts are read-only
rootflag='awk '\''$5 == "/" { f = $6 } END { split(f, o, ","); print o[1] }'\'' /proc/self/mountinfo'
others='awk '\''$5 != "/" && $6 ~ /^ro(,|$)/ { n++ } END { print n + 0 }'\'' /proc/self/mountinfo'

is "by default the view's / is read-only" "$(E sh -c "$rootflag")" ro
is "rootrw makes / writable" "$(FUSEBOX_FUSE=rootrw E sh -c "$rootflag")" rw
is "rootrw with other options too" "$(FUSEBOX_FUSE=spin=200,rootrw E sh -c "$rootflag")" rw
d=$(E sh -c "$others")
w=$(FUSEBOX_FUSE=rootrw E sh -c "$others")
is "rootrw leaves the other read-only mounts read-only ($d)" "$w" "$d"
if [ "$(id -u)" != 0 ]; then
    m="$T/err"
    E sh -c 'touch /fbx-rootrw-probe' 2>"$m"
    grep -q "Read-only file system" "$m" && ok "by default a write to / fails as read-only" ||
        bad "default write to /: $(cat "$m")"
    FUSEBOX_FUSE=rootrw E sh -c 'touch /fbx-rootrw-probe' 2>"$m"
    grep -q "Permission denied" "$m" && ok "with rootrw it meets the file system's own permissions" ||
        bad "rootrw write to /: $(cat "$m")"
fi
is "its files are left alone" "$(E sh -c 'echo x > f && cat f')" x
echo "rootrw: $((n - fail))/$n ok"
[ $fail = 0 ]
