#!/bin/sh
# Run by root, the view maps every id of the outer namespace as itself:
# root in it can give files to other users and become them (useradd,
# chown, sshd), and the gate serves each user as the kernel would, owners
# and permission bits included.  FUSEBOX_IDMAP=one keeps the single id.
# Root only.  The scratch tree lives under $SESSION_TMPDIR (default
# $HOME), away from the dirs R1 leaves native.
top=$(cd "$(dirname "$0")/../.." && pwd)
F=${FBX_C:-$top/build/fusebox}
[ -x "$F" ] || { echo "idmap: no $F (make)"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "idmap: SKIPPED, needs root"; exit 0; }
if ! "$F" probe --json | grep -q '"fuse"'; then
    echo "idmap: SKIPPED, this host has no fuse rung"
    exit 0
fi
command -v setpriv >/dev/null || { echo "idmap: SKIPPED, no setpriv"; exit 0; }
root=${SESSION_TMPDIR:-$HOME}
T=$(mktemp -d "$root/fbx-id.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
chmod 755 "$T"
mkdir "$T/home"
n=0 fail=0
ok() { n=$((n + 1)); echo "ok: $1"; }
bad() { n=$((n + 1)); fail=$((fail + 1)); echo "FAIL: $1"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2', want '$3'"; fi; }
X() { HOME=$T/home timeout -k 2 30 "$F" exec --rung fuse --ask deny "$@"; }
E() { X --write "$T" -- "$@"; }
U="setpriv --reuid 4242 --regid 4242 --clear-groups"
cd "$T" || exit 1
echo hi > f && chmod 644 f
mkdir pub priv && chmod 1777 pub && chmod 755 priv
echo g > grp && chown 0:4243 grp && chmod 664 grp

echo "== ids"
# Expected: the outer map with each id as itself, the initial namespace's
# "0 0 4294967295" one short so the view still reads as a user namespace.
idm() { awk '{c = $3; if ($1 == 0 && $2 == 0 && c == 4294967295) c--;
               print $1, $1, c}' "$1"; }
is "the view maps every id as itself" \
    "$(E cat /proc/self/uid_map | awk '{print $1, $2, $3}')" \
    "$(idm /proc/self/uid_map)"
is "groups as well" "$(E cat /proc/self/gid_map | awk '{print $1, $2, $3}')" \
    "$(idm /proc/self/gid_map)"
is "but not as the host's map (pam_loginuid must see a user namespace)" \
    "$(E cat /proc/self/uid_map | awk '$1 == 0 && $2 == 0 && $3 == 4294967295')" ""
is "and setgroups is allowed" "$(E cat /proc/self/setgroups)" allow
E chown 4242:4242 f
is "root gives a file to another user" "$(stat -c %u:%g f)" 4242:4242
chown 0:0 f

echo "== other users through the gate"
E $U sh -c 'echo new > pub/mine'
is "a user's new file is theirs" "$(stat -c %u:%g pub/mine 2>&1)" 4242:4242
E $U sh -c 'echo x >> f' 2>/dev/null
is "a user cannot write root's file" "$(cat f)" hi
E $U sh -c 'echo x > priv/no' 2>/dev/null
[ -e priv/no ] && bad "nor create in root's directory" ||
    ok "nor create in root's directory"
is "access() answers for the user" \
    "$(E $U sh -c 'test -w f && echo w || echo ro')" ro
E $U sh -c 'echo x >> grp' 2>/dev/null
is "group bits count only for members" "$(cat grp)" g
E setpriv --reuid 4242 --regid 4242 --groups 4243 sh -c 'echo m >> grp'
is "and do for them" "$(tr '\n' ' ' < grp)" "g m "
E $U chmod 600 pub/mine
is "the owner may chmod" "$(stat -c %a pub/mine)" 600
E $U chmod 600 f 2>/dev/null
is "others may not" "$(stat -c %a f)" 644
touch pub/roots
E $U rm -f pub/roots 2>/dev/null
[ -e pub/roots ] && ok "a user cannot remove root's file from a sticky dir" ||
    bad "a user cannot remove root's file from a sticky dir"
E $U rm -f pub/mine
[ -e pub/mine ] && bad "but removes their own" || ok "but removes their own"
is "root still writes anything" "$(E sh -c 'echo r >> f; cat f' | tr '\n' ' ')" \
    "hi r "

echo "== FUSEBOX_IDMAP=one"
is "keeps the single id" \
    "$(FUSEBOX_IDMAP=one E cat /proc/self/uid_map | awk '{print $1, $2, $3}')" \
    "0 0 1"
FUSEBOX_IDMAP=one E chown 4242 f 2>/dev/null
is "where no other user exists" "$(stat -c %u f)" 0

echo "idmap: $n checks, $fail failed"
[ "$fail" = 0 ]
