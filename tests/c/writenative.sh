#!/bin/sh
# --write-native DIR leaves DIR writable on the host's own file system, no
# FUSE gate, even inside a gated tree (here the scratch tree, under $HOME):
# the rest of the tree stays gated, and a program made there during the run
# still asks before it runs (the exec trap decides, since FUSE never sees
# it).  A dir whose gate guards something -- HOME, a --gate root, a secret
# or protected path, git hooks -- is refused, and nothing runs (126).
top=$(cd "$(dirname "$0")/../.." && pwd)
F=${FBX_C:-$top/build/fusebox}
[ -x "$F" ] || { echo "writenative: no $F (make)"; exit 1; }
if ! "$F" probe --json | grep -q '"fuse"'; then
    echo "writenative: SKIPPED, this host has no fuse rung"
    exit 0
fi
root=${SESSION_TMPDIR:-$HOME}
T=$(mktemp -d "$root/fbx-writenative.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
mkdir -p out g .git/hooks
printf '#!/bin/sh\necho old\n' > out/old.sh
chmod +x out/old.sh
n=0 fail=0
ok() { n=$((n + 1)); echo "ok: $1"; }
bad() { n=$((n + 1)); fail=$((fail + 1)); echo "FAIL: $1"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2', want '$3'"; fi; }
E() { timeout -k 2 30 "$F" exec --rung fuse --ask deny --write "$T" "$@"; }
# file system type at a path, read inside the view (FUSE: fuseblk)
fst='stat -f -c %T "$1"'

is "the scratch tree is gated" "$(E -- sh -c "$fst" sh "$T" | cut -c1-4)" fuse
t=$(E --write-native "$T/out" -- sh -c "$fst" sh "$T/out")
case $t in fuse*|"") bad "out/ is native: got '$t'" ;; *) ok "out/ is native ($t)" ;; esac
is "the rest of the tree stays gated" \
   "$(E --write-native "$T/out" -- sh -c "$fst" sh "$T" | cut -c1-4)" fuse
E --write-native "$T/out" -- sh -c 'echo a > out/a && echo b > b'
is "writes in out/ reach the host" "$(cat out/a 2>/dev/null)" a
is "writes beside it too" "$(cat b 2>/dev/null)" b
is "a program from before the run runs in out/" \
   "$(E --write-native "$T/out" -- out/old.sh 2>/dev/null)" old
r=$(E --write-native "$T/out" -- sh -c \
    'printf "#!/bin/sh\necho new\n" > out/new.sh; chmod +x out/new.sh; out/new.sh' 2>/dev/null)
is "a program made in out/ during the run still asks (denied)" "$r" ""
r=$(E --write-native "$T/out" -- sh -c \
    'printf "#!/bin/sh\necho new\n" > new2.sh; chmod +x new2.sh; ./new2.sh' 2>/dev/null)
is "and so does one made in the gated rest" "$r" ""
refused() {
    E "$@" -- true 2>/dev/null
    is "refused: $1 $2${3:+ $3 $4}" "$?" 126
}
refused --write-native "$T/missing"
refused --write-native "$T" --gate "$T/g"
refused --write-native "$T/out" --secret "$T/out/key"
refused --write-native "$T/out" --protect-write "$T"
refused --write-native "$T/.git/hooks"
refused --write-native "$HOME"
echo "writenative: $((n - fail))/$n ok"
[ $fail = 0 ]
