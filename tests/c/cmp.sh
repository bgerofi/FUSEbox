#!/bin/sh
# Run the same commands in the Python and in the C libfusebox, in each rung
# of $RUNGS (default "seccomp fuse"; empty runs none), and check that
# output, exit status and the resulting file tree agree; then the same for
# the subcommands besides exec (rules, probe, prompter usage), as
# libfusebox and as fusebox-cli.  Usage: sh tests/c/cmp.sh  (needs
# python3 and build/fusebox: make).  The scratch tree lives under $CMP_TMPDIR
# (default $HOME): the fuse rung gates HOME but leaves /tmp native.
top=$(cd "$(dirname "$0")/../.." && pwd)
PY="env PYTHONPATH=$top/src/python python3 -m libfusebox"
C=${FBX_C:-$top/build/fusebox}
RUNGS=${RUNGS-"seccomp fuse"}
T=$(mktemp -d "${CMP_TMPDIR:-$HOME}/.fusebox-cmp.XXXXXX") || exit 1
trap 'kill $SP 2>/dev/null; rm -rf "$T"' EXIT
sleep 600 & SP=$!
fail=0

one() {  # one IMPL OPTS... -- CMD...
    impl=$1; shift
    if [ "$impl" = py ]; then b=$PY; else b=$C; fi
    rm -rf "$T/t" && mkdir -p "$T/t/ok" "$T/t/no" &&
        echo old > "$T/t/no/keep"
    out=$(cd "$T/t" && timeout --foreground 60 \
        $b exec --rung $rung "$@" 2>&1)
    echo "rc=$? $out"
    (cd "$T/t" && ls -R . && cat no/keep 2>&1)
}

same() {  # same NAME PY-OUTPUT C-OUTPUT
    if [ "$2" = "$3" ]; then
        echo "same: $1"
    else
        echo "DIFF: $1"; printf 'py: %s\nc:  %s\n' "$2" "$3"; fail=1
    fi
}

check() {  # check NAME OPTS... -- CMD...
    name=$rung/$1; shift
    a=$(one py "$@" | sed 's/[0-9]\{4,\}/N/g')
    b=$(one c "$@" | sed 's/[0-9]\{4,\}/N/g')
    same "$name" "$a" "$b"
}

pycli() {
    PYTHONPATH=$top/src/python python3 -c 'import sys
from libfusebox.cli import main
sys.exit(main(sys.argv[1:]))' "$@"
}

sub() {  # sub NAME ARGS...: a subcommand, as libfusebox and fusebox-cli
    n=$1; shift
    same "pkg/$n" "$(cd "$T" && $PY "$@" 2>&1; echo "rc=$?")" \
        "$(cd "$T" && $C "$@" 2>&1; echo "rc=$?")"
    same "cli/$n" "$(cd "$T" && pycli "$@" 2>&1; echo "rc=$?")" \
        "$(cd "$T" && "$T/fusebox-cli" "$@" 2>&1; echo "rc=$?")"
}

W="--write $T/t/ok"
cat > "$T/cfg.json" <<EOF
{"write": ["$T/t/ok"],
 "rules": [{"kind": "write", "path": "$T/t/no/keep", "decision": "allow"}]}
EOF

for rung in $RUNGS; do
check exit -- sh -c 'exit 3'
check signal -- sh -c 'kill -9 $$'
check write $W -- sh -c 'echo y > ok/f; echo x > no/f; echo z >> no/keep;
    rm no/keep; mkdir no/d; cat ok/f'
check escape $W -- sh -c 'ln -s ../no/keep ok/l; echo a >> ok/l;
    echo z > ok/f; mv ok/f no/f; ln no/keep ok/h; mv no/keep ok/'
check protect-read --trap-read --protect-read "$T/t/no" -- \
    sh -c 'cat no/keep; ls no; head -c3 /etc/hostname'
check secret --write "$T/t" --secret "$T/t/no" -- \
    sh -c 'cat no/keep; echo x > no/new; ls no'
for m in check allow none; do
    check "mode-$m" --mode $m $W -- sh -c 'echo x > no/f; echo end'
done
check threads --threads 4 $W -- sh -c 'for i in 1 2 3 4 5 6 7 8; do
    (echo $i > ok/$i; echo $i > no/$i) 2>/dev/null & done; wait'
check kill-outside -- sh -c "kill $SP; echo k=\$?"
check config --config "$T/cfg.json" -- \
    sh -c 'echo a > ok/f; echo b >> no/keep; echo c > no/g'
check missing-cmd -- /nonexistent/cmd
check tree $W -- sh -c 'cd ok && mkdir -p a/b && echo 1 > a/b/f &&
    ln -s b/f a/s && ln a/b/f a/h && tar cf t.tar a && rm -r a &&
    tar xf t.tar && rm t.tar && cat a/s && stat -c %h a/h &&
    printf "#!/bin/sh\necho ran\n" > x && chmod +x x && ./x; echo e=$?'
check fresh-exec $W -- sh -c 'cp /bin/true ok/t && ok/t; echo e=$?'
check rename-dir $W -- sh -c 'mkdir ok/d no/d; mv ok/d no/e; mv no ok/;
    echo r=$?; ls ok'
check big $W -- sh -c 'dd if=/dev/zero of=ok/z bs=1M count=4 status=none
    && cp ok/z ok/y && cmp ok/z ok/y && wc -c < ok/y'
done

ln -s "$C" "$T/fusebox-cli"
cat > "$T/full.json" <<'EOF'
{"rung": "fuse", "sockets": "ask", "read_via": "auto", "timeout": 2.5,
 "connect": "@/tmp/x", "write": ["/tmp/a", "~/it's", "/t/\u00e9t\u00e9"],
 "secret": ["say \"hi\"", "both ' \""], "protect_read": ["/p\\q", "t\tb"],
 "read_ok": [], "gate": null, "trap_read": true, "no_handoff": false,
 "no_trap_exec": null, "other": 1,
 "rules": [
  {"kind": "write", "path": "/a/b//", "sub": true, "decision": "allow"},
  {"kind": "read", "path": "~/x", "decision": "deny",
   "hosts": ["h1", "h2"], "saved": "2026-11-29"},
  {"kind": "connect", "path": "@abs", "decision": "ask", "sub": false},
  {"kind": "exec", "path": "/usr/bin/\u00e9", "decision": "allow",
   "hosts": []}]}
EOF
echo '{}' > "$T/empty.json"
echo '{"rung": "x"}' > "$T/bad.json"
echo '{"rules": [{"kind": "read"}]}' > "$T/badrule.json"
sub rules-full rules --config full.json
sub rules-empty rules --config=empty.json
sub rules-bad rules --conf bad.json
sub rules-badrule rules --config badrule.json
sub rules-missing rules --config nonexistent.json
sub rules-noarg rules
sub rules-novalue rules --config
sub rules-extra rules --config full.json extra
sub rules-help rules -h
for t in 30 2.5 0.1 1e-05 0.0001 1e16 1e15 100.0 1e300 123456789.125 \
        0 0.0 1.5e-7; do
    echo "{\"timeout\": $t}" > "$T/t.json"
    sub "rules-timeout-$t" rules --config t.json
done
sub probe probe
sub probe-json probe --json
sub probe-help probe -h
sub probe-extra probe --bogus
sub prompter-noarg prompter
sub prompter-help prompter --help
sub prompter-extra prompter a b
[ $fail = 0 ] && echo "all same" || echo "SOME DIFFER"
exit $fail
