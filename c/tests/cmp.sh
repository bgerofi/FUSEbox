#!/bin/sh
# Run the same commands in the Python and in the C libfusebox, in each rung
# of $RUNGS (default "seccomp fuse"), and check that output, exit status
# and the resulting file tree agree.  Usage: sh c/tests/cmp.sh  (needs
# python3 and c/fusebox).  The scratch tree lives under $CMP_TMPDIR
# (default $HOME): the fuse rung gates HOME but leaves /tmp native.
top=$(cd "$(dirname "$0")/../.." && pwd)
PY="env PYTHONPATH=$top/src python3 -m libfusebox"
C=${FBX_C:-$top/c/fusebox}
RUNGS=${RUNGS:-"seccomp fuse"}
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

check() {  # check NAME OPTS... -- CMD...
    name=$rung/$1; shift
    a=$(one py "$@" | sed 's/[0-9]\{4,\}/N/g')
    b=$(one c "$@" | sed 's/[0-9]\{4,\}/N/g')
    if [ "$a" = "$b" ]; then
        echo "same: $name"
    else
        echo "DIFF: $name"; printf 'py: %s\nc:  %s\n' "$a" "$b"; fail=1
    fi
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
[ $fail = 0 ] && echo "all same" || echo "SOME DIFFER"
exit $fail
