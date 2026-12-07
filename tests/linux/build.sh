#!/bin/sh
# tests/linux/build.sh <work folder>: build tests/linux/hello.c as two static x86-64 Linux programs (fixed-address and
# static-pie) with clang and ld.lld, turn each into a Mac program with tools/elf2mac.py, run both, check the output.
# Needs: clang, ld.lld, a Python with capstone (DAISY_PY). Small: two tiny compiles and two tiny lifts.
set -e
W="${1:?work folder}"; D="$(cd "$(dirname "$0")/../.." && pwd)"; PY="${DAISY_PY:-python3}"
mkdir -p "$W"
LLD="$(command -v ld.lld)" || { echo "NEED ld.lld"; exit 2; }
CF="-target x86_64-unknown-linux-gnu -O2 -ffreestanding -fno-stack-protector -fno-builtin -nostdlib -fno-asynchronous-unwind-tables"
clang $CF -fno-pic -c "$D/tests/linux/hello.c" -o "$W/hello-exec.o"
"$LLD" -static -o "$W/hello-exec" "$W/hello-exec.o"
clang $CF -fPIE -c "$D/tests/linux/hello.c" -o "$W/hello-pie.o"
"$LLD" -static -pie --no-dynamic-linker -o "$W/hello-pie" "$W/hello-pie.o"
want="done"; rc=0
for k in exec pie; do
    "$PY" -I -B "$D/tools/elf2mac.py" identify "$W/hello-$k"; echo
    "$PY" -I -B "$D/tools/elf2mac.py" build "$W/hello-$k" "$W/mac-$k" --name "hello-$k"
    set +e; "$W/mac-$k/hello-$k" first-arg > "$W/out-$k.txt"; st=$?; set -e
    cat "$W/out-$k.txt"; echo "exit $st"
    if [ "$st" != 42 ] || [ "$(tail -1 "$W/out-$k.txt")" != "$want" ] || grep -q BAD "$W/out-$k.txt"; then echo "FAIL hello-$k"; rc=1; else echo "PASS hello-$k"; fi
done
# negative control: a check that cannot fail proves nothing - the same comparison on a changed line must fail
printf 'hello\nBAD\ndone\n' > "$W/out-neg.txt"; grep -q BAD "$W/out-neg.txt" && echo "PASS negative control (a BAD line is caught)" || { echo "FAIL negative control"; rc=1; }
exit $rc
