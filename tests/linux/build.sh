#!/bin/sh
# tests/linux/build.sh <work folder>: Linux x86-64 programs with no C library, built with clang and ld.lld, turned into
# Mac programs with tools/elf2mac.py, run, and checked (exit status 42, last line "done", no line with BAD):
#   hello   static, fixed-address and static-pie: system calls, brk, mmap, fs:, files, XDG
#   thread  static-pie: clone and clone3 threads with their own TLS, a futex join, lock xadd, fork + wait4
#   sig     static-pie: SIGSEGV retry (a used and a dead load), SIGFPE skip, kill/tgkill, sigprocmask, sigaltstack, alarm, rt_sigreturn
#   dyn     a dynamic PIE with two shared libraries, linked at build time (versions, init order, TLS, ifunc)
# plus negative controls: a check that cannot fail proves nothing.
# Needs: clang, ld.lld, a Python with capstone (DAISY_PY). Small: tiny compiles and tiny lifts, one at a time.
set -e
W="${1:?work folder}"; D="$(cd "$(dirname "$0")/../.." && pwd)"; PY="${DAISY_PY:-python3}"
mkdir -p "$W"
LLD="$(command -v ld.lld)" || { echo "NEED ld.lld"; exit 2; }
CF="-target x86_64-unknown-linux-gnu -O2 -ffreestanding -fno-stack-protector -fno-builtin -nostdlib -fno-asynchronous-unwind-tables"
want="done"; rc=0

run() {   # run <name> <mac program> [args]: the common check
    k="$1"; exe="$2"; shift 2
    set +e; "$exe" "$@" > "$W/out-$k.txt"; st=$?; set -e
    cat "$W/out-$k.txt"; echo "exit $st"
    if [ "$st" != 42 ] || [ "$(tail -1 "$W/out-$k.txt")" != "$want" ] || grep -q BAD "$W/out-$k.txt"; then echo "FAIL $k"; rc=1; else echo "PASS $k"; fi
}

clang $CF -fno-pic -c "$D/tests/linux/hello.c" -o "$W/hello-exec.o"
"$LLD" -static -o "$W/hello-exec" "$W/hello-exec.o"
for t in hello thread sig; do
    clang $CF -fPIE -c "$D/tests/linux/$t.c" -o "$W/$t-pie.o"
    "$LLD" -static -pie --no-dynamic-linker -o "$W/$t-pie" "$W/$t-pie.o"
done
for k in hello-exec hello-pie thread-pie sig-pie; do
    "$PY" -I -B "$D/tools/elf2mac.py" identify "$W/$k"; echo
    "$PY" -I -B "$D/tools/elf2mac.py" build "$W/$k" "$W/mac-$k" --name "$k"
    if [ "$k" = sig-pie ]; then run "$k" "$W/mac-$k/$k"; else run "$k" "$W/mac-$k/$k" first-arg; fi   # sig: an argument = its negative control
done

# negative control for the signal test: the same fault, from a load whose value is never read, with no handler must end the program by SIGSEGV (139)
set +e; "$W/mac-sig-pie/sig-pie" no-handler > "$W/out-sig-neg.txt" 2>&1; st=$?; set -e
if [ "$st" = 139 ] && ! grep -q BAD "$W/out-sig-neg.txt"; then echo "PASS negative control (a fault with no handler kills: exit 139)"
else cat "$W/out-sig-neg.txt"; echo "FAIL negative control (exit $st)"; rc=1; fi

# the build-time linker: the libraries sit in a package folder, as an unpacked .deb would hold them
P="$W/dyn/pkg"; S="$D/tests/linux/dyn"; mkdir -p "$P/usr/lib" "$P/usr/bin"
clang $CF -fPIC -c "$S/libb.c" -o "$W/dyn/libb.o"
"$LLD" -shared -soname libb.so --version-script "$S/libb.map" -o "$P/usr/lib/libb.so" "$W/dyn/libb.o"
clang $CF -fPIC -c "$S/liba.c" -o "$W/dyn/liba.o"
"$LLD" -shared -soname liba.so -o "$P/usr/lib/liba.so" "$W/dyn/liba.o" -L"$P/usr/lib" -lb
clang $CF -fPIE -c "$S/main.c" -o "$W/dyn/main.o"
# __tls_get_addr is ld.so's; the Linux layer answers it, so the program is linked as if ld.so were there
"$LLD" -pie --allow-shlib-undefined --dynamic-linker /lib64/ld-linux-x86-64.so.2 -o "$P/usr/bin/dyntest" "$W/dyn/main.o" -L"$P/usr/lib" -la -lb
"$PY" -I -B "$D/tools/elf2mac.py" identify "$P/usr/bin/dyntest"; echo
"$PY" -I -B "$D/tools/elf2mac.py" build "$P/usr/bin/dyntest" "$W/mac-dyn" --name dyntest --root "$P"
run dyn "$W/mac-dyn/dyntest"
# negative control: without libb.so in the package the link must stop and name it
mkdir -p "$W/dyn/nolib/usr/lib" "$W/dyn/nolib/usr/bin"; cp "$P/usr/lib/liba.so" "$W/dyn/nolib/usr/lib/"; cp "$P/usr/bin/dyntest" "$W/dyn/nolib/usr/bin/"
set +e; "$PY" -I -B "$D/tools/elf2mac.py" build "$W/dyn/nolib/usr/bin/dyntest" "$W/mac-nolib" --root "$W/dyn/nolib" > "$W/out-nolib.txt" 2>&1; st=$?; set -e
if [ "$st" != 0 ] && grep -q "libb.so (for liba.so)" "$W/out-nolib.txt"; then echo "PASS negative control (a missing library is named: $(tail -1 "$W/out-nolib.txt"))"
else cat "$W/out-nolib.txt"; echo "FAIL negative control (missing library, exit $st)"; rc=1; fi

# negative control: a check that cannot fail proves nothing - the same comparison on a changed line must fail
printf 'hello\nBAD\ndone\n' > "$W/out-neg.txt"; grep -q BAD "$W/out-neg.txt" && echo "PASS negative control (a BAD line is caught)" || { echo "FAIL negative control"; rc=1; }
exit $rc
