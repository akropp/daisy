#!/bin/bash
# tests/mac64/run.sh: 64-bit Intel Mac programs rewritten for Apple silicon (docs/MAC64.md), end to end.
#
#   tests/mac64/run.sh [work dir]          on an Apple silicon Mac (the M4); needs Xcode's clang and Python's capstone
#
# Each test program is built twice from the same source: for x86_64 (the "Intel Mac program") and for arm64 natively
# (the oracle). The x86_64 build is rewritten by tools/build_m64.py, and the rewritten program must print exactly what
# the native one prints, and exit with the same status. NSLog's lines go to stderr with a timestamp and a pid, so only
# stdout is compared (o1 still calls NSLog: its format must not crash it).
#   abi    the conversion unit test (no lifter): runtime/m64's SysV <-> Apple arm64 rules on hand-written blocks
#   c1     C: printf family (integers, doubles past eight, strings), qsort's callback, libm, malloc, threads with
#          __thread variables, setjmp/longjmp across frames, vsnprintf's va_list, signal/raise, a timer signal
#          arriving in a busy loop (batch 2), atexit, files, stat
#   c1-13  the same built for macOS 13 (chained fixups instead of dyld opcodes)
#   o1     Objective-C: classes of the program's own (ivars, properties, class methods, super, a protocol), a
#          struct-returning method, a category on NSString, blocks given to Foundation, formats, nil-terminated lists
#   app1   Cocoa: a window, the program's own NSView subclass (drawRect: takes an NSRect), a delegate, a timer that
#          quits (needs a logged-in session; skipped without a window server)
#   o2     exceptions (batch 2): thrown by Foundation or by the program, caught by class and superclass, @finally,
#          rethrow, and through a block Foundation runs
#   l1     batch 3: a library of the program's own (@rpath) and a plug-in bundle (dlopen/dlsym, NSBundle), a class
#          subclassed across images, the library's __thread variable, an exception thrown in the library
# Prints PASS / FAIL / KNOWN-GAP / SKIP per test; the exit status is the number of failures.
set -u
H=$(cd "$(dirname "$0")/../.." && pwd); T="$H/tests/mac64"
W=${1:-$(mktemp -d "${TMPDIR:-/private/var/tmp}/mac64.XXXXXX")}; mkdir -p "$W"
[ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] || { echo "SKIP: not an Apple silicon Mac"; exit 0; }
python3 -c 'import capstone' 2>/dev/null || { echo "FAIL: Python's capstone module is missing (pip3 install capstone)"; exit 1; }
SDK=$(xcrun --sdk macosx --show-sdk-path)
FAILS=0
bounded() { /usr/bin/perl -e 'alarm shift; exec @ARGV' "$@"; }   # bounded <seconds> <command...>
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }

# the unit test first: it needs no lifter and no capstone run
if clang++ -x objective-c++ -arch arm64 -O1 -w -I "$H/runtime/m64" -I "$H/runtime/arm64" -c "$H/runtime/m64/m64exc.mm" -o "$W/m64exc.o" > "$W/abi_test.build.log" 2>&1 \
   && clang -arch arm64 -O1 -w -fexceptions -fobjc-exceptions -I "$H/runtime/m64" -I "$H/runtime/arm64" "$T/abi_test.m" "$H/runtime/m64/m64glue.c" "$H/runtime/m64/m64abi.c" \
        "$W/m64exc.o" -framework Foundation -lffi -lobjc -lc++ -o "$W/abi_test" >> "$W/abi_test.build.log" 2>&1 && bounded 60 "$W/abi_test" > "$W/abi_test.out" 2>&1; then
    pass "abi: $(tail -1 "$W/abi_test.out")"
else fail "abi: $(grep -m3 -E 'FAIL|error|fault' "$W/abi_test.out" "$W/abi_test.build.log" | tr '\n' ' ')"; fi

gui=1; /bin/launchctl managername 2>/dev/null | grep -q Aqua || gui=0
one() {   # one <name> <source> <min macOS> <frameworks> [known-gap reason]
    local n=$1 src=$2 min=$3 fw=$4 gap=${5:-} lang=() d="$W/$1"
    mkdir -p "$d"
    case "$src" in *.m) lang=(-fobjc-arc);; esac
    clang -arch x86_64 -O1 -isysroot "$SDK" -mmacosx-version-min="$min" ${lang[@]+"${lang[@]}"} $fw -o "$d/x86" "$T/$src" > "$d/build.log" 2>&1 \
        || { fail "$n: the x86_64 test program did not build ($(head -2 "$d/build.log" | tr '\n' ' '))"; return; }
    clang -arch arm64 -O1 -isysroot "$SDK" ${lang[@]+"${lang[@]}"} $fw -o "$d/native" "$T/$src" >> "$d/build.log" 2>&1 \
        || { fail "$n: the arm64 oracle did not build"; return; }
    if ! python3 -B "$H/tools/build_m64.py" "$d/x86" "$d/out" > "$d/m64.log" 2>&1; then
        fail "$n: build_m64 failed: $(tail -3 "$d/m64.log" | tr '\n' ' ' | cut -c1-300)"; return; fi
    (cd "$d" && TMPDIR="$d/" bounded 60 ./native > native.out 2> native.err); local nrc=$?
    (cd "$d" && TMPDIR="$d/" bounded 60 ./out/program > m64.out 2> m64.err); local mrc=$?
    if [ "$nrc" = "$mrc" ] && cmp -s "$d/native.out" "$d/m64.out"; then
        [ -n "$gap" ] && { pass "$n (the known gap is closed: $gap)"; return; }
        pass "$n: $(wc -l < "$d/m64.out" | tr -d ' ') lines identical, exit $mrc"
    elif [ -n "$gap" ]; then
        echo "KNOWN-GAP $n: $gap (exit $mrc vs $nrc; $(grep -m1 -E 'm64:|terminat|exception' "$d/m64.err" | cut -c1-160))"
    else
        fail "$n: exit $mrc (native $nrc); first difference: $(diff "$d/native.out" "$d/m64.out" | head -4 | tr '\n' ' ' | cut -c1-300); stderr: $(grep -m2 'm64:' "$d/m64.err" | tr '\n' ' ' | cut -c1-300)"
    fi
}
one c1 c1.c 11.0 ""
one c1-13 c1.c 13.0 ""
one o1 o1.m 11.0 "-framework Foundation"
if [ "$gui" = 1 ]; then one app1 app1.m 11.0 "-framework Cocoa"; else echo "SKIP app1: no window server in this session (run it from a logged-in user's Terminal)"; fi
one o2 o2.m 11.0 "-framework Foundation"
# l1: the program's own library and a plug-in bundle (batch 3): built into a folder each (x86/, native/), the
# rewritten program beside copies of them (as an app keeps them), the plug-in named with --with
l1() {
    local d="$W/l1" a ok=1; mkdir -p "$d"
    for a in x86_64 arm64; do
        local o="$d/$a"; mkdir -p "$o/lib" "$o/Plug.bundle/Contents/MacOS"
        clang -arch $a -O1 -isysroot "$SDK" -mmacosx-version-min=11.0 -fobjc-arc -framework Foundation -dynamiclib -install_name @rpath/libl1.dylib \
              -o "$o/lib/libl1.dylib" "$T/l1lib.m" >> "$d/build.log" 2>&1 || ok=0
        clang -arch $a -O1 -isysroot "$SDK" -mmacosx-version-min=11.0 -fobjc-arc -framework Foundation -Wl,-rpath,@executable_path/lib \
              -o "$o/prog" "$T/l1.m" "$o/lib/libl1.dylib" >> "$d/build.log" 2>&1 || ok=0
        clang -arch $a -O1 -isysroot "$SDK" -mmacosx-version-min=11.0 -fobjc-arc -framework Foundation -bundle -Wl,-rpath,@loader_path/../../../lib \
              -o "$o/Plug.bundle/Contents/MacOS/Plug" "$T/l1plug.m" "$o/lib/libl1.dylib" >> "$d/build.log" 2>&1 || ok=0
        printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>CFBundleExecutable</key><string>Plug</string><key>CFBundleIdentifier</key><string>test.l1.plug</string><key>NSPrincipalClass</key><string>L1Plug</string></dict></plist>\n' \
            > "$o/Plug.bundle/Contents/Info.plist"
    done
    [ $ok = 1 ] || { fail "l1: the test programs did not build ($(grep -m2 error "$d/build.log" | tr '\n' ' '))"; return; }
    if ! python3 -B "$H/tools/build_m64.py" "$d/x86_64/prog" "$d/out" --with "$d/x86_64/Plug.bundle/Contents/MacOS/Plug" > "$d/m64.log" 2>&1; then
        fail "l1: build_m64 failed: $(tail -3 "$d/m64.log" | tr '\n' ' ' | cut -c1-300)"; return; fi
    cp -R "$d/x86_64/lib" "$d/x86_64/Plug.bundle" "$d/out/"
    (cd "$d" && bounded 60 ./arm64/prog > native.out 2> native.err); local nrc=$?
    (cd "$d" && bounded 60 ./out/program > m64.out 2> m64.err); local mrc=$?
    if [ "$nrc" = "$mrc" ] && cmp -s "$d/native.out" "$d/m64.out"; then pass "l1: $(wc -l < "$d/m64.out" | tr -d ' ') lines identical, exit $mrc, $(grep -c 'instructions from' "$d/m64.log") images"
    else fail "l1: exit $mrc (native $nrc); first difference: $(diff "$d/native.out" "$d/m64.out" | head -4 | tr '\n' ' ' | cut -c1-300); stderr: $(grep -m2 'm64:' "$d/m64.err" | tr '\n' ' ' | cut -c1-300)"; fi
}
l1
echo "mac64: $FAILS failed (work: $W)"
exit "$FAILS"
