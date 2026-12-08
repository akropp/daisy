#!/bin/bash
# unity_aot.sh: the Mac Mono runtime (JIT compiled out) and the ahead-of-time images of one Unity Mono game.
#
#   unity_aot.sh <game folder> <cache dir> <out dir> [--arch x86_64|arm64|universal] [--branch NAME] [--jobs N] [--dry-run]
#
# What it does, in order (docs/UNITY.md has the reasons):
#   1. tools/unity.py detect: Unity version, Mono flavour, bits, route. Anything but route "aot" stops here.
#   2. Unity-Technologies/mono (MIT) at the branch matching the game's Unity version, cloned once into the cache.
#   3. Two builds of that source per target arch, both with the same garbage collector (an AOT image records the GC
#      it was compiled for and the runtime refuses an image made for another):
#        compiler - an ordinary Mono with its JIT, run on THIS machine at build time only, used as `mono --aot=full`.
#                   For a target arch that is not this machine's, it is a cross compiler (--target, offsets header).
#        runtime  - the dylib the app ships: --enable-minimal=jit,interpreter. No code generator and no interpreter:
#                   every method the game runs is machine code compiled here, before the app ships.
#   4. `mono --aot=full` over every assembly in X_Data/Managed (corlib first), assembled and linked per arch with
#      clang, then one universal X.dll.dylib per assembly beside its X.dll (where the runtime looks for it).
#   5. A manifest: branch, commit, flags, and the sha256 of every file produced; a summary of methods that did not
#      compile (each is a method the game cannot run; the list is the work list, never ignored).
#
# Run on the build machine, never on a Mac short of memory: a Mono build takes ~2 GB per job and ~6 GB of disk.
# --dry-run prints every command without running it (no network, no build); detection still runs.
set -euo pipefail
H=$(cd "$(dirname "$0")/.." && pwd)
REPO=${UNITY_MONO_REPO:-https://github.com/Unity-Technologies/mono.git}
usage() { sed -n '4p' "$0" | sed 's/^# *//'; exit 2; }
[ $# -ge 3 ] || usage
GAME=$1 CACHE=$2 OUT=$3; shift 3
ARCH=universal BRANCH= JOBS= DRY=0
while [ $# -gt 0 ]; do
    case $1 in
        --arch) ARCH=$2; shift 2 ;;
        --branch) BRANCH=$2; shift 2 ;;
        --jobs) JOBS=$2; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        *) usage ;;
    esac
done
case $ARCH in x86_64) ARCHES="x86_64" ;; arm64) ARCHES="arm64" ;; universal) ARCHES="x86_64 arm64" ;; *) echo "unity_aot: --arch $ARCH: x86_64, arm64 or universal" >&2; exit 2 ;; esac
HOSTARCH=x86_64; [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] && HOSTARCH=arm64   # the CPU, not uname -m: a Mac whose model
# was changed (an older Mac on a newer macOS) answers uname -m with its model name, and the build took itself for a cross build
HOSTARCH=${UNITY_HOSTARCH:-$HOSTARCH}   # settable only to show another machine's plan with --dry-run
# one job per 2 GB of memory, no more than the cores: a Mono compile unit peaks near 1.5 GB with clang -O2
if [ -z "$JOBS" ]; then
    MEM=$(sysctl -n hw.memsize 2>/dev/null || echo 8589934592); CPU=$(sysctl -n hw.ncpu 2>/dev/null || echo 4)
    JOBS=$(( MEM / 2147483648 )); [ "$JOBS" -gt "$CPU" ] && JOBS=$CPU; [ "$JOBS" -lt 1 ] && JOBS=1
fi
SDK=$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)
MINOS=${UNITY_MINOS:-11.0}   # the first macOS with arm64; the same floor for both halves keeps one deployment target

run() {   # every command that changes something goes through here, so --dry-run shows the whole build
    if [ "$DRY" = 1 ]; then { printf '+'; printf ' %q' "$@"; printf '\n'; } >&2; else "$@"; fi
}
runlog() {   # runlog <log> <command...>: the command's output goes to the log, and --dry-run still shows the command
    local log=$1; shift
    if [ "$DRY" = 1 ]; then { printf '+'; printf ' %q' "$@"; printf ' > %q\n' "$log"; } >&2; else "$@" > "$log" 2>&1; fi
}
say() { echo "unity_aot: $*"; }
die() { echo "unity_aot: $*" >&2; exit 1; }

# ---- 1. detection ------------------------------------------------------------------------------------------------
mkdir -p "$OUT/logs"
python3 -I -B "$H/tools/unity.py" detect --json "$GAME" > "$OUT/detect.json" || true
J() { python3 -I -B -c 'import json,sys; v=json.load(open(sys.argv[1])); [v:=v.get(k) if isinstance(v,dict) else None for k in sys.argv[2].split(".")]; print(" ".join(v) if isinstance(v,list) else ("" if v is None else v))' "$OUT/detect.json" "$1"; }
ROUTE=$(J route); WHY=$(J why)
[ "$ROUTE" = aot ] || die "not compiled ahead of time: route '$ROUTE': $WHY"
VER=$(J version); MANAGED="$GAME/$(J managed)"; CANDS=$(J branches); OKARCH=$(J arches)
for a in $ARCHES; do
    case " $OKARCH " in *" $a "*) ;; *) die "Unity $VER has no $a route yet: $WHY" ;; esac
done
[ -d "$MANAGED" ] || die "no Managed folder at $MANAGED"
say "Unity $VER, Mono (MonoBleedingEdge), $(ls "$MANAGED"/*.dll | wc -l | tr -d ' ') assemblies, arches: $ARCHES"

# ---- 2. the fork, at the matching branch ---------------------------------------------------------------------------
if [ -z "$BRANCH" ]; then
    for b in $CANDS; do
        if [ "$DRY" = 1 ]; then BRANCH=$b; say "dry run: would check '$b' with git ls-remote"; break; fi
        if git ls-remote --exit-code --heads "$REPO" "$b" >/dev/null 2>&1; then BRANCH=$b; break; fi
    done
    [ -n "$BRANCH" ] || die "none of the branches [$CANDS] exists in $REPO; pass --branch (git ls-remote --heads $REPO 'unity-*' lists them)"
fi
[ "$BRANCH" = unity-master ] && say "WARNING: no branch for Unity $VER; unity-master's class library and corlib may not match the game's own mscorlib.dll"
SRC="$CACHE/src/$BRANCH"
# Some of the fork's nested submodules still name git://github.com, which GitHub stopped serving: every git call
# here reads them as https. A clone whose submodules stopped part way is finished rather than started again.
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://github.com/.insteadOf GIT_CONFIG_VALUE_0=git://github.com/
if [ ! -d "$SRC/.git" ]; then
    run mkdir -p "$CACHE/src"
    run git clone --depth 1 --branch "$BRANCH" --recurse-submodules --shallow-submodules "$REPO" "$SRC"
fi
# A branch DAISY ships configure output for (tools/unity_autogen/<branch>.tgz) is built at the commit that output came
# from: a newer branch head could need a different configure
PIN="$H/tools/unity_autogen/$BRANCH.commit"; AUTOGEN="$H/tools/unity_autogen/$BRANCH.tgz"
if [ "$DRY" != 1 ] && [ -f "$PIN" ] && [ "$(git -C "$SRC" rev-parse HEAD)" != "$(cat "$PIN")" ]; then
    run git -C "$SRC" fetch --depth 1 origin "$(cat "$PIN")" && run git -C "$SRC" checkout -q "$(cat "$PIN")"
fi
[ "$DRY" = 1 ] || run git -C "$SRC" submodule update --init --recursive --depth 1
COMMIT=$( [ "$DRY" = 1 ] && echo dry-run || git -C "$SRC" rev-parse HEAD )
say "fork $BRANCH at $COMMIT"
# DAISY's changes to the runtime (the Windows-path hook on its file layer, docs/UNITY.md 5) are patch files applied
# to the clean clone; each is checked before it is applied, and a clone with half a patch is never built
# tools/unity_patches holds the ones every build needs (newer macOS SDKs); UNITY_MONO_PATCHES names another folder
PATCHES="${UNITY_MONO_PATCHES:-$H/tools/unity_patches}"
# (|| true: an empty or missing folder is an empty set, not a silent stop under set -e and pipefail)
PSUM=$( { cat "$PATCHES"/*.patch 2>/dev/null || true; } | shasum -a 256 | cut -c1-16)
# every patch applied to the clone is kept beside it (.daisy-applied/); when the set changes (a patch edited or
# removed), those copies come off again newest first, so an old version of a patch never stays in the build and a
# changed one is not refused for clashing with its old self. Only DAISY's own patches are taken off.
AP="$SRC/.daisy-applied"
if [ "$DRY" != 1 ] && [ -d "$AP" ] && [ "$(cat "$AP/set" 2>/dev/null)" != "$PSUM" ]; then
    say "the patch set changed: the patches applied before come off first"
    # newest first, from a glob (not ls): the cache folder may hold a space
    old=("$AP"/*.patch)
    for ((i = ${#old[@]} - 1; i >= 0; i--)); do
        p=${old[$i]}; [ -e "$p" ] || continue
        run git -C "$SRC" apply -R "$p" || die "could not take $(basename "$p") off the clone: delete $SRC to start clean"
    done
    run rm -rf "$AP"
fi
# a clone that already carries exactly this set is left as it is: a later patch may change text an earlier one added
# (08 edits 06's function), so the earlier one then neither applies nor reverses on its own and must not be checked alone
if [ -d "$PATCHES" ] && { [ "$DRY" = 1 ] || [ "$(cat "$AP/set" 2>/dev/null)" != "$PSUM" ]; }; then
    [ "$DRY" = 1 ] || mkdir -p "$AP"
    for p in "$PATCHES"/*.patch; do
        [ -e "$p" ] || continue
        if [ "$DRY" = 1 ] || ! git -C "$SRC" apply --reverse --check "$p" 2>/dev/null; then
            { run git -C "$SRC" apply --check "$p" && run git -C "$SRC" apply "$p"; } || [ "$DRY" = 1 ] \
                || die "$(basename "$p") does not apply to the clone (an older version of it may be in: delete $SRC to start clean)"
        fi
        [ "$DRY" = 1 ] || cp "$p" "$AP/"
    done
    [ "$DRY" = 1 ] || printf '%s\n' "$PSUM" > "$AP/set"
fi

# the garbage collector: Unity's runtime is Boehm (bdwgc); the configure option for it changed name over the years
gcflags() {
    if [ -n "${UNITY_MONO_GC_FLAGS:-}" ]; then echo "$UNITY_MONO_GC_FLAGS"; return; fi
    local h; h=$( [ "$DRY" = 1 ] && [ ! -x "$SRC/configure" ] && echo "--with-libgc" || "$SRC/configure" --help 2>/dev/null )
    if grep -q -- '--with-bdwgc' <<<"$h"; then echo "--with-bdwgc=yes --with-sgen=no"
    elif grep -q -- '--with-libgc' <<<"$h"; then echo "--with-libgc=included --with-sgen=no"
    else die "configure names no Boehm option; set UNITY_MONO_GC_FLAGS"; fi
}
# the runtime's code generator and its interpreter, both compiled out: nothing runs that was not compiled to machine
# code before the app shipped. With both gone the fork also leaves out its IL generator; the two places that still
# called it (Boehm's write-barrier wrapper, the arm64 struct check) are patch 07.
noexec_flags() { echo "--enable-minimal=com,shared_perfcounters,jit,interpreter"; }
triple() { [ "$1" = arm64 ] && echo aarch64-apple-darwin || echo x86_64-apple-darwin; }
# no class libraries (the game brings its own, matched to this runtime by branch), no BoringSSL (Unity's TLS is the
# engine's unitytls), no DTrace probes
# the options Unity's own build passes on every platform and on macOS (external/buildscripts/build.pl): the engine
# registers its threads itself, loads no assemblies' native parts behind the runtime's back, and is built with UNITY
# defined (the mono_unity_* embedding API it calls); COM and shared perf counters are left out as Unity leaves them
COMMON="--disable-nls --disable-mcs-build --disable-btls --disable-dtrace --enable-no-threads-discovery=yes \
 --enable-ignore-dynamic-loading=yes --enable-dont-register-main-static-data=yes --enable-thread-local-alloc=no \
 --enable-unity-define=yes --disable-parallel-mark --enable-verify-defines"

# configure and the Makefile.in files are generated (autogen.sh needs autoconf, automake and libtool, which a Mac does
# not have): the output DAISY ships for this branch's pinned commit is used when it exists, autogen.sh otherwise
if [ ! -x "$SRC/configure" ]; then
    if [ -f "$AUTOGEN" ] && [ -f "$PIN" ] && { [ "$DRY" = 1 ] || [ "$(git -C "$SRC" rev-parse HEAD)" = "$(cat "$PIN")" ]; }; then
        run tar -xzf "$AUTOGEN" -C "$SRC" || die "the shipped configure output did not unpack"
    elif command -v autoreconf >/dev/null && command -v libtoolize >/dev/null; then
        ( cd "$SRC" 2>/dev/null || [ "$DRY" = 1 ]; run env NOCONFIGURE=1 ./autogen.sh ) || die "autogen failed"
    else
        die "no configure output is shipped for $BRANCH and autoconf/automake/libtool are not installed"
    fi
fi

build() {   # build <kind compiler|runtime> <arch> <prefix>
    local kind=$1 a=$2 pre=$3 b="$CACHE/build/$BRANCH/$1-$2" t; t=$(triple "$a")
    local cc="clang -arch $a -isysroot $SDK -mmacosx-version-min=$MINOS" flags="$COMMON $(gcflags)"
    run mkdir -p "$b"
    local extra=
    if [ "$kind" = runtime ]; then
        flags="$flags $(noexec_flags | tr '\n' ' ')"
        [ "$a" != "$HOSTARCH" ] && flags="$flags --host=$t"
    elif [ "$a" != "$HOSTARCH" ]; then
        # a cross compiler runs here and writes $a code; Mono needs the target's structure offsets, read from the
        # target runtime's build tree by the fork's offsets tool (libclang)
        local off="$CACHE/build/$BRANCH/offsets-$t.h"
        if [ ! -f "$off" ]; then
            [ -f "$SRC/mono/tools/offsets-tool/offsets-tool.py" ] || [ "$DRY" = 1 ] || die "the fork has no mono/tools/offsets-tool: build the $a compiler on a $a Mac instead"
            local lc; lc=$(find "$(xcode-select -p)" -name libclang.dylib 2>/dev/null | head -1); [ -n "$lc" ] || [ "$DRY" = 1 ] || die "no libclang.dylib for the offsets tool"
            run python3 "$SRC/mono/tools/offsets-tool/offsets-tool.py" --targetdir="$CACHE/build/$BRANCH/runtime-$a" --abi="$t" \
                --monodir="$SRC" --outfile="$off" --libclang="$lc" --sysroot="$SDK"
        fi
        flags="$flags --target=$t --with-cross-offsets=$off"
        cc="clang -arch $HOSTARCH -isysroot $SDK"
    fi
    # the fork is older than clang 16, which made two of its warnings errors: a pointer stored into an integer register
    # field (exceptions-arm64.c) and a GC callback declared with its own argument type (boehm-gc.c); both are as meant
    # the cache holds for one set of patches and options: a build made before a patch or an option changed is made
    # again (make recompiles only what changed)
    local key; key="$PSUM $(printf '%s' "$flags $extra" | shasum -a 256 | cut -c1-16)"
    [ -f "$pre/.done" ] && [ "$(cat "$pre/.done")" = "$key" ] && { say "$kind $a: cached at $pre"; return; }
    OLDC="-Wno-error=int-conversion -Wno-error=incompatible-function-pointer-types"
    say "$kind $a: configure $flags"
    ( cd "$b" 2>/dev/null || [ "$DRY" = 1 ]
      runlog "$OUT/logs/configure-$kind-$a.log" env CC="$cc" CXX="${cc/clang/clang++}" CFLAGS="-O2 -g $OLDC" "$SRC/configure" --prefix="$pre" $flags &&
      # Mono's own unit tests link against SGen, which this build leaves out: skipped in every sub-make
      runlog "$OUT/logs/make-$kind-$a.log" make -j"$JOBS" native_unit_test_dirs= managed_unit_test_dirs= $extra &&
      runlog "$OUT/logs/install-$kind-$a.log" make install native_unit_test_dirs= managed_unit_test_dirs= $extra ) || die "$kind $a failed: see $OUT/logs/*-$kind-$a.log"
    [ "$DRY" = 1 ] || printf '%s\n' "$key" > "$pre/.done"
}

# a check that cannot pass on a JIT-free runtime that still carries a code generator: the dylib must not export the
# JIT's entry points (mono_compile_method compiles IL to machine code when called; DISABLE_JIT builds keep only a stub
# that refuses). Read from the symbol table, reported, and the build stops if the code generator is there.
check_nojit() {
    local lib=$1
    [ "$DRY" = 1 ] && { say "dry run: would check $lib for the JIT's code generator (mono_arch_output_basic_block)"; return; }
    # nm's list is read whole first: under pipefail, grep -q stopping at the first match kills nm with SIGPIPE and the
    # pipe reads as failed whatever grep found (the JIT check then passed and the loader check failed, both wrongly)
    local syms; syms=$(nm -a "$lib" 2>/dev/null)
    if grep -q 'mono_arch_output_basic_block\|_mono_arch_emit_prolog' <<<"$syms"; then
        die "$lib still holds the JIT's code generator (mono_arch_output_basic_block): the runtime was not built with --enable-minimal=jit"
    fi
    if grep -q 'mono_interp_transform_method\|_mono_interp_exec_method\|mono_interp_init' <<<"$syms"; then
        die "$lib still holds the interpreter (mono_interp_*): the runtime was not built with --enable-minimal=interpreter"
    fi
    grep -q 'mono_aot_get_method' <<<"$syms" || die "$lib has no AOT loader (mono_aot_get_method): it cannot run the images"
    say "$(basename "$lib"): no code generator, no interpreter, AOT loader present"
}

findlib() { ls "$1"/lib/libmonobdwgc-2.0.dylib "$1"/lib/libmonoboehm-2.0.dylib "$1"/lib/libmono-2.0.dylib 2>/dev/null | head -1 || true; }
findmono() { for x in "$1"/bin/*mono-bdwgc "$1"/bin/*mono-boehm "$1"/bin/*mono-sgen "$1"/bin/mono; do [ -x "$x" ] && file "$x" | grep -q Mach-O && { echo "$x"; return; }; done; [ "$DRY" = 1 ] && echo "$1/bin/mono" || true; }

# ---- 3 + 4. per arch: runtime, compiler, AOT images ----------------------------------------------------------------
mkdir -p "$OUT/managed" "$OUT/runtime"
run cp -p "$MANAGED"/*.dll "$OUT/managed/"
# corlib first: every other image refers to it, and the compiler loads its image to compile the rest
ASMS=$(cd "$MANAGED" && { ls mscorlib.dll 2>/dev/null; ls *.dll | grep -vx mscorlib.dll; })
FAILED=0
for a in $ARCHES; do
    RT="$CACHE/build/$BRANCH/prefix-runtime-$a"; CP="$CACHE/build/$BRANCH/prefix-compiler-$a"
    build runtime "$a" "$RT"
    build compiler "$a" "$CP"
    LIB=$(findlib "$RT"); [ -n "$LIB" ] || [ "$DRY" = 1 ] || die "runtime $a: no libmono*-2.0.dylib in $RT/lib"
    LIB=${LIB:-$RT/lib/libmonobdwgc-2.0.dylib}
    check_nojit "$LIB"
    MONO=$(findmono "$CP"); [ -n "$MONO" ] || die "compiler $a: no mono executable in $CP/bin"
    run mkdir -p "$OUT/obj/$a"
    for x in $ASMS; do
        log="$OUT/logs/aot-$a-$x.log"
        # full: every method, wrapper and trampoline the program can reach, nothing left to a JIT or an interpreter
        # (the runtime has neither; the bridge sets MONO_AOT_MODE_FULL);
        # gsharedvt: one shared body for generic code over value types the compiler cannot see (the usual hole of
        # full AOT); the trampoline counts are sized for a large game (the defaults run out in UnityEngine)
        if ! runlog "$log" env MONO_PATH="$MANAGED" "$MONO" -O=gsharedvt \
              --aot=full,asmonly,print-skipped,outfile="$OUT/obj/$a/$x.s",nimt-trampolines=4096,ntrampolines=16384,nrgctx-trampolines=16384,ngsharedvt-trampolines=8192 \
              "$MANAGED/$x"; then
            say "AOT $a $x: FAILED (see $log)"; FAILED=$((FAILED + 1)); continue
        fi
        run clang -arch "$a" -isysroot "$SDK" -mmacosx-version-min="$MINOS" -c "$OUT/obj/$a/$x.s" -o "$OUT/obj/$a/$x.o"
        run clang -arch "$a" -isysroot "$SDK" -mmacosx-version-min="$MINOS" -dynamiclib -undefined dynamic_lookup \
            -install_name "@rpath/$x.dylib" -o "$OUT/obj/$a/$x.dylib" "$OUT/obj/$a/$x.o"
    done
    run cp -p "$LIB" "$OUT/runtime/$(basename "$LIB").$a"
    PH=$(ls "$RT"/lib/libMonoPosixHelper.dylib 2>/dev/null || true); [ -n "$PH" ] && run cp -p "$PH" "$OUT/runtime/libMonoPosixHelper.dylib.$a"
done

# one universal file per output, beside the assembly it belongs to (the runtime opens <assembly>.dylib)
for x in $ASMS; do
    parts=(); for a in $ARCHES; do [ -f "$OUT/obj/$a/$x.dylib" ] || [ "$DRY" = 1 ] && parts+=("$OUT/obj/$a/$x.dylib"); done
    [ ${#parts[@]} -gt 0 ] && run lipo -create -output "$OUT/managed/$x.dylib" "${parts[@]}"
done
for f in libmonobdwgc-2.0.dylib libmonoboehm-2.0.dylib libmono-2.0.dylib libMonoPosixHelper.dylib; do
    parts=(); for a in $ARCHES; do [ -f "$OUT/runtime/$f.$a" ] && parts+=("$OUT/runtime/$f.$a"); done
    [ ${#parts[@]} -gt 0 ] || continue
    run lipo -create -output "$OUT/runtime/$f" "${parts[@]}"
    run install_name_tool -id "@rpath/$f" "$OUT/runtime/$f"
done

# ---- 5. manifest and the work list ----------------------------------------------------------------------------------
if [ "$DRY" = 0 ]; then
    {
        echo "unity $VER"; echo "fork $REPO $BRANCH $COMMIT"; echo "arches $ARCHES"; echo "gc $(gcflags)"; echo "noexec $(noexec_flags | tr '\n' ' ')"
        ( cd "$OUT" && find runtime managed -type f -name '*.dylib' -print0 | sort -z | xargs -0 shasum -a 256 )
    } > "$OUT/manifest.txt"
    # mono prints one "Compiled: N/M ... Failed: K" style line per image and, with print-skipped, each method left out
    grep -h -E 'Compiled:|Skip|FAILED|Failed' "$OUT"/logs/aot-*.log > "$OUT/skipped.txt" 2>/dev/null || true
    say "images: $(ls "$OUT"/managed/*.dll.dylib 2>/dev/null | wc -l | tr -d ' ') of $(echo $ASMS | wc -w | tr -d ' ') assemblies; assemblies that failed: $FAILED"
    say "methods not compiled ahead of time: $(grep -c -i 'skip' "$OUT/skipped.txt" || true) (list: $OUT/skipped.txt)"
fi
[ "$FAILED" = 0 ] || die "$FAILED assemblies did not compile; the game cannot run without every image"
say "done: $OUT/runtime (the Mac runtime), $OUT/managed (assemblies + their images)"
