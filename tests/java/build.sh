#!/bin/sh
# build.sh [out dir]: the Swing test jar compiled with a JDK, converted by java2mac.py (Liberica NIK Full, fetched once
# with --fetch), and run once. Wants a JDK 21 (javac, jar) on PATH or JAVA_HOME, and a Mac with room to build
# (native-image takes several GB of memory). Prints the program's SWING line; exit 0 = window shown, button pressed,
# red square drawn.
set -e
H=$(cd "$(dirname "$0")/../.." && pwd); O="${1:-$H/.scratch/java-swing}"
J="${JAVA_HOME:+$JAVA_HOME/bin/}"
rm -rf "$O"; mkdir -p "$O/src" "$O/cls" "$O/prog"
cp "$H/tests/java/Hello.java" "$O/src/"
"${J}javac" -d "$O/cls" "$O/src/Hello.java"
printf 'Main-Class: Hello\n' > "$O/manifest.txt"
"${J}jar" cfm "$O/prog/hello.jar" "$O/manifest.txt" -C "$O/cls" .
python3 -I -B "$H/tools/java2mac.py" "$O/prog" "$O/prog/hello.jar" "$O/out" --name hello --fetch
ls -l "$O/out"
# the program is run with a bound: its own watchdog ends it at 30 s; this kills it at 60 s if even that never fires
"$O/out/hello" & p=$!
( sleep 60; kill "$p" 2>/dev/null && echo "build.sh: killed after 60 s (hung)" ) & w=$!
rc=0; wait "$p" || rc=$?; kill "$w" 2>/dev/null || true
echo "build.sh: hello exited $rc"; exit "$rc"
