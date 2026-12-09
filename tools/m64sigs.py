#!/usr/bin/env python3
"""m64sigs.py: the C prototypes of the functions a 64-bit Intel Mac program imports, read from the Mac SDK, written as
Objective-C type encodings for the m64 runtime (runtime/m64/m64abi.c, docs/MAC64.md).

  m64sigs.py <out.m> <headers...> -- <names...>        writes out.m (the table) and prints how many were found

The SDK's own headers say each function's type; clang reads them once for every name (`__auto_type v = &name;` and
an AST dump of those variables gives each one's type), and the table is written as `@encode(T)` per argument, which the
same clang turns into the encodings while it compiles the table for arm64. Struct layouts are the same in both 64-bit
Mac ABIs, so the encodings hold for the program's side too. A name the headers do not declare (a private function, a
C++ symbol) has no entry: the runtime calls it untyped, which is exact for integer, pointer and floating-point
arguments.

A variadic function's format argument is named: a C string before the "..." of a printf-like function (1), of a
scanf-like one (3), an NSString or CFString (2); a va_list after one (4, 5; 6 after a scanf format)."""
import sys; sys.dont_write_bytecode = True
import json, os, re, subprocess, tempfile

SDK = None
def sdk():
    global SDK
    if not SDK: SDK = subprocess.run(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], capture_output=True, text=True).stdout.strip()
    return SDK

C_HEADERS = ['stdio.h', 'stdlib.h', 'string.h', 'strings.h', 'math.h', 'pthread.h', 'unistd.h', 'fcntl.h', 'sys/stat.h',
             'signal.h', 'setjmp.h', 'time.h', 'sys/time.h', 'dirent.h', 'dlfcn.h', 'errno.h', 'locale.h', 'wchar.h',
             'wctype.h', 'ctype.h', 'sys/mman.h', 'sys/socket.h', 'netdb.h', 'arpa/inet.h', 'sys/types.h', 'stdarg.h',
             'sys/sysctl.h', 'sys/ioctl.h', 'sys/wait.h', 'sys/resource.h', 'sys/select.h', 'poll.h', 'termios.h',
             'pwd.h', 'grp.h', 'glob.h', 'fnmatch.h', 'iconv.h', 'libgen.h', 'syslog.h', 'err.h', 'spawn.h',
             'mach/mach.h', 'mach/mach_time.h', 'mach-o/dyld.h', 'libkern/OSAtomic.h', 'os/lock.h', 'copyfile.h',
             'malloc/malloc.h', 'xlocale.h', 'semaphore.h', 'sched.h', 'utime.h', 'dispatch/dispatch.h',
             'objc/runtime.h', 'objc/message.h', 'Block.h', 'zlib.h']


# frameworks whose umbrella header is not <F/F.h>
UMBRELLA = {'IOKit': 'IOKit/IOKitLib.h', 'Kernel': None, 'System': None, 'vecLib': 'Accelerate/Accelerate.h'}


def header_lines(frameworks):
    """the SDK headers for the C library and each framework the program links: its umbrella header, when the SDK has
    one (IOKit's is IOKitLib.h; a framework with none, or one the SDK no longer carries, is left out: its functions are
    called untyped, which the generic adapter does for integer and pointer arguments)"""
    out = [f'#include <{h}>' for h in C_HEADERS]
    root = os.path.join(sdk(), 'System', 'Library', 'Frameworks')
    for fw in frameworks:
        h = UMBRELLA.get(fw, f'{fw}/{fw}.h')
        if h and os.path.isfile(os.path.join(root, h.split('/')[0] + '.framework', 'Headers', h.split('/', 1)[1])): out.append(f'#import <{h}>')
    return out


def parse_fnptr(t):
    """'R (*)(P1, P2, ...)' -> (R, [P1, P2], variadic); None when t is not a pointer to a function"""
    i = t.find('(*)(')
    if i < 0: return None
    j, d = i + 4, 1
    while j < len(t) and d:
        d += t[j] == '('; d -= t[j] == ')'; j += 1
    if d: return None
    # the result type is what is left with the declarator and its parameters taken out: 'int (*)(...)' -> 'int',
    # signal's 'void (*(*)(int, ...))(int)' -> 'void (*)(int)'
    params = t[i + 4:j - 1]; ret = (t[:i] + t[j:]).strip()
    ps, cur, dep = [], '', 0
    for ch in params:
        if ch == ',' and dep == 0: ps.append(cur.strip()); cur = ''; continue
        dep += ch in '(<['; dep -= ch in ')>]'; cur += ch
    if cur.strip(): ps.append(cur.strip())
    var = bool(ps) and ps[-1] == '...'
    if var: ps = ps[:-1]
    if ps == ['void']: ps = []
    return ret, ps, var


# formats the headers' spelling does not show (NSLog's argument reads as id)
NS_FORMATS = {'NSLog': (0, 2), 'NSLogv': (0, 5), 'CFStringCreateWithFormat': (2, 2), 'CFStringCreateWithFormatAndArguments': (2, 5),
              'CFStringAppendFormat': (2, 2), 'CFStringAppendFormatAndArguments': (2, 5)}


def fmt_of(name, ps, var):
    """(index of the format argument or -1, kind)"""
    if name in NS_FORMATS: return NS_FORMATS[name]
    if var and ps:
        last = ps[-1]
        if 'NSString' in last or 'CFStringRef' in last: return len(ps) - 1, 2
        if re.search(r'\bchar\s*\*', last) and not name.startswith('exec') and 'const' in last:
            return len(ps) - 1, 3 if 'scanf' in name else 1
        return -1, 0
    if len(ps) >= 2 and 'va_list' in ps[-1]:
        f = ps[-2]
        if 'NSString' in f or 'CFStringRef' in f: return len(ps) - 2, 5
        # vsscanf, vfscanf, vscanf: the program's va_list is rebuilt too (it was passed as the x86 one, which Apple's
        # code read as a pointer to its slots), with every conversion a pointer
        if re.search(r'\bchar\s*\*', f): return len(ps) - 2, 6 if 'scanf' in name else 4
    return -1, 0


def types_of(names, frameworks, clang='clang'):
    """{name: qualType} of each name the headers declare"""
    names = [n for n in sorted(set(names)) if re.fullmatch(r'[A-Za-z_]\w*', n)]
    hdr = header_lines(frameworks)
    with tempfile.TemporaryDirectory(prefix='m64sigs.') as d:
        left = list(names)
        for _ in range(6):
            src = '\n'.join(hdr + [f'__auto_type daisy_sig_{n} = &{n};' for n in left]) + '\n'
            open(f'{d}/t.m', 'w').write(src)
            r = subprocess.run([clang, '-arch', 'arm64', '-isysroot', sdk(), '-x', 'objective-c', '-fsyntax-only', '-ferror-limit=0', '-w',
                                '-Xclang', '-ast-dump=json', '-Xclang', '-ast-dump-filter', '-Xclang', 'daisy_sig_', f'{d}/t.m'],
                               capture_output=True, text=True)
            bad = set()
            for m in re.finditer(r't\.m:(\d+):\d+: error', r.stderr):
                k = int(m.group(1)) - len(hdr) - 1
                if 0 <= k < len(left): bad.add(left[k])
            if not bad and r.returncode == 0: break
            if not bad: raise SystemExit('m64sigs: the SDK headers did not compile:\n' + r.stderr[-1500:])
            left = [n for n in left if n not in bad]
        out, dec, t, i = {}, json.JSONDecoder(), r.stdout, 0
        while i < len(t):
            while i < len(t) and t[i] in ' \n\r\t': i += 1
            if i >= len(t): break
            try: o, i = dec.raw_decode(t, i)
            except ValueError: break
            n = (o.get('name') or '')[len('daisy_sig_'):]
            if n in left: out[n] = o.get('type', {}).get('qualType', '')
        return out


def generate(out_m, names, frameworks, clang='clang', literal=None):
    """writes the table; returns {name: index}. literal: {name: [encodings]} given as encoding strings already (C++
    functions of the program's libc++ with a long double, tools/cxx_kit.py), not prototypes to read from the SDK"""
    tys = types_of(names, frameworks, clang)
    rows, idx = [], {}
    for n in sorted(tys):
        f = parse_fnptr(tys[n])
        if not f: continue                 # a variable, not a function
        r, ps, var = f
        fi, fk = fmt_of(n, ps, var)
        rows.append((n, r, ps, var, fi, fk))
    for n, e in sorted((literal or {}).items()): rows.append((n, e[0], list(e[1:]), False, -1, 0))
    hdr = header_lines(frameworks)
    def cbtype(p):
        # a function-pointer argument's own prototype (qsort's comparison): its encodings run together, the callback's
        # type for a typed entry (runtime/m64/m64abi.c). Nullability qualifiers hide the declarator from parse_fnptr
        f = parse_fnptr(re.sub(r'\s*_(Nonnull|Nullable|Null_unspecified)\b', '', p))
        if not f or f[2]: return None
        return [f[0]] + f[1]
    def write(rows):
        # a SIMD vector's @encode is empty (clang has no letter for one): "x" says so, and the runtime stops a call with
        # one by name instead of reading the next encoding as this one's rest
        lines = ['/* generated by tools/m64sigs.py - do not edit */'] + hdr + ['#include "m64.h"',
                 '#define M64E(T) (sizeof(@encode(T)) > 1 ? @encode(T) : "x")']
        for k, (n, r, ps, var, fi, fk) in enumerate(rows):
            if n in (literal or {}):
                lines.append(f'static const char *const e{k}[] = {{' + ', '.join('"' + x + '"' for x in [r] + ps) + '};   /* ' + n + ' */'); continue
            lines.append(f'static const char *const e{k}[] = {{' + ', '.join(f'M64E({x})' for x in [r] + ps) + '};   /* ' + n + ' */')
            cbs = [cbtype(x) for x in ps] if n not in (literal or {}) else []
            # (@encode is an expression, not a string literal: the callback's encodings are a list the runtime joins)
            for j, cb in enumerate(cbs):
                if cb: lines.append(f'static const char *const c{k}_{j + 1}[] = {{' + ', '.join(f'M64E({x})' for x in cb) + ', 0};   /* ' + n + ' */')
            if any(cbs): lines.append(f'static const char *const *const c{k}[] = {{0, ' + ', '.join(f'c{k}_{j + 1}' if c else '0' for j, c in enumerate(cbs)) + '};   /* ' + n + ' */')
        lines.append('const m64_sig m64_sigs[] = {')
        for k, (n, r, ps, var, fi, fk) in enumerate(rows):
            has = n not in (literal or {}) and any(cbtype(x) for x in ps)
            lines.append(f'    {{"{n}", e{k}, {len(ps) + 1}, {int(var)}, {fi}, {fk}, {f"c{k}" if has else "0"}}},')
        lines.append('    {0, 0, 0, 0, -1, 0, 0}};')
        lines.append(f'const unsigned m64_nsigs = {len(rows)};')
        open(out_m, 'w').write('\n'.join(lines) + '\n')
    # a type that cannot be written back (an unnamed structure) drops its row
    for _ in range(4):
        write(rows)
        r = subprocess.run([clang, '-arch', 'arm64', '-isysroot', sdk(), '-fsyntax-only', '-w', '-ferror-limit=0', '-I', os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'runtime', 'm64'),
                            '-I', os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'runtime', 'arm64'), out_m], capture_output=True, text=True)
        if r.returncode == 0: break
        lines = open(out_m).read().split('\n')
        drop = set()
        for m in re.finditer(re.escape(os.path.basename(out_m)) + r':(\d+):\d+: error', r.stderr):
            ln = lines[int(m.group(1)) - 1]
            mm = re.search(r'/\* (\w+) \*/', ln)
            if mm: drop.add(mm.group(1))
        if not drop: raise SystemExit('m64sigs: the table did not compile:\n' + r.stderr[-1500:])
        print(f'm64sigs: {len(drop)} prototypes cannot be written back as encodings, those functions are called untyped: {", ".join(sorted(drop))}', file=sys.stderr)
        rows = [x for x in rows if x[0] not in drop]
    return {x[0]: k for k, x in enumerate(rows)}


if __name__ == '__main__':
    a = sys.argv[1:]
    if not a or '--' not in a: print(__doc__); sys.exit(2)
    k = a.index('--'); out, fws, names = a[0], a[1:k], a[k + 1:]
    ix = generate(out, names, fws)
    print(f'm64sigs: {len(ix)} of {len(names)} names are functions the SDK declares')
