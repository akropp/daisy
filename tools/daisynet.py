#!/usr/bin/env python3
"""daisynet: a .NET program (Framework 2-4.8, Core, .NET 5-9) rewritten ahead of time into a native Mac program.

Every IL assembly of the program and of the framework is compiled by NativeAOT's compiler (ilc, MIT, dotnet/runtime)
into machine code for the Mac's chip and linked into one Mach-O. Nothing compiles or interprets IL while it runs: the
image is built with IsDynamicCodeSupported=false, so libraries that can make code (Regex, Linq.Expressions,
serializers) take their non-emitting path, and a program that only works by emitting code fails by name.

  daisynet.py --kit <dir> --exe <program.exe> --out <binary> [--arch x86_64|arm64|universal] [--work <dir>]

--kit holds the NativeAOT packages as NuGet lays them out (packages/<id>/<version>/...): the compiler for this Mac
(runtime.osx-<host>.microsoft.dotnet.ilcompiler) and, per target, the ilcompiler package and the
microsoft.netcore.app.runtime.osx-<target> framework.
"""
import argparse, concurrent.futures as cf, glob, os, platform, re, struct, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clrmeta  # noqa: E402
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

VER = '8.0.34'
RID = {'x86_64': 'osx-x64', 'arm64': 'osx-arm64'}
TARCH = {'x86_64': 'x64', 'arm64': 'arm64'}
# what the .NET SDK passes ilc for a NativeAOT publish (read from its ilc.rsp, 8.0.428 SDK); EventSource, startup
# hooks and built-in COM are off as there; globalization stays ON (the Mac's own ICU, libicucore) because a Windows
# program formats numbers and dates for the user's culture
FEATURES = ['System.Diagnostics.Tracing.EventSource.IsSupported=false',
            'System.Reflection.Metadata.MetadataUpdater.IsSupported=false',
            'System.Resources.ResourceManager.AllowCustomResourceTypes=false',
            'System.Runtime.CompilerServices.RuntimeFeature.IsDynamicCodeSupported=false',
            'System.Runtime.InteropServices.BuiltInComInterop.IsSupported=false',
            'System.Runtime.InteropServices.EnableConsumingManagedCodeFromNativeHosting=false',
            'System.Runtime.InteropServices.EnableCppCLIHostActivation=false',
            'System.StartupHookProvider.IsSupported=false',
            'System.Threading.Thread.EnableAutoreleasePool=false',
            'System.Linq.Expressions.CanEmitObjectArrayDelegate=false',
            'System.Diagnostics.Debugger.IsSupported=false']
# C runtime DLLs a program may import: these names are the Mac's own libc functions, so they are never taken over
CRT = re.compile(r'^(msvcr\w*|msvcrt|ucrtbase|vcruntime\w*|api-ms-win-crt-.*|libc)$')
WINFW = 'microsoft.windowsdesktop.app.runtime.win-x64'   # WinForms, WPF, System.Drawing: IL, built for Windows


def modkey(m):
    """user32.dll, USER32.dll and user32 are the same import"""
    m = m.lower()
    for e in ('.dll', '.drv', '.ocx'):
        if m.endswith(e): return m[:-len(e)]
    return m


def winlayer(arch, work, exe, imports):
    """DAISY's Windows layer (w64) built for a managed program: the Mac calling convention, one global function per
    Windows function. Returns its objects, the linker aliases that give each imported function its Windows name,
    and the direct P/Invoke list for ilc."""
    od = f'{work}/w64.{arch}'; os.makedirs(od, exist_ok=True)
    srcs = sorted(glob.glob(f'{H}/w64/*.c') + glob.glob(f'{H}/w64/*.m'))
    srcs = [x for x in srcs if not x.endswith('a64glue.c')]
    if arch == 'x86_64': srcs += sorted(glob.glob(f'{H}/w64/*.s'))   # SEH entry points and tables; unused by managed code
    open(f'{od}/netexe.c', 'w').write('const char *daisy_net_exe = "%s";\n' % os.path.basename(exe).replace('"', ''))
    srcs.append(f'{od}/netexe.c')
    cc = ['/usr/bin/clang', '-arch', arch, '-O1', '-g', '-DDAISY_MANAGED', '-Wno-everything', '-fno-strict-aliasing',
          '-I', f'{H}/w64', '-I', H, f'-Wa,-I{H}/w64', '-c']
    def one(f):
        o = f'{od}/' + os.path.basename(f).replace('.', '_') + '.o'
        return o, subprocess.run(cc + [f, '-o', o], capture_output=True, text=True)
    objs, bad = [], []
    with cf.ThreadPoolExecutor(os.cpu_count() or 4) as ex:
        for o, r in ex.map(one, srcs):
            objs.append(o)
            if r.returncode: bad += [l for l in (r.stdout + r.stderr).splitlines() if 'error' in l][:5]
    if bad: sys.exit('daisynet: the Windows layer did not compile:\n' + '\n'.join(bad[:30]))
    # every Windows function the layer defines: _w_<dll>_<name>, global in this build
    have = {}
    r = subprocess.run(['nm', '-gU', '-arch', arch] + objs, capture_output=True, text=True)
    for l in r.stdout.splitlines():
        p = l.split()
        if len(p) == 3 and p[2].startswith('_w_'):
            dll, _, nm = p[2][3:].partition('_'); have.setdefault((dll.lower(), nm), p[2])
    alias, direct, missing, taken = [], [], {}, set()
    for mod, nm in sorted(set(imports)):
        k = modkey(mod)
        if CRT.match(k): continue
        sym = have.get((k, nm))
        if not sym: missing.setdefault(k, set()).add(nm); continue
        direct.append(f'{mod}!{nm}')
        if k != mod: direct.append(f'{k}!{nm}')
        if nm not in taken: taken.add(nm); alias.append((nm, sym))
    # each imported function under its Windows name is one jump to DAISY's: a linker alias cannot point at a weak
    # definition two sources share, a jump can
    j = 'jmp' if arch == 'x86_64' else 'b'
    open(f'{od}/fwd.s', 'w').write('.text\n' + ''.join(f'.globl _{n}\n.p2align 2\n_{n}:\n    {j} {sym}\n' for n, sym in alias))
    r = subprocess.run(['/usr/bin/clang', '-arch', arch, '-c', f'{od}/fwd.s', '-o', f'{od}/fwd.o'], capture_output=True, text=True)
    if r.returncode: sys.exit('daisynet: forwarders: ' + r.stderr[-2000:])
    return objs + [f'{od}/fwd.o'], [n for n, _ in alias], direct, missing


def private_copy(lib, names, work, arch):
    """The NativeAOT runtime defines a few functions with Windows names for its own use (CloseHandle, SetEvent): in a
    copy of its library those are renamed, same length so no offset moves ('_CloseHandle' -> '_$loseHandle'), and the
    copy re-indexed, so the program's imports of those names reach DAISY's and the runtime keeps its own."""
    r = subprocess.run(['nm', '-g', '-arch', arch, lib], capture_output=True, text=True)
    mine = {l.split()[-1][1:] for l in r.stdout.splitlines() if l.split() and l.split()[-1].startswith('_')}
    hit = sorted(mine & names)
    if not hit: return lib
    d = open(lib, 'rb').read(); n0 = 0
    for n in hit:
        a, b = b'\0_' + n.encode() + b'\0', b'\0_$' + n[1:].encode() + b'\0'
        n0 += d.count(a); d = d.replace(a, b)
    out = f'{work}/{arch}.' + os.path.basename(lib); open(out, 'wb').write(d)
    if out.endswith('.a'):
        r = subprocess.run(['/usr/bin/ranlib', out], capture_output=True, text=True)
        if r.returncode: sys.exit('daisynet: ranlib: ' + r.stderr[-1000:])
    print(f'daisynet: {os.path.basename(lib)}: runtime names renamed so the program reaches DAISY\'s: ' + ' '.join(hit) + f' ({n0} places)')
    return out
NATIVE = ['libSystem.Native', 'libSystem.Globalization.Native', 'libSystem.IO.Compression.Native', 'libSystem.Net.Security.Native',
          'libSystem.Security.Cryptography.Native.Apple', 'libSystem.Security.Cryptography.Native.OpenSsl']


def clr(x):
    """True for a PE whose CLR runtime header (data directory 14) is present: an IL assembly."""
    try:
        with open(x, 'rb') as h: d = h.read(4096)
        if d[:2] != b'MZ': return False
        o = struct.unpack_from('<I', d, 0x3c)[0] + 24
        dd = o + (112 if struct.unpack_from('<H', d, o)[0] == 0x20b else 96)
        return struct.unpack_from('<I', d, dd + 14 * 8)[0] != 0
    except (OSError, struct.error):
        return False


def ilonly(x):
    """A mixed-mode (C++/CLI) assembly carries native code beside its IL and cannot be compiled from IL alone."""
    with open(x, 'rb') as h: d = h.read(1 << 20)
    o = struct.unpack_from('<I', d, 0x3c)[0] + 24
    dd = o + (112 if struct.unpack_from('<H', d, o)[0] == 0x20b else 96)
    rva = struct.unpack_from('<I', d, dd + 14 * 8)[0]
    pe = o - 24; n = struct.unpack_from('<H', d, pe + 6)[0]; so = o + struct.unpack_from('<H', d, pe + 20)[0]
    for i in range(n):
        vs, va, rs, ro = struct.unpack_from('<IIII', d, so + 40 * i + 8)
        if va <= rva < va + max(vs, rs):
            # COMIMAGE_FLAGS_ILONLY, or IL_LIBRARY: a ReadyToRun image (Microsoft's own framework parts) clears ILONLY,
            # yet its IL is whole and its precompiled code is only a cache that ilc does not use
            return bool(struct.unpack_from('<I', d, rva - va + ro + 16)[0] & 5)
    return False


def cppcli(x):
    """C++/CLI: its module initializer starts Microsoft's C runtime (WPF's DirectWriteForwarder). Its header flags look
    like a ReadyToRun image's, so it is told by what it imports."""
    try: return any(CRT.match(modkey(m)) for m, _ in clrmeta.Meta(x).imports())
    except (ValueError, struct.error, IndexError, KeyError): return False


def com_stubs(asms, work):
    """Windows framework calls this compiler cannot make: a P/Invoke that passes or returns a COM interface or an
    object needs the built-in COM marshalling Windows' .NET has and NativeAOT does not, and its call throws
    MarshalDirectiveException. WinForms makes one on every window it destroys (UiaReturnRawElementProvider, to let UI
    Automation go), so the exception ended WM_DESTROY before HandleDestroyed and Application.Run never returned. Each
    such method's body becomes 'return 0' (null, false, S_OK) through an ILLink substitution file. Only the
    framework's own: a program's own COM call still fails by name."""
    ms, iface = [], set()
    for x in asms:
        try: m = clrmeta.Meta(x); ms.append((x, m)); iface |= m.interfaces()
        except (ValueError, struct.error, IndexError, KeyError): pass
    out, n, big = ['<linker>'], 0, []
    badrows = {x: [(t, nm, mi) for t, nm, cl, mi in m.pinvoke_types() if any(c == 'object' or c in iface for c in cl)] for x, m in ms}
    names = {(t, nm) for v in badrows.values() for t, nm, _ in v}
    for x, m in ms:
        rows = [mi for _, _, mi in badrows[x]]
        if not rows and not names: continue
        # an extern method has no body to replace: its callers are stubbed, when small (a helper such as
        # Control.ReleaseUiaProvider); a large caller (a WndProc) is left alone and named
        bad = {}
        for t, nm, size, sig in m.callers(rows, names):
            # ilc stubs a body only when 0 is a value of its return type: void, a number, a bool, a pointer
            if size <= 160 and sig and sig.split(' ', 1)[0] in STUBBABLE: bad.setdefault(t, set()).add(sig)
            else: big.append(f'{t}.{nm} ({size} bytes{"" if sig else ", signature not written"})')
        if not bad: continue
        out.append(f'  <assembly fullname="{os.path.splitext(os.path.basename(x))[0]}">')
        for t in sorted(bad):
            out.append(f'    <type fullname="{xmlq(t)}">' + ''.join(f'<method signature="{xmlq(sg)}" body="stub" />' for sg in sorted(bad[t])) + '</type>'); n += len(bad[t])
        out.append('  </assembly>')
    if not n: return None
    f = f'{work}/comstubs.xml'; open(f, 'w').write('\n'.join(out + ['</linker>']) + '\n')
    print(f'daisynet: {n} framework methods that call through built-in COM answer 0 ({f})')
    if big: print('daisynet: large methods that call through built-in COM, left as they are: ' + ', '.join(big[:20]))
    return f


STUBBABLE = {'System.Void', 'System.Boolean', 'System.Char', 'System.SByte', 'System.Byte', 'System.Int16', 'System.UInt16',
             'System.Int32', 'System.UInt32', 'System.Int64', 'System.UInt64', 'System.Single', 'System.Double', 'System.IntPtr', 'System.UIntPtr'}


def xmlq(v): return v.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')


def pkg(kit, name):
    p = f'{kit}/{name}/{VER}'
    if not os.path.isdir(p): sys.exit(f'daisynet: the kit has no {name} {VER} ({p})')
    return p


def build(a, arch, out):
    kit = os.path.abspath(a.kit)
    host = {'x86_64': 'osx-x64', 'arm64': 'osx-arm64'}[platform.machine()]
    ilc = pkg(kit, f'runtime.{host}.microsoft.dotnet.ilcompiler') + '/tools/ilc'
    tgt = pkg(kit, f'runtime.{RID[arch]}.microsoft.dotnet.ilcompiler')
    fw = pkg(kit, f'microsoft.netcore.app.runtime.{RID[arch]}') + f'/runtimes/{RID[arch]}/lib/net8.0'
    # framework assemblies: the compiler's own copies (System.Private.*) win over the runtime pack's
    refs = {}
    winfw = glob.glob(f'{kit}/{WINFW}/*/runtimes/win-x64/lib/net8.0')
    for d in winfw[:1] + [fw, tgt + '/framework', tgt + '/sdk']:
        for x in glob.glob(d + '/*.dll'):
            if d in winfw and clr(x) and (not ilonly(x) or cppcli(x)): continue   # C++/CLI: see cppcli
            refs[os.path.basename(x).lower()] = x
    # the program's assemblies: every IL file beside the exe and below it; one the framework also has (an old
    # System.ValueTuple.dll a Framework app carries) is the framework's, so there is one definition of each type
    exe = os.path.abspath(a.exe); top = os.path.dirname(exe); mine, mixed = [], []
    for r, _, fs in os.walk(top):
        for f in fs:
            x = os.path.join(r, f)
            if not f.lower().endswith(('.dll', '.exe')) or not clr(x): continue
            if f.lower() in refs: continue
            (mine if ilonly(x) and not cppcli(x) else mixed).append(x)
    # Windows framework parts (WinForms, WPF, System.Drawing): only the ones the program reaches through its references.
    # A part the program never names must not come along: WPF's module initializer starts its C++ half on load.
    wnames = {os.path.splitext(os.path.basename(x))[0].lower(): x for d in winfw[:1] for x in glob.glob(d + '/*.dll')}
    seen, todo = set(), list(mine)
    while todo:
        x = todo.pop()
        try: rs = clrmeta.Meta(x).refs()
        except (ValueError, struct.error, IndexError, KeyError): continue
        for n, _ in rs:
            n = n.lower()
            if n in wnames and n not in seen: seen.add(n); todo.append(wnames[n])
    for n, x in wnames.items():
        if n not in seen and refs.get(n + '.dll') == x: del refs[n + '.dll']
    if mixed:
        print('daisynet: mixed-mode (C++/CLI) assemblies, left out: ' + ', '.join(os.path.basename(x) for x in mixed))
    work = os.path.abspath(a.work or out + '.work'); os.makedirs(work, exist_ok=True)
    name = os.path.splitext(os.path.basename(exe))[0]
    subs = com_stubs([wnames[n] for n in sorted(seen)], work)
    # the native functions the program and the Windows framework parts it uses import, read from their metadata
    used = set(mine) | {x for x in refs.values() if x.startswith(tuple(winfw[:1]))}
    imports = []
    for x in used:
        try: imports += clrmeta.Meta(x).imports()
        except (ValueError, struct.error, IndexError, KeyError) as e: print(f'daisynet: {os.path.basename(x)}: metadata not read ({e})')
    wobjs, alias, direct, missing = winlayer(arch, work, exe, imports)
    open(f'{work}/direct.{arch}.txt', 'w').write('\n'.join(direct) + '\n')
    if missing:
        open(f'{work}/missing.{arch}.txt', 'w').write(''.join(f'{k}!{n}\n' for k in sorted(missing) for n in sorted(missing[k])))
        print('daisynet: imports DAISY has no function for (they fail by name if called): ' +
              ', '.join(f'{k} {len(v)}' for k, v in sorted(missing.items(), key=lambda kv: -len(kv[1]))))
    rsp = [exe, f'-o:{work}/{name}.{arch}.o', '--targetos:osx', f'--targetarch:{TARCH[arch]}', '--dehydrate', '-O',
           f'--exportsfile:{work}/{name}.exports', '--export-dynamic-symbol:DotNetRuntimeDebugHeader']
    rsp += [f'--initassembly:{x}' for x in ('System.Private.CoreLib', 'System.Private.StackTraceMetadata',
                                             'System.Private.TypeLoader', 'System.Private.Reflection.Execution')]
    rsp += [f'--directpinvoke:{x}' for x in NATIVE] + [f'--directpinvokelist:{work}/direct.{arch}.txt', '--splitinit']
    if subs: rsp.append(f'--substitution:{subs}')
    rsp += [f'--feature:{x}' for x in FEATURES] + [f'--runtimeknob:{x}' for x in FEATURES]
    rsp += [f'--runtimeknob:RUNTIME_IDENTIFIER={RID[arch]}', '--stacktracedata', '--scanreflection', '--resilient',
            '--singlewarn', '--generateunmanagedentrypoints:System.Private.CoreLib']
    # every assembly of the program is kept whole: a Windows program finds its types by reflection (settings,
    # plug-ins, designers), and nothing of it may be trimmed away as unused
    rsp += [f'-r:{x}' for x in list(refs.values()) + [m for m in mine if m != exe]]
    rsp += [f'--root:{os.path.splitext(os.path.basename(m))[0]}' for m in mine]
    open(f'{work}/{name}.{arch}.rsp', 'w').write('\n'.join(rsp) + '\n')
    r = subprocess.run([ilc, f'@{work}/{name}.{arch}.rsp'], capture_output=True, text=True)
    errs = [l for l in (r.stdout + r.stderr).splitlines() if ' error ' in l or l.startswith('Error')]
    if r.returncode: sys.exit(f'daisynet: ilc failed ({r.returncode}) for {arch}:\n' + '\n'.join(errs[:20] or (r.stdout + r.stderr).splitlines()[-20:]))
    sdk, fwn = tgt + '/sdk', tgt + '/framework'
    rt = [f'{sdk}/libbootstrapperdll.o', f'{sdk}/libRuntime.WorkstationGC.a', f'{sdk}/libeventpipe-disabled.a',
          f'{sdk}/libstdc++compat.a'] + [f'{fwn}/{x}.a' for x in NATIVE]
    rt = [private_copy(x, set(alias), work, arch) for x in rt]
    # -no_deduplicate: identical functions keep their own names, so a crash report or a sample names the method
    link = ['/usr/bin/clang', '-arch', arch, '-ld_classic', '-Wl,-no_deduplicate', f'{work}/{name}.{arch}.o', '-o', out,
            '-exported_symbols_list', f'{work}/{name}.exports'] + rt + wobjs
    for f in ('GSS', 'Cocoa', 'Metal', 'QuartzCore', 'IOSurface', 'OpenGL', 'AudioToolbox', 'GameController'): link += ['-framework', f]
    link += ["-Wl,-rpath,@executable_path", '-ldl', '-lobjc', '-lswiftCore', '-lswiftFoundation', '-lz', '-licucore',
             '-lm', '-L/usr/lib/swift', '-framework', 'CoreFoundation', '-framework', 'CryptoKit',
             '-framework', 'Foundation', '-framework', 'Security']
    r = subprocess.run(link, capture_output=True, text=True)
    if r.returncode: sys.exit(f'daisynet: link failed for {arch}:\n' + (r.stdout + r.stderr)[-3000:])
    print(f'daisynet: {arch}: {len(mine)} program assemblies, {len(refs)} framework assemblies -> {out}')


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--kit', required=True); ap.add_argument('--exe', required=True); ap.add_argument('--out', required=True)
    ap.add_argument('--arch', default='universal', choices=['x86_64', 'arm64', 'universal']); ap.add_argument('--work')
    a = ap.parse_args()
    if not clr(a.exe): sys.exit(f'daisynet: {a.exe} is not a .NET program')
    if not ilonly(a.exe): sys.exit(f'daisynet: {a.exe} is mixed-mode C++/CLI: its native half goes through the native route')
    arches = ['x86_64', 'arm64'] if a.arch == 'universal' else [a.arch]
    if len(arches) == 1: return build(a, arches[0], a.out)
    for x in arches: build(a, x, f'{a.out}.{x}')
    r = subprocess.run(['lipo', '-create', '-output', a.out] + [f'{a.out}.{x}' for x in arches], capture_output=True, text=True)
    if r.returncode: sys.exit('daisynet: lipo: ' + r.stderr.strip())
    for x in arches: os.remove(f'{a.out}.{x}')
    print('daisynet: universal ->', a.out)


if __name__ == '__main__':
    main()
