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
import argparse, glob, os, platform, struct, subprocess, sys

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
            return bool(struct.unpack_from('<I', d, rva - va + ro + 16)[0] & 1)   # COMIMAGE_FLAGS_ILONLY
    return False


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
    for d in (fw, tgt + '/framework', tgt + '/sdk'):
        for x in glob.glob(d + '/*.dll'): refs[os.path.basename(x).lower()] = x
    # the program's assemblies: every IL file beside the exe and below it; one the framework also has (an old
    # System.ValueTuple.dll a Framework app carries) is the framework's, so there is one definition of each type
    exe = os.path.abspath(a.exe); top = os.path.dirname(exe); mine, mixed = [], []
    for r, _, fs in os.walk(top):
        for f in fs:
            x = os.path.join(r, f)
            if not f.lower().endswith(('.dll', '.exe')) or not clr(x): continue
            if f.lower() in refs: continue
            (mine if ilonly(x) else mixed).append(x)
    if mixed:
        print('daisynet: mixed-mode (C++/CLI) assemblies, left out: ' + ', '.join(os.path.basename(x) for x in mixed))
    work = os.path.abspath(a.work or out + '.work'); os.makedirs(work, exist_ok=True)
    name = os.path.splitext(os.path.basename(exe))[0]
    rsp = [exe, f'-o:{work}/{name}.{arch}.o', '--targetos:osx', f'--targetarch:{TARCH[arch]}', '--dehydrate', '-O',
           f'--exportsfile:{work}/{name}.exports', '--export-dynamic-symbol:DotNetRuntimeDebugHeader']
    rsp += [f'--initassembly:{x}' for x in ('System.Private.CoreLib', 'System.Private.StackTraceMetadata',
                                             'System.Private.TypeLoader', 'System.Private.Reflection.Execution')]
    rsp += [f'--directpinvoke:{x}' for x in NATIVE]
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
    link = ['/usr/bin/clang', '-arch', arch, '-ld_classic', f'{work}/{name}.{arch}.o', '-o', out,
            '-exported_symbols_list', f'{work}/{name}.exports', f'{sdk}/libbootstrapper.o',
            f'{sdk}/libRuntime.WorkstationGC.a', f'{sdk}/libeventpipe-disabled.a', f'{sdk}/libstdc++compat.a']
    link += [f'{fwn}/{x}.a' for x in NATIVE]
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
