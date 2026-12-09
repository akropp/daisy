#!/usr/bin/env python3
"""cxx_kit.py: the C++ library an x86-64 Mac program's C++ code expects, built for arm64 (docs/MAC64.md, batch 4).

An x86-64 program's own code holds libc++'s templates as its compiler expanded them with the x86-64 layouts. Apple's
arm64 libc++ differs from its x86-64 one in two ways a program can see:
  - std::string's layout: arm64 uses libc++'s "alternate" layout (the size in the last byte of a short string, the
    long flag in bit 63 of the capacity), x86-64 the classic one (the size times two in the first byte, the long flag
    in bit 0 of the capacity). Every string the program made and the Mac's libc++ read would be misread;
  - type_info comparison: arm64 marks a type's name pointer with bit 63 when its type_info may be duplicated across
    images and then compares names; x86-64 compares the type_info pointers.
So the program's libc++ imports are bound to LLVM's own libc++ (Apache 2.0 with LLVM's exception), built here for
arm64 with x86-64's choices (classic string layout, unique type_info comparison) as libdaisycxx.dylib, with Apple's
libc++abi under it (re-exported: the program's __cxa_* imports come from the same place they did).

Also written: <kit>/libdaisycxx.sret, the exported functions that return their result in memory (a class with a
non-trivial copy or destructor, or larger than 16 bytes): an x86-64 caller passes that memory's address in rdi,
an arm64 one in x8, so those calls are made differently (runtime/m64/m64glue.c). Read from the library's own debug
information (DWARF: the return type's calling convention, its size).

The sources are fetched once, checked by size and SHA-256, into DAISY's caches (DAISY_CXX_CACHE moves it), and
built there the first time a program needs them (a minute or two).

  cxx_kit.py lib [--dry-run]    build if needed; print the folder holding libdaisycxx.dylib and libdaisycxx.sret
  cxx_kit.py --selftest"""
import sys; sys.dont_write_bytecode = True
import hashlib, os, re, shutil, subprocess, tarfile, tempfile, urllib.request
from concurrent.futures import ThreadPoolExecutor

VER = '19.1.7'
PINS = {
    'libcxx': dict(url=f'https://github.com/llvm/llvm-project/releases/download/llvmorg-{VER}/libcxx-{VER}.src.tar.xz', size=4718816,
                   sha256='b736109650ffc750dbdc506483347b3713ded9d0300f48432b820ad66b6a9052'),
    'libcxxabi': dict(url=f'https://github.com/llvm/llvm-project/releases/download/llvmorg-{VER}/libcxxabi-{VER}.src.tar.xz', size=583696,
                      sha256='4d25125109e3febe1393e9e30f93153333d82b48ce7bed637bd2daf52bf40172'),
}
CACHE = os.environ.get('DAISY_CXX_CACHE') or os.path.expanduser('~/Library/Caches/DAISY/cxx')
LIB = 'libdaisycxx.dylib'
# the bump when the recipe below changes: a kit built by an older recipe is rebuilt
RECIPE = 2
# The kit's inline namespace is std::__d, not std::__1, and the program's imports are renamed to it when they are bound
# (tools/build_m64.py: "St3__1" -> "St3__d" in the mangled name, the same length and structure). libc++'s template
# instantiations are weak definitions, and dyld merges a weak definition with any other image's of the same name: with
# std::__1 the Mac's own libc++ (loaded by the system frameworks) won, and a string the program made was built by the
# Mac's arm64-layout code (measured: "abc" read back with the alternate layout).
NS_PROGRAM, NS_KIT = 'St3__1', 'St3__d'


def kit_name(sym):
    """the kit's name for a libc++ symbol the program imports"""
    return sym.replace(NS_PROGRAM, NS_KIT)

# libc++'s own source list for an Apple build with threads, the random device, localization and the file system, its
# operator new/delete left to libc++abi (src/CMakeLists.txt of this version)
SOURCES = '''algorithm any bind call_once charconv chrono error_category exception expected filesystem/filesystem_clock
filesystem/filesystem_error filesystem/path functional hash legacy_pointer_safety memory memory_resource new_handler
new_helpers optional print random_shuffle ryu/d2fixed ryu/d2s ryu/f2s stdexcept string system_error typeinfo valarray
variant vector verbose_abort atomic barrier condition_variable_destructor condition_variable future mutex_destructor
mutex shared_mutex thread random fstream ios ios.instantiations iostream locale ostream regex strstream
filesystem/directory_entry filesystem/directory_iterator filesystem/operations'''.split()

CONFIG_SITE = '''#ifndef _LIBCPP___CONFIG_SITE
#define _LIBCPP___CONFIG_SITE
/* written by tools/cxx_kit.py: Apple's configuration, with x86-64's type_info comparison (unique: by address), in a
   namespace of its own (see NS in cxx_kit.py) */
#define _LIBCPP_ABI_VERSION 1
#define _LIBCPP_ABI_NAMESPACE __d
#define _LIBCPP_HAS_THREAD_API_PTHREAD
#define _LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS
#define _LIBCPP_TYPEINFO_COMPARISON_IMPLEMENTATION 1
#define _LIBCPP_HAS_NO_TIME_ZONE_DATABASE
#define _LIBCPP_HAS_NO_STD_MODULES
#define _LIBCPP_PSTL_BACKEND_SERIAL
#define _LIBCPP_HARDENING_MODE_DEFAULT _LIBCPP_HARDENING_MODE_NONE
#endif
'''
# abi.h turns the alternate string layout on for every Apple target that is not x86 or 32-bit arm; the kit keeps
# x86-64's classic layout. One exact block, asserted.
ABI_ANCHOR = '''#    else
#      define _LIBCPP_ABI_ALTERNATE_STRING_LAYOUT
#    endif
#  endif
#endif'''
ABI_NEW = '''#    else
/* tools/cxx_kit.py: an x86-64 program's layout (classic) on arm64 */
#    endif
#  endif
#endif'''


def say(m): print(f'cxx_kit: {m}', file=sys.stderr, flush=True)


def _safe_extract(tf, where):
    root = os.path.realpath(where)
    for m in tf.getmembers():
        p = os.path.realpath(os.path.join(where, m.name))
        if not (p == root or p.startswith(root + os.sep)) or m.issym() or m.islnk() and not os.path.realpath(os.path.join(where, m.linkname)).startswith(root + os.sep):
            raise SystemExit(f'cxx_kit: the archive names a path outside its folder: {m.name}')
    tf.extractall(where)


def fetch(name, cache, get=None):
    """the pinned archive, downloaded once and checked; returns its path"""
    pin = PINS[name]; dst = os.path.join(cache, os.path.basename(pin['url']))
    if os.path.isfile(dst) and os.path.getsize(dst) == pin['size']:
        return dst
    os.makedirs(cache, exist_ok=True)
    tmp = dst + '.part'
    say(f'fetching {pin["url"]} ({pin["size"] // 1024} KB)')
    if get: get(pin['url'], tmp)
    else:
        with urllib.request.urlopen(pin['url'], timeout=120) as r, open(tmp, 'wb') as o: shutil.copyfileobj(r, o, 1 << 20)
    n = os.path.getsize(tmp); sha = hashlib.sha256(open(tmp, 'rb').read()).hexdigest()
    if n != pin['size'] or sha != pin['sha256']:
        os.remove(tmp)
        raise SystemExit(f'cxx_kit: {pin["url"]} is not the pinned source (size {n}, SHA-256 {sha}; pinned {pin["size"]}, {pin["sha256"]})')
    os.replace(tmp, dst)
    return dst


def sret_names(dylib, log=say):
    """the exported functions whose result an x86-64 caller and an arm64 one pass differently (in memory), from the
    library's DWARF: a return type of class kind that is pass_by_reference, or larger than 16 bytes"""
    dsym = dylib + '.dSYM'
    if not os.path.isdir(dsym): subprocess.run(['dsymutil', dylib, '-o', dsym], check=True, capture_output=True)
    out = subprocess.run(['dwarfdump', '--debug-info', dsym], capture_output=True, text=True, errors='replace').stdout
    # one pass: every DIE's offset, tag and attributes
    dies, cur = {}, None
    for line in out.splitlines():
        m = re.match(r'^(0x[0-9a-f]+):\s+(DW_TAG_\w+)', line)
        if m: cur = int(m.group(1), 16); dies[cur] = {'tag': m.group(2)}; continue
        m = re.match(r'^\s+(DW_AT_\w+)\s+\((.*)\)\s*$', line)
        if m and cur is not None: dies[cur][m.group(1)] = m.group(2)
    def ref(v):
        m = re.match(r'(0x[0-9a-f]+)', v or ''); return int(m.group(1), 16) if m else None
    def strip(k, depth=0):
        while k in dies and dies[k]['tag'] in ('DW_TAG_typedef', 'DW_TAG_const_type', 'DW_TAG_volatile_type') and depth < 32:
            k = ref(dies[k].get('DW_AT_type')); depth += 1
        return k
    def indirect(k):
        k = strip(k); d = dies.get(k)
        if not d or d['tag'] not in ('DW_TAG_class_type', 'DW_TAG_structure_type', 'DW_TAG_union_type'): return False
        if 'DW_CC_pass_by_reference' in d.get('DW_AT_calling_convention', ''): return True
        sz = d.get('DW_AT_byte_size'); return bool(sz) and int(sz, 16 if sz.startswith('0x') else 10) > 16
    exported = set(l.split()[-1] for l in subprocess.run(['nm', '-gU', dylib], capture_output=True, text=True).stdout.splitlines() if l.strip())
    names = set()
    for k, d in dies.items():
        if d['tag'] != 'DW_TAG_subprogram': continue
        ln = d.get('DW_AT_linkage_name', '').strip('"')
        if not ln:   # a definition that points at its declaration
            s = dies.get(ref(d.get('DW_AT_specification')) or -1, {}); ln = s.get('DW_AT_linkage_name', '').strip('"')
            t = d.get('DW_AT_type') or s.get('DW_AT_type')
        else: t = d.get('DW_AT_type')
        if ln and '_' + ln in exported and t and indirect(ref(t)): names.add(ln)
    if not names: raise SystemExit('cxx_kit: no function of the library returns in memory, per its DWARF: the reader found nothing (it must find std::to_string)')
    return sorted(names)


def build(cache=None, dry=False, get=None, jobs=None):
    cache = cache or CACHE
    out = os.path.join(cache, f'kit-{VER}-r{RECIPE}')
    if os.path.isfile(os.path.join(out, LIB)) and os.path.isfile(os.path.join(out, 'libdaisycxx.sret')): return out
    if dry:
        say(f'would fetch libc++ and libc++abi {VER} ({sum(p["size"] for p in PINS.values()) // 1024} KB) and build {out}/{LIB}'); return out
    src = {n: fetch(n, cache, get) for n in PINS}
    w = tempfile.mkdtemp(prefix='build-', dir=cache)
    try:
        for n, a in src.items():
            with tarfile.open(a) as tf: _safe_extract(tf, w)
        cx, ca = os.path.join(w, f'libcxx-{VER}.src'), os.path.join(w, f'libcxxabi-{VER}.src')
        gen = os.path.join(w, 'gen'); os.makedirs(gen)
        open(os.path.join(gen, '__config_site'), 'w').write(CONFIG_SITE)
        shutil.copy(os.path.join(cx, 'vendor/llvm/default_assertion_handler.in'), os.path.join(gen, '__assertion_handler'))
        abi = os.path.join(cx, 'include/__configuration/abi.h'); s = open(abi).read()
        if s.count(ABI_ANCHOR) != 1: raise SystemExit(f'cxx_kit: abi.h of libc++ {VER} does not have the string-layout block once')
        open(abi, 'w').write(s.replace(ABI_ANCHOR, ABI_NEW))
        sdk = subprocess.run(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], capture_output=True, text=True).stdout.strip()
        cc = ['clang++', '-arch', 'arm64', '-isysroot', sdk, '-mmacosx-version-min=11.0', '-std=c++23', '-O2', '-g', '-fPIC', '-nostdinc++',
              '-I', gen, '-I', os.path.join(cx, 'include'), '-I', os.path.join(cx, 'src'), '-I', os.path.join(ca, 'include'),
              '-D_LIBCPP_BUILDING_LIBRARY', '-DLIBCXX_BUILDING_LIBCXXABI', '-D_LIBCPP_DISABLE_DEPRECATION_WARNINGS',
              '-fvisibility-inlines-hidden', '-w', f'-ffile-prefix-map={w}=libcxx']
        def comp(n):
            o = os.path.join(w, 'obj', n.replace('/', '_') + '.o')
            r = subprocess.run(cc + ['-c', os.path.join(cx, 'src', n + '.cpp'), '-o', o], capture_output=True, text=True)
            return n, r.returncode, r.stderr[-1500:]
        os.makedirs(os.path.join(w, 'obj'))
        say(f'building libc++ {VER} for arm64 with the x86-64 layouts ({len(SOURCES)} files)')
        with ThreadPoolExecutor(jobs or max(1, min(8, (os.cpu_count() or 2) - 1))) as ex:
            for n, rc, err in ex.map(comp, SOURCES):
                if rc: raise SystemExit(f'cxx_kit: {n}.cpp did not compile:\n{err}')
        tmpout = out + '.part'; shutil.rmtree(tmpout, ignore_errors=True); os.makedirs(tmpout)
        lib = os.path.join(tmpout, LIB)
        r = subprocess.run(['clang++', '-arch', 'arm64', '-isysroot', sdk, '-mmacosx-version-min=11.0', '-dynamiclib', '-nostdlib++',
                            '-install_name', '@rpath/' + LIB, '-o', lib] + sorted(os.path.join(w, 'obj', x) for x in os.listdir(os.path.join(w, 'obj'))) +
                           ['-lc++abi', '-Wl,-reexport-lc++abi', '-lSystem'], capture_output=True, text=True)
        if r.returncode: raise SystemExit('cxx_kit: the library did not link:\n' + r.stderr[-3000:])
        names = sret_names(lib)
        open(os.path.join(tmpout, 'libdaisycxx.sret'), 'w').write('\n'.join(names) + '\n')
        shutil.rmtree(lib + '.dSYM', ignore_errors=True)
        subprocess.run(['strip', '-S', '-x', lib], check=True)
        subprocess.run(['codesign', '-s', '-', '-f', lib], check=True, capture_output=True)
        say(f'{out}/{LIB}: {os.path.getsize(lib)} bytes, {len(names)} functions return in memory')
        shutil.rmtree(out, ignore_errors=True); os.replace(tmpout, out)
        return out
    finally:
        shutil.rmtree(w, ignore_errors=True)


def selftest():
    fails = [0]
    def arm(name, ok, got=''):
        print(('ok   ' if ok else 'FAIL ') + name + ('' if ok else f': {got}')); fails[0] += not ok
    for n, p in PINS.items():
        arm(f'{n}: pinned by size and SHA-256, a release archive of this version', p['size'] > 0 and re.fullmatch(r'[0-9a-f]{64}', p['sha256'])
            and f'llvmorg-{VER}/' in p['url'] and p['url'].endswith('.src.tar.xz'), p)
    arm('the source list has the string, the streams, the locale and the file system', all(x in SOURCES for x in ('string', 'ios', 'locale', 'filesystem/operations')))
    arm('operator new and delete are left to libc++abi (not in the list)', 'new' not in SOURCES)
    arm('type_info compares by address, as on x86-64', '_LIBCPP_TYPEINFO_COMPARISON_IMPLEMENTATION 1' in CONFIG_SITE)
    arm('a program import is renamed into the kit namespace, same length, std:: names left alone',
        kit_name('__ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4findEPKcmm') == '__ZNKSt3__d12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE4findEPKcmm'
        and kit_name('__ZNSt11logic_errorC2EPKc') == '__ZNSt11logic_errorC2EPKc' and '_LIBCPP_ABI_NAMESPACE __d' in CONFIG_SITE)
    blk = 'x\n' + ABI_ANCHOR + '\ny'
    arm('the abi.h edit takes out the alternate string layout and nothing else',
        'ALTERNATE_STRING_LAYOUT' not in blk.replace(ABI_ANCHOR, ABI_NEW) and blk.replace(ABI_ANCHOR, ABI_NEW).count('endif') == blk.count('endif'))
    with tempfile.TemporaryDirectory() as t:
        def bad(url, dst): open(dst, 'wb').write(b'not the archive')
        try: fetch('libcxx', t, get=bad); arm('negative control: a download that is not the pinned archive is refused', False, 'accepted')
        except SystemExit as e: arm('negative control: a download that is not the pinned archive is refused', 'not the pinned source' in str(e), e)
        arm('the refused download is not left behind', not os.listdir(t), os.listdir(t))
    print(f'cxx_kit selftest: {fails[0]} failed'); return 1 if fails[0] else 0


def main(a):
    if a[:1] == ['--selftest']: return selftest()
    if a[:1] == ['lib']: print(build(dry='--dry-run' in a)); return 0
    print(__doc__); return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
