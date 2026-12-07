#!/usr/bin/env python3
"""elf2mac.py: Linux programs into native Mac programs (DAISY 1.3 section D, docs/LINUX.md).

  elf2mac.py identify <file or folder>         one JSON line: what it is (ELF, AppImage, .deb, .rpm, tar, snap, ...),
                                                its machine, how it links, what it needs, and the route DAISY takes
  elf2mac.py build <elf> <out folder> [--name N] [--arch arm64]
                                                a static x86-64 Linux program -> a native arm64 Mac program: its code
                                                lifted by pe2mac/lift_a64.py (the same lifter as the Windows 64-bit
                                                work), its system calls answered by linux/ (the Linux layer)
  elf2mac.py gen-header                         rewrite linux/lx_sysnr.h from SYSCALLS below
  elf2mac.py --selftest                         named arms: every format identified from tiny files made here, the
                                                system call table, the header in step with it

Nothing here runs the program's code at build time, and nothing translates at run time: the program's x86-64 code
becomes C, compiled once by clang into the Mac program."""
import sys; sys.dont_write_bytecode = True   # no .pyc cache: it records the folder the tools ran from
import os, io, json, struct, stat, subprocess, tarfile, gzip, bz2, lzma, shutil, tempfile
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ================================================================ ELF
EM = {3: 'i386', 62: 'x86_64', 183: 'arm64', 40: 'arm', 243: 'riscv64', 8: 'mips', 21: 'ppc64', 2: 'sparc'}
OSABI = {0: 'sysv', 3: 'linux', 6: 'solaris', 9: 'freebsd', 12: 'openbsd'}
PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE, PT_PHDR, PT_TLS = 1, 2, 3, 4, 6, 7
DT_NEEDED, DT_RELA, DT_RELASZ, DT_RELAENT, DT_STRTAB, DT_SONAME, DT_RPATH, DT_RUNPATH, DT_FLAGS_1 = 1, 7, 8, 9, 5, 14, 15, 29, 0x6ffffffb
DT_VERNEED, DT_VERNEEDNUM, DT_JMPREL, DT_PLTRELSZ = 0x6ffffffe, 0x6fffffff, 23, 2
# what a library a program links says about the Linux layer it needs (docs/LINUX.md, D2)
NEEDS = [('libSDL2', 'sdl2'), ('libSDL3', 'sdl3'), ('libSDL-1.2', 'sdl1'), ('libX11', 'x11'), ('libxcb', 'x11'),
         ('libwayland-client', 'wayland'), ('libGL.', 'gl'), ('libGLX', 'gl'), ('libEGL', 'egl'), ('libGLESv2', 'gles'),
         ('libvulkan', 'vulkan'), ('libasound', 'alsa'), ('libpulse', 'pulse'), ('libpipewire', 'pipewire'),
         ('libopenal', 'openal'), ('libgtk-3', 'gtk3'), ('libgtk-4', 'gtk4'), ('libQt5', 'qt5'), ('libQt6', 'qt6'),
         ('libfontconfig', 'fontconfig'), ('libfreetype', 'freetype'), ('libstdc++', 'libstdc++'),
         ('libgcc_s', 'libgcc'), ('libpthread', 'threads'), ('libdl', 'dl'), ('libudev', 'udev'), ('libdbus', 'dbus'),
         ('libsteam_api', 'steam'), ('libmono', 'mono'), ('libcoreclr', 'dotnet')]


class Elf:
    """the parts of an ELF file DAISY reads: header, program and section headers, the dynamic section (DT_NEEDED,
    soname, run paths, relocations), symbol versions the program asks of glibc, symbols"""

    def __init__(self, data, path='', end_only=False):
        self.path, b = path, data
        if b[:4] != b'\x7fELF': raise ValueError('not ELF')
        self.cls = {1: 32, 2: 64}.get(b[4]); self.le = b[5] == 1
        if not self.cls or not self.le: raise ValueError('ELF: class %r / big-endian not handled' % b[4])
        self.osabi = b[7]; self.b = b
        if self.cls == 64:
            (self.type, self.machine, _, self.entry, self.phoff, self.shoff, _, _, self.phentsize, self.phnum,
             self.shentsize, self.shnum, self.shstrndx) = struct.unpack_from('<HHIQQQIHHHHHH', b, 16)
        else:
            (self.type, self.machine, _, self.entry, self.phoff, self.shoff, _, _, self.phentsize, self.phnum,
             self.shentsize, self.shnum, self.shstrndx) = struct.unpack_from('<HHIIIIIHHHHHH', b, 16)
        # where the ELF itself ends: an AppImage's file system starts there (the AppImage runtime computes it the same way)
        self.end = max(self.shoff + self.shnum * self.shentsize, self.phoff + self.phnum * self.phentsize)
        self.phdrs, self.shdrs = [], []
        for k in range(self.phnum):
            o = self.phoff + k * self.phentsize
            if o + self.phentsize > len(b): break
            if self.cls == 64:
                t, fl, off, va, _, fsz, msz, al = struct.unpack_from('<IIQQQQQQ', b, o)
            else:
                t, off, va, _, fsz, msz, fl, al = struct.unpack_from('<IIIIIIII', b, o)
            self.phdrs.append(dict(type=t, flags=fl, offset=off, vaddr=va, filesz=fsz, memsz=msz, align=al))
            self.end = max(self.end, off + fsz)
        if end_only: return
        for k in range(self.shnum):
            o = self.shoff + k * self.shentsize
            if not self.shoff or o + self.shentsize > len(b): break
            if self.cls == 64:
                nm, t, fl, ad, off, sz, ln, inf, al, es = struct.unpack_from('<IIQQQQIIQQ', b, o)
            else:
                nm, t, fl, ad, off, sz, ln, inf, al, es = struct.unpack_from('<IIIIIIIIII', b, o)
            self.shdrs.append(dict(name_off=nm, type=t, flags=fl, addr=ad, offset=off, size=sz, link=ln, info=inf, entsize=es))
        if self.shdrs and self.shstrndx < len(self.shdrs):
            st = self.shdrs[self.shstrndx]
            for s in self.shdrs: s['name'] = self._cstr(st['offset'] + s['name_off'])
        self.interp = None
        for p in self.phdrs:
            if p['type'] == PT_INTERP: self.interp = b[p['offset']:p['offset'] + p['filesz']].rstrip(b'\0').decode('utf-8', 'replace')
        self.dyn = self._dynamic()

    def _cstr(self, o):
        e = self.b.find(b'\0', o)
        return self.b[o:e if e >= 0 else len(self.b)].decode('utf-8', 'replace')

    def off(self, va):
        """file offset of a virtual address, or None"""
        for p in self.phdrs:
            if p['type'] == PT_LOAD and p['vaddr'] <= va < p['vaddr'] + p['filesz']: return p['offset'] + va - p['vaddr']
        return None

    def _dynamic(self):
        d = {}
        for p in self.phdrs:
            if p['type'] != PT_DYNAMIC: continue
            w, f = (16, '<qQ') if self.cls == 64 else (8, '<iI')
            for o in range(p['offset'], p['offset'] + p['filesz'] - w + 1, w):
                t, v = struct.unpack_from(f, self.b, o)
                if t == 0: break
                d.setdefault(t, []).append(v)
        return d

    def dstr(self, v):
        s = self.dyn.get(DT_STRTAB, [None])[0]
        o = self.off(s) if s is not None else None
        return self._cstr(o + v) if o is not None else None

    @property
    def needed(self): return [self.dstr(v) for v in self.dyn.get(DT_NEEDED, [])]

    @property
    def soname(self): return self.dstr(self.dyn[DT_SONAME][0]) if DT_SONAME in self.dyn else None

    @property
    def runpath(self): return [self.dstr(v) for v in self.dyn.get(DT_RUNPATH, []) + self.dyn.get(DT_RPATH, [])]

    def versions(self):
        """{library: [version names]} the program asks for (.gnu.version_r): GLIBC_2.34, GLIBCXX_3.4.29, ..."""
        out, vn = {}, self.dyn.get(DT_VERNEED, [None])[0]
        o = self.off(vn) if vn is not None else None
        for _ in range(self.dyn.get(DT_VERNEEDNUM, [0])[0] if o is not None else 0):
            _, cnt, fil, aux, nxt = struct.unpack_from('<HHIII', self.b, o)
            lib, a, names = self.dstr(fil), o + aux, []
            for _ in range(cnt):
                _, _, _, nm, an = struct.unpack_from('<IHHII', self.b, a)
                names.append(self.dstr(nm)); a += an
                if not an: break
            out[lib] = sorted(set(names))
            if not nxt: break
            o += nxt
        return out

    def symbols(self, kind='.symtab'):
        """(name, value, size, type, bind, shndx) from .symtab or .dynsym (64-bit)"""
        for s in self.shdrs:
            if s.get('name') != kind or self.cls != 64: continue
            strs = self.shdrs[s['link']]['offset']
            for o in range(s['offset'], s['offset'] + s['size'] - 23, 24):
                nm, info, _, shn, val, sz = struct.unpack_from('<IBBHQQ', self.b, o)
                yield self._cstr(strs + nm), val, sz, info & 15, info >> 4, shn

    def kind(self):
        """static, static-pie, dynamic, pie (dynamic), shared-library, object, core"""
        if self.type == 1: return 'object'
        if self.type == 4: return 'core'
        has_dyn = any(p['type'] == PT_DYNAMIC for p in self.phdrs)
        if self.type == 2: return 'dynamic' if self.interp else 'static'
        if self.type == 3:
            pie = any(v & 0x08000000 for v in self.dyn.get(DT_FLAGS_1, []))
            if self.interp: return 'pie'
            if pie or (has_dyn and self.entry and not self.soname and not self.needed): return 'static-pie'
            return 'shared-library'
        return 'unknown'

    def section(self, name):
        return next((s for s in self.shdrs if s.get('name') == name), None)

    def facts(self):
        k = self.kind()
        needed = self.needed
        f = dict(cls=self.cls, machine=EM.get(self.machine, f'em{self.machine}'), osabi=OSABI.get(self.osabi, str(self.osabi)),
                 type=k, entry=hex(self.entry), interp=self.interp, needed=needed, soname=self.soname,
                 runpath=[r for r in self.runpath if r], stripped=self.section('.symtab') is None and bool(self.shdrs),
                 tls=any(p['type'] == PT_TLS for p in self.phdrs))
        v = self.versions()
        glibc = sorted({n for ns in v.values() for n in ns if n.startswith('GLIBC_')}, key=_vkey)
        if glibc: f['glibc_min'] = glibc[-1]
        cxx = sorted({n for ns in v.values() for n in ns if n.startswith('GLIBCXX_')}, key=_vkey)
        if cxx: f['libstdcxx_min'] = cxx[-1]
        libc = ('musl' if self.interp and 'musl' in self.interp else 'glibc' if (glibc or (self.interp and 'ld-linux' in self.interp)) else
                'bionic' if self.interp and 'linker' in self.interp else None)
        names = {s.get('name') for s in self.shdrs}
        lang = 'go' if names & {'.go.buildinfo', '.gopclntab', '.note.go.buildid'} else 'rust' if any('rust' in (n or '') for n in names) else None
        if libc: f['libc'] = libc
        if lang: f['language'] = lang   # Go makes its own system calls (no libc): the syscall table is its whole boundary
        f['needs'] = sorted({tag for n in needed for pre, tag in NEEDS if n and n.startswith(pre)})
        return f


def _vkey(v):
    return tuple(int(x) if x.isdigit() else 0 for x in v.split('_')[-1].split('.'))


def route(f):
    """what DAISY does with an ELF program (docs/LINUX.md)"""
    if f['cls'] == 64 and f['machine'] == 'x86_64':
        if f['type'] in ('static', 'static-pie'): return 'lift-x86_64'            # works now (build)
        if f['type'] in ('dynamic', 'pie', 'shared-library'): return 'lift-x86_64-dynamic'   # D2/D3: libraries beside it
    if f['cls'] == 64 and f['machine'] == 'arm64': return 'relink-arm64'
    if f['cls'] == 32 and f['machine'] == 'i386': return 'lift-i386'                # the 1.2 32-bit lifter, Linux ABI
    return 'refused: ' + f['machine'] + ' ' + str(f['cls']) + '-bit has no route'


# ================================================================ packages
def _head(path, n=1 << 20):
    with open(path, 'rb') as h: return h.read(n)


def _ar(b):
    """members of a Unix ar archive (.deb): [(name, offset, size)]"""
    out, o = [], 8
    while o + 60 <= len(b):
        nm, sz = b[o:o + 16].decode('ascii', 'replace').strip().rstrip('/'), int(b[o + 48:o + 58].strip() or 0)
        out.append((nm, o + 60, sz)); o += 60 + sz + (sz & 1)
    return out


def _decomp(name, raw):
    """a decompressing reader for a compressed stream, by name or magic"""
    if raw[:2] == b'\x1f\x8b' or name.endswith('.gz'): return gzip.GzipFile(fileobj=io.BytesIO(raw))
    if raw[:6] == b'\xfd7zXZ\0' or name.endswith(('.xz', '.lzma')): return lzma.LZMAFile(io.BytesIO(raw))
    if raw[:3] == b'BZh' or name.endswith('.bz2'): return bz2.BZ2File(io.BytesIO(raw))
    if raw[:4] == b'\x28\xb5\x2f\xfd' or name.endswith('.zst'):
        try:
            from compression import zstd   # Python 3.14
            return zstd.ZstdFile(io.BytesIO(raw))
        except ImportError:
            return None
    return io.BytesIO(raw)


def _tar_names(fobj):
    """(name, mode, first bytes) of every member of a tar stream"""
    out = []
    with tarfile.open(fileobj=fobj, mode='r|') as t:
        for m in t:
            hd = b''
            if m.isfile():
                x = t.extractfile(m); hd = x.read(64) if x else b''
            out.append((m.name.lstrip('./'), m.mode, hd))
    return out


def _cpio_names(fobj):
    """(name, mode, first bytes) of every member of a cpio "newc" stream (an rpm's payload)"""
    out = []
    while True:
        h = fobj.read(110)
        if len(h) < 110 or h[:6] not in (b'070701', b'070702'): break
        mode, fsz, nsz = int(h[14:22], 16), int(h[54:62], 16), int(h[94:102], 16)
        name = fobj.read(nsz)[:-1].decode('utf-8', 'replace'); fobj.read((4 - (110 + nsz) % 4) % 4)
        if name == 'TRAILER!!!': break
        data = fobj.read(fsz); fobj.read((4 - fsz % 4) % 4)
        out.append((name.lstrip('./'), mode, data[:64]))
    return out


RPMTAG = {1000: 'name', 1001: 'version', 1002: 'release', 1022: 'arch', 1124: 'payload_format', 1125: 'payload_compressor'}


def _rpm(b):
    """an rpm's header tags and where its payload starts"""
    o = 96                                     # the lead
    tags = {}
    for k in range(2):                         # signature header, then the main header
        if b[o:o + 3] != b'\x8e\xad\xe8': raise ValueError('rpm: no header')
        n, sz = struct.unpack_from('>II', b, o + 8)
        idx, store = o + 16, o + 16 + 16 * n
        if k == 1:
            for e in range(n):
                tag, typ, off, cnt = struct.unpack_from('>IIII', b, idx + 16 * e)
                if tag in RPMTAG and typ in (6, 8, 9):
                    tags[RPMTAG[tag]] = b[store + off:b.index(b'\0', store + off)].decode('utf-8', 'replace')
        o = store + sz
        if k == 0: o = (o + 7) & ~7            # the signature header is padded to 8 bytes
    return tags, o


def _candidates(members):
    """programs in a package's file list: ELF executables (not libraries), best first"""
    out = []
    for name, mode, hd in members:
        if hd[:4] != b'\x7fELF': continue
        try: e = Elf(hd + b'\0' * 64, name, end_only=True)
        except ValueError: continue
        if e.type not in (2, 3): continue
        base = os.path.basename(name)
        lib = '.so' in base or '/lib' in '/' + name
        rank = (0 if '/bin/' in '/' + name or '/games/' in '/' + name else 1 if '/opt/' in '/' + name else 2) + (5 if lib else 0)
        out.append((rank, name, EM.get(e.machine, str(e.machine))))
    return [dict(path=n, machine=m) for _, n, m in sorted(out)]


def _desktop(members):
    return [n for n, _, _ in members if n.endswith('.desktop')]


def identify(path):
    """what a dropped file or folder is, as a dict (intake.py's JSON style)"""
    if os.path.isdir(path):
        found = []
        for root, _, files in os.walk(path):
            for fn in files:
                p = os.path.join(root, fn)
                try:
                    if os.path.islink(p) or os.path.getsize(p) < 64: continue
                    hd = _head(p, 64)
                except OSError: continue
                if hd[:4] == b'\x7fELF':
                    found.append((os.path.relpath(p, path), 0o755 if os.access(p, os.X_OK) else 0o644, hd))
        return dict(kind='folder', path=path, candidates=_candidates(found))
    b = _head(path, 64 << 20); size = os.path.getsize(path); name = os.path.basename(path).lower()
    if b[:4] == b'\x7fELF':
        full = b if size <= len(b) else open(path, 'rb').read()
        e = Elf(full, path); f = e.facts()
        # AppImage: type 2 marks itself "AI\x02" in e_ident and carries a squashfs right after the ELF runtime;
        # type 1 "AI\x01" carries an ISO 9660 image
        if full[8:11] == b'AI\x02' or (full[e.end:e.end + 4] == b'hsqs'):
            sq = full[e.end:e.end + 96]
            comp = {1: 'gzip', 2: 'lzma', 3: 'lzo', 4: 'xz', 5: 'lz4', 6: 'zstd'}.get(struct.unpack_from('<H', sq, 20)[0] if len(sq) >= 22 else 0)
            return dict(kind='appimage', path=path, appimage_type=2, runtime=f, fs='squashfs', fs_offset=e.end,
                        fs_compression=comp, route='unpack squashfs at fs_offset, then AppRun / the .desktop Exec program')
        if full[8:11] == b'AI\x01':
            return dict(kind='appimage', path=path, appimage_type=1, runtime=f, fs='iso9660', route='unpack ISO 9660, then AppRun')
        f['route'] = route(f)
        return dict(kind='elf', path=path, **f)
    if b[:8] == b'!<arch>\n':
        mem = _ar(b if size <= len(b) else open(path, 'rb').read())
        names = [m[0] for m in mem]
        if 'debian-binary' in names:
            full = b if size <= len(b) else open(path, 'rb').read()
            d = next((m for m in mem if m[0].startswith('data.tar')), None)
            out = dict(kind='deb', path=path, members=names, data=d[0] if d else None)
            if d:
                r = _decomp(d[0], full[d[1]:d[1] + d[2]])
                if r is None: out['note'] = 'zstd data member: needs Python 3.14 compression.zstd'
                else:
                    files = _tar_names(r); out['candidates'] = _candidates(files); out['desktop'] = _desktop(files); out['files'] = len(files)
            c = next((m for m in mem if m[0].startswith('control.tar')), None)
            if c:
                r = _decomp(c[0], full[c[1]:c[1] + c[2]])
                if r:
                    with tarfile.open(fileobj=r, mode='r|') as t:
                        for m in t:
                            if m.name.lstrip('./') == 'control':
                                for ln in t.extractfile(m).read().decode('utf-8', 'replace').splitlines():
                                    k, _, v = ln.partition(':')
                                    if k in ('Package', 'Version', 'Architecture', 'Depends'): out[k.lower()] = v.strip()
            return out
        return dict(kind='ar', path=path, members=names)
    if b[:4] == b'\xed\xab\xee\xdb':
        full = b if size <= len(b) else open(path, 'rb').read()
        tags, po = _rpm(full)
        out = dict(kind='rpm', path=path, **tags)
        r = _decomp('.' + tags.get('payload_compressor', ''), full[po:])
        if r is None: out['note'] = 'zstd payload: needs Python 3.14 compression.zstd'
        else:
            files = _cpio_names(r); out['candidates'] = _candidates(files); out['desktop'] = _desktop(files); out['files'] = len(files)
        return out
    if b[:4] == b'hsqs':
        return dict(kind='snap' if name.endswith('.snap') else 'squashfs', path=path, route='unpack squashfs, then meta/snap.yaml apps')
    if name.endswith('.flatpak') or name.endswith('.flatpakref'):
        # a single-file Flatpak bundle is an OSTree static delta (GVariant); recognised by name, unpacked with ostree
        return dict(kind='flatpak', path=path, route='unpack the OSTree delta (needs ostree), then files/bin')
    if b[:2] == b'#!' and (b'makeself' in b[:20000].lower() or name.endswith('.run')):
        return dict(kind='makeself', path=path, route='the archive after the shell header (offset from its script), then tar')
    if b[257:262] == b'ustar' or b[:2] == b'\x1f\x8b' or b[:6] == b'\xfd7zXZ\0' or b[:3] == b'BZh' or b[:4] == b'\x28\xb5\x2f\xfd':
        full = b if size <= len(b) else open(path, 'rb').read()
        r = _decomp(name, full)
        try:
            files = _tar_names(r) if r else None
        except tarfile.TarError:
            files = None
        if files is not None:
            return dict(kind='tar', path=path, files=len(files), candidates=_candidates(files), desktop=_desktop(files))
    return dict(kind='unknown', path=path)


# ================================================================ system calls
# name, x86-64 number, arm64 (generic) number or None, what the Linux layer does, implemented in linux/lx_sys.c
D, T, E, R, N = 'same call', 'converted', 'emulated', 'refused', 'not yet'
SYSCALLS = [
    ('read', 0, 63, D, 1), ('write', 1, 64, D, 1), ('open', 2, None, T, 1), ('close', 3, 57, D, 1),
    ('stat', 4, None, T, 1), ('fstat', 5, 80, T, 1), ('lstat', 6, None, T, 1), ('poll', 7, None, D, 1),
    ('lseek', 8, 62, D, 1), ('mmap', 9, 222, T, 1), ('mprotect', 10, 226, T, 1), ('munmap', 11, 215, T, 1),
    ('brk', 12, 214, E, 1), ('rt_sigaction', 13, 134, E, 1), ('rt_sigprocmask', 14, 135, E, 1), ('rt_sigreturn', 15, 139, E, 0),
    ('ioctl', 16, 29, T, 1), ('pread64', 17, 67, D, 1), ('pwrite64', 18, 68, D, 1), ('readv', 19, 65, D, 1),
    ('writev', 20, 66, D, 1), ('access', 21, None, D, 1), ('pipe', 22, None, D, 1), ('select', 23, None, T, 0),
    ('sched_yield', 24, 124, D, 1), ('mremap', 25, 216, E, 0), ('msync', 26, 227, T, 0), ('madvise', 28, 233, E, 1),
    ('dup', 32, 23, D, 1), ('dup2', 33, None, D, 1), ('nanosleep', 35, 101, D, 1), ('getpid', 39, 172, D, 1),
    ('socket', 41, 198, T, 0), ('connect', 42, 203, T, 0), ('clone', 56, 220, E, 0), ('fork', 57, None, D, 0),
    ('vfork', 58, None, D, 0), ('execve', 59, 221, E, 0), ('exit', 60, 93, D, 1), ('wait4', 61, 260, T, 0),
    ('kill', 62, 129, T, 0), ('uname', 63, 160, E, 1), ('fcntl', 72, 25, T, 1), ('fsync', 74, 82, D, 1),
    ('getcwd', 79, 17, D, 1), ('chdir', 80, 49, D, 1), ('rename', 82, None, D, 1), ('mkdir', 83, None, D, 1),
    ('rmdir', 84, None, D, 1), ('unlink', 87, None, D, 1), ('readlink', 89, None, E, 1), ('umask', 95, 166, D, 1),
    ('gettimeofday', 96, 169, D, 1), ('getrlimit', 97, 163, T, 1), ('sysinfo', 99, 179, E, 1), ('getuid', 102, 174, D, 1),
    ('getgid', 104, 176, D, 1), ('geteuid', 107, 175, D, 1), ('getegid', 108, 177, D, 1), ('getppid', 110, 173, D, 1),
    ('sigaltstack', 131, 132, E, 1), ('prctl', 157, 167, E, 1), ('arch_prctl', 158, None, E, 1), ('gettid', 186, 178, E, 1),
    ('time', 201, None, D, 1), ('futex', 202, 98, E, 1), ('sched_getaffinity', 204, 123, E, 1),
    ('getdents64', 217, 61, E, 1), ('set_tid_address', 218, 96, E, 1), ('clock_gettime', 228, 113, T, 1),
    ('clock_getres', 229, 114, T, 1), ('clock_nanosleep', 230, 115, T, 1), ('exit_group', 231, 94, D, 1),
    ('tgkill', 234, 131, T, 0), ('openat', 257, 56, T, 1), ('mkdirat', 258, 34, T, 1), ('newfstatat', 262, 79, T, 1),
    ('unlinkat', 263, 35, T, 1), ('renameat', 264, 38, T, 1), ('readlinkat', 267, 78, E, 1), ('faccessat', 269, 48, T, 1),
    ('ppoll', 271, 73, T, 0), ('set_robust_list', 273, 99, E, 1), ('epoll_create1', 291, 20, E, 0),
    ('dup3', 292, 24, T, 1), ('pipe2', 293, 59, T, 1), ('eventfd2', 290, 19, E, 0), ('prlimit64', 302, 261, T, 1),
    ('getrandom', 318, 278, D, 1), ('memfd_create', 319, 279, E, 0), ('statx', 332, 291, T, 0), ('rseq', 334, 293, R, 1),
    ('clone3', 435, 435, E, 0), ('faccessat2', 439, 439, T, 1),
]
# what a program that only prints and exits needs, and what a static glibc asks for before main
CORE = ['read', 'write', 'openat', 'close', 'fstat', 'lseek', 'mmap', 'munmap', 'mprotect', 'brk', 'exit', 'exit_group',
        'arch_prctl', 'set_tid_address', 'set_robust_list', 'rseq', 'prlimit64', 'uname', 'readlinkat', 'getrandom',
        'clock_gettime', 'futex', 'ioctl', 'writev', 'rt_sigaction', 'rt_sigprocmask', 'newfstatat', 'getpid']


def gen_header():
    """linux/lx_sysnr.h: the names (one id each, for lx_sys's switch) and each ABI's numbers onto them"""
    xmax = max(x for _, x, _, _, _ in SYSCALLS) + 1
    xs = ['-1'] * xmax
    for k, (n, x, _, _, _) in enumerate(SYSCALLS): xs[x] = f'LX_{n}'
    amax = max(a for _, _, a, _, _ in SYSCALLS if a is not None) + 1
    ar = ['-1'] * amax
    for n, _, a, _, _ in SYSCALLS:
        if a is not None: ar[a] = f'LX_{n}'
    rows = lambda v: ''.join(('\n    ' if k % 8 == 0 else ' ') + s + ',' for k, s in enumerate(v))
    return ('/* generated by tools/elf2mac.py gen-header from its SYSCALLS table - do not edit */\n#pragma once\n'
            'enum {' + ''.join(f'\n    LX_{n} = {k},' for k, (n, *_) in enumerate(SYSCALLS)) + f'\n    LX_COUNT = {len(SYSCALLS)}\n}};\n'
            f'#define LX_X64_COUNT {xmax}\n#define LX_A64_COUNT {amax}\n'
            'static const char *const lx_names[LX_COUNT] = {' + ''.join(f'\n    "{n}",' for n, *_ in SYSCALLS) + '\n};\n'
            '/* x86-64 system call number -> id (-1: not in the table) */\n'
            f'static const short lx_x64_ids[LX_X64_COUNT] = {{{rows(xs)}\n}};\n'
            '/* arm64 (the generic Linux numbering) -> id */\n'
            f'static const short lx_a64_ids[LX_A64_COUNT] __attribute__((unused)) = {{{rows(ar)}\n}};\n')


# ================================================================ the lift (x86-64 ELF -> C for arm64)
LX_BASE = 0x10000000000   # 1 TB: free on Apple silicon (tools/daisy64.py: 0x180000000-0xac0000000 and 64-448 GB are the system's)


class ElfImage:
    """an ELF program laid out the way pe2mac/lift_a64.py's Disc64 reads a PE: img (the image by address), base, size,
    entry (offset from base), secs, dirs. dirs are all empty: an ELF has no PE directories, so the PE-only discovery
    steps (exports, .pdata, PE relocations, SEH and C++ tables) find nothing and are skipped."""

    def __init__(self, path):
        data = open(path, 'rb').read()
        self.elf = e = Elf(data, path); self.path = path
        if e.cls != 64 or e.machine != 62: raise SystemExit(f'{path}: not an x86-64 ELF ({EM.get(e.machine, e.machine)}, {e.cls}-bit)')
        if e.interp: raise SystemExit(f'{path}: dynamically linked ({e.interp}); this slice lifts static programs (docs/LINUX.md D2)')
        loads = [p for p in e.phdrs if p['type'] == PT_LOAD]
        lo = min(p['vaddr'] for p in loads) & ~0xfff
        hi = (max(p['vaddr'] + p['memsz'] for p in loads) + 0xfff) & ~0xfff
        self.base, self.size, self.is64 = lo, hi - lo, True
        self.img = bytearray(self.size)
        for p in loads:
            r = p['vaddr'] - lo; self.img[r:r + p['filesz']] = data[p['offset']:p['offset'] + p['filesz']]
        self.entry = e.entry - lo
        ch = lambda f: (0x20000000 if f & 1 else 0) | (0x40000000 if f & 4 else 0) | (0x80000000 if f & 2 else 0)
        self.secs = [(f'load{k}', p['vaddr'] - lo, p['memsz'], p['filesz'], p['offset'], ch(p['flags'])) for k, p in enumerate(loads)]
        self.dirs = [(0, 0)] * 16
        # the code: executable sections when the file names them (a segment can also hold headers and read-only data),
        # else the executable segments
        xs = [(s['addr'] - lo, s['addr'] - lo + s['size']) for s in e.shdrs if s['flags'] & 4 and s['flags'] & 2 and s['type'] == 1]
        self.code = xs or [(p['vaddr'] - lo, p['vaddr'] - lo + p['memsz']) for p in loads if p['flags'] & 1]
        self.data = [(p['vaddr'] - lo, p['vaddr'] - lo + p['filesz']) for p in loads if not p['flags'] & 1]
        ph = next((p for p in e.phdrs if p['type'] == PT_PHDR), None)
        self.phdr = ph['vaddr'] - lo if ph else (e.phoff + loads[0]['vaddr'] - loads[0]['offset'] - lo if loads[0]['offset'] <= e.phoff else None)


def lift_classes():
    """DiscElf and LinuxLifter, built on the shared lifter (imported here: it needs capstone)"""
    sys.path.insert(0, H)
    from collections import defaultdict
    import capstone
    from capstone import x86_const as X
    from pe2mac import lift_a64 as L

    class DiscElf(L.Disc64):
        """code discovery for an ELF: the same recursive descent and jump-table reading as a 64-bit PE, seeded from
        the ELF's entry point, its function symbols, and every pointer into code its relocations or data hold"""

        def __init__(self, path, base):
            self.pe = ElfImage(path); self.elf = self.pe.elf
            self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); self.cs.detail = True
            self.insns, self.entries, self.problems = {}, set(), defaultdict(list)
            self.import_targets = ()
            self.code = self.pe.code
            self.seeds = set()
            self.relocate(base)

        def relocate(self, base):
            pe, e = self.pe, self.elf
            old = pe.base; delta = base - old
            if e.type == 3:
                # position-independent: the relocations say exactly what moves. RELA is written, not added
                # (value = base + addend), so a static-pie glibc that applies them again itself gets the same values
                rela = []
                for tag, sz in ((DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)):
                    if tag in e.dyn and sz in e.dyn:
                        o = e.off(e.dyn[tag][0])
                        if o is not None: rela += [struct.unpack_from('<QQq', e.b, o + 24 * k) for k in range(e.dyn[sz][0] // 24)]
                dynsym = {k: s for k, s in enumerate(e.symbols('.dynsym'))}
                for off, info, add in rela:
                    t, r = info & 0xffffffff, off - old
                    if t == 8:                                   # R_X86_64_RELATIVE
                        struct.pack_into('<Q', pe.img, r, (add + delta) & (2 ** 64 - 1))
                        if self.in_code(add - old): self.seeds.add(add - old)
                    elif t == 37:                                # R_X86_64_IRELATIVE: the program calls the resolver itself
                        if self.in_code(add - old): self.seeds.add(add - old)
                    elif t in (1, 6) and (info >> 32) in dynsym and dynsym[info >> 32][5]:   # R_X86_64_64 / GLOB_DAT, defined
                        v = dynsym[info >> 32][1] + (add if t == 1 else 0) + delta
                        struct.pack_into('<Q', pe.img, r, v & (2 ** 64 - 1))
                    elif t:
                        self.problems[f'relocation type {t}'].append(r)
            else:
                # fixed-address (ET_EXEC): no relocations survive linking, so pointers are found the way
                # Disc64.rebase finds them in a MinGW program without relocations: every aligned quadword in the data
                # that holds an address inside the image moves, except the tail of a string; the code's absolute
                # operands move in LinuxLifter (32-bit immediates) and Lifter.ea/rd (via self.moved)
                lo, hi, k = old, old + pe.size, 0
                for a0, a1 in pe.data:
                    for a in range(a0 & ~7, min(a1, pe.size) - 7, 8):
                        v = struct.unpack_from('<Q', pe.img, a)[0]
                        if not lo <= v < hi: continue
                        if a and 0x20 <= pe.img[a - 1] < 0x7f:
                            bs = v.to_bytes(8, 'little').rstrip(b'\0')
                            if bs and all(0x20 <= c < 0x7f for c in bs): continue
                        struct.pack_into('<Q', pe.img, a, v + delta); k += 1
                        if self.in_code(v - old): self.seeds.add(v - old)
                self.moved_pointers = k
                self.moved = (old + 0x1000, hi, delta, pe.data + pe.code)
            # function symbols, when the program kept them: leaf functions reached only through a table are found too
            for nm, val, sz, typ, bind, shn in e.symbols('.symtab'):
                if typ == 2 and val and shn and self.in_code(val - old): self.seeds.add(val - old)
            pe.base = base

        def discover(self):
            for s in sorted(self.seeds):
                self.entries.add(s); self.decode(s)
            super().discover()
            self.stats['seeds'] = len(self.seeds)

    class _Mem:
        def __init__(self, m, **kw): self._m, self._kw = m, kw
        def __getattr__(self, k): return self._kw[k] if k in self._kw else getattr(self._m, k)

    class _Op:
        def __init__(self, op, mem): self._op, self.mem = op, mem
        def __getattr__(self, k): return getattr(self._op, k)

    class LinuxLifter(L.Lifter):
        """the 64-bit lifter with the Linux ABI's two differences from Windows': `syscall` is a call into the Linux
        layer (linux/lx_sys.c), and the thread pointer is fs: (Windows' is gs:). Plus, for a fixed-address program, a
        32-bit immediate that names an address in the image moves with it."""

        def __init__(self, rw):
            super().__init__(rw, 64)
            self.precise = False   # the precise-fault bookkeeping feeds Windows exceptions; Linux signals are D2 work

        def ea(self, op, lea=False, insn=None):
            m = op.mem
            mv = getattr(self.rw, 'moved', None)
            if m.segment == X.X86_REG_FS:
                op = _Op(op, _Mem(m, segment=X.X86_REG_GS))       # the lifter's thread-pointer segment is c->fsbase
            elif mv and not m.base and not m.index and mv[0] - 0x1000 <= m.disp < mv[1]:
                op = _Op(op, _Mem(m, disp=m.disp + mv[2]))        # an absolute address in a fixed-address program
            return super().ea(op, lea, insn)

        def insn(self, rva, i):
            m = L.flow_mn(i.mnemonic)
            if m == 'syscall':
                return [self.SYNC, f'lx_syscall(c, {self.gaddr(rva + i.size)});', self.RELOAD], False
            mv = getattr(self.rw, 'moved', None)
            if mv and i.mnemonic in ('mov', 'push') and i.operands[-1].type == X.X86_OP_IMM:
                o = i.operands; v = o[-1].imm & 0xffffffff
                if mv[0] - 0x1000 <= v < mv[1] and any(a0 <= v - (mv[0] - 0x1000) < a1 for a0, a1 in mv[3]):
                    # `mov edi, offset msg`: a 32-bit address can no longer hold it, so the full register gets it
                    # (a 32-bit write zero-extends on x86-64: the program saw the same value in the whole register)
                    if i.mnemonic == 'mov' and o[0].type == X.X86_OP_REG and o[0].size == 4:
                        self.cur = i
                        return [f'{self.names[self.rname(o[0])][0]} = {L.hx64(v + mv[2])};'], False
                    if i.mnemonic == 'push':
                        self.cur = i
                        return self.push(L.hx64(v + mv[2])), False
            return super().insn(rva, i)

        def emit(self, prefix, outdir, shard_blocks=4000):
            files = super().emit(prefix, outdir, shard_blocks)
            with open(os.path.join(outdir, f'{prefix}.h'), 'a') as f:
                f.write('void lx_syscall(cpu_t *c, uint64_t next);\n')
            return files

    return DiscElf, LinuxLifter


def build(elf, out, name=None, arch='arm64'):
    """a static x86-64 Linux program -> a native Mac program at <out>/<name>"""
    if arch != 'arm64':
        raise SystemExit(f'elf2mac: --arch {arch}: this slice builds arm64 (the Intel route is in docs/LINUX.md)')
    name = name or os.path.basename(elf)
    out = os.path.abspath(out); src = os.path.join(out, 'src'); shutil.rmtree(src, ignore_errors=True); os.makedirs(src)
    DiscElf, LinuxLifter = lift_classes()
    rw = DiscElf(elf, LX_BASE); rw.discover()
    lf = LinuxLifter(rw)
    files = lf.emit('lxa', src)
    pe = rw.pe
    bad = sum(len(v) for v in lf.unimpl.values())
    print(f'{os.path.basename(elf)}: {rw.elf.kind()}, base {pe.base:#x}, {lf.stats["instructions"]} instructions in {lf.stats["blocks"]} blocks'
          + (f', moved {rw.moved_pointers} pointers' if hasattr(rw, 'moved_pointers') else '')
          + (f', {bad} not lifted: ' + ', '.join(f'{k} x{len(v)}' for k, v in sorted(lf.unimpl.items(), key=lambda kv: -len(kv[1]))[:8]) if bad else ''))
    for k, v in sorted(rw.problems.items()): print(f'  PROBLEM {k}: {len(v)}')
    open(os.path.join(src, 'image.bin'), 'wb').write(bytes(pe.img))
    with open(os.path.join(src, 'image.s'), 'w') as f:
        f.write('.section __DATA,__lximg\n.p2align 14\n.globl _lx_img_bytes\n_lx_img_bytes:\n.incbin "image.bin"\n')
    phnum, phent = rw.elf.phnum, rw.elf.phentsize
    nm = json.dumps(name)
    with open(os.path.join(src, 'lx_image.c'), 'w') as f:
        f.write('/* generated by tools/elf2mac.py - do not edit */\n#include "lx.h"\n'
                f'const lx_image lx_img_desc = {{{pe.base:#x}ull, {pe.size:#x}ull, {pe.entry + pe.base:#x}ull, '
                f'{(pe.phdr + pe.base) if pe.phdr is not None else 0:#x}ull, {phnum}, {phent}, {nm}}};\n')
    inc = ['-I', os.path.join(H, 'runtime', 'arm64'), '-I', os.path.join(H, 'linux'), '-I', src]
    # no build-machine paths in the program (debug info and __FILE__ name the folders relative to these)
    pm = [f'-ffile-prefix-map={out}=.', f'-ffile-prefix-map={H}=daisy']
    cc = ['clang', '-arch', 'arm64', '-mmacosx-version-min=14.4', '-c', '-Wno-everything'] + pm + inc
    objs = []
    jobs = [(f, ['-O2', '-fno-strict-aliasing']) for f in files] + \
           [(os.path.join(src, 'lx_image.c'), ['-O1']), (os.path.join(H, 'linux', 'lx_rt.c'), ['-O1']), (os.path.join(H, 'linux', 'lx_sys.c'), ['-O1'])]
    for f, opt in jobs:
        o = os.path.join(src, os.path.basename(f)[:-2] + '.o')
        r = subprocess.run(cc + opt + [f, '-o', o], capture_output=True, text=True)
        if r.returncode: raise SystemExit(f'elf2mac: compile {os.path.basename(f)}:\n{r.stderr[-2000:]}')
        objs.append(o)
    o = os.path.join(src, 'image.o')
    r = subprocess.run(['clang', '-arch', 'arm64', '-c', 'image.s', '-o', o], cwd=src, capture_output=True, text=True)
    if r.returncode: raise SystemExit('elf2mac: image: ' + r.stderr[-1000:])
    objs.append(o)
    exe = os.path.join(out, name)
    r = subprocess.run(['clang', '-arch', 'arm64', '-mmacosx-version-min=14.4', '-o', exe] + objs, capture_output=True, text=True)
    if r.returncode: raise SystemExit('elf2mac: link: ' + r.stderr[-2000:])
    subprocess.run(['codesign', '-s', '-', '-f', exe], capture_output=True)
    print('built', exe)
    return exe


# ================================================================ selftest
def _elf(machine=62, cls=64, etype=2, interp=None, needed=(), soname=None, pie=False, versions=None, payload=b'', ident8=b''):
    """a tiny but well-formed ELF: one PT_LOAD over the whole file, optional PT_INTERP and PT_DYNAMIC
    (strtab, DT_NEEDED, DT_SONAME, DT_FLAGS_1, .gnu.version_r), section headers (none but the null one)"""
    if cls == 32:
        b = bytearray(b'\x7fELF\x01\x01\x01\x00' + b'\0' * 8)
        b += struct.pack('<HHIIIIIHHHHHH', etype, machine, 1, 0x8048000 + 52 + 32, 52, 0, 0, 52, 32, 1, 40, 0, 0)
        b += struct.pack('<IIIIIIII', PT_LOAD, 0, 0x8048000, 0x8048000, 52 + 32, 52 + 32, 5, 0x1000)
        return bytes(b)
    strtab = bytearray(b'\0')
    def s(x):
        o = len(strtab); strtab.extend(x.encode() + b'\0'); return o
    ip = (interp.encode() + b'\0') if interp else b''
    dyn = [(DT_NEEDED, s(n)) for n in needed]
    if soname: dyn.append((DT_SONAME, s(soname)))
    if pie: dyn.append((DT_FLAGS_1, 0x08000000))
    vr = b''
    if versions:
        lib, names = versions
        lf = s(lib); aux = b''
        for k, n in enumerate(names):
            aux += struct.pack('<IHHII', 0, 0, 2 + k, s(n), 16 if k + 1 < len(names) else 0)
        vr = struct.pack('<HHIII', 1, len(names), lf, 16, 0) + aux
    nph = 1 + bool(ip) + 1
    hdr = 64 + 56 * nph
    o_ip = hdr; o_str = o_ip + len(ip); o_vr = (o_str + len(strtab) + 7) & ~7; o_dyn = (o_vr + len(vr) + 7) & ~7
    if vr: dyn += [(DT_VERNEED, o_vr), (DT_VERNEEDNUM, 1)]
    dyn = [(DT_STRTAB, o_str)] + dyn + [(0, 0)]
    dynb = b''.join(struct.pack('<qQ', t, v) for t, v in dyn)
    end = o_dyn + len(dynb)
    ph = struct.pack('<IIQQQQQQ', PT_LOAD, 5, 0, 0, 0, end + len(payload), end + len(payload), 0x1000)
    if ip: ph += struct.pack('<IIQQQQQQ', PT_INTERP, 4, o_ip, o_ip, o_ip, len(ip), len(ip), 1)
    ph += struct.pack('<IIQQQQQQ', PT_DYNAMIC, 6, o_dyn, o_dyn, o_dyn, len(dynb), len(dynb), 8)
    eh = b'\x7fELF\x02\x01\x01\x00' + (ident8 or b'\0' * 8)
    eh += struct.pack('<HHIQQQIHHHHHH', etype, machine, 1, 0x1000 if etype != 3 or pie else 0, 64, 0, 0, 64, 56, nph, 64, 0, 0)
    b = bytearray(eh + ph + ip + strtab)
    b += b'\0' * (o_vr - len(b)) + vr; b += b'\0' * (o_dyn - len(b)) + dynb
    return bytes(b) + payload


def _ar_pack(members):
    out = b'!<arch>\n'
    for n, d in members:
        out += f'{n:<16}{0:<12}{0:<6}{0:<6}{"100644":<8}{len(d):<10}`\n'.encode() + d + (b'\n' if len(d) & 1 else b'')
    return out


def _tar_pack(files, comp=''):
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode='w:' + comp) as t:
        for n, d, mode in files:
            ti = tarfile.TarInfo(n); ti.size = len(d); ti.mode = mode; t.addfile(ti, io.BytesIO(d))
    return bio.getvalue()


def _cpio_pack(files):
    out = b''
    for k, (n, d, mode) in enumerate(files + [('TRAILER!!!', b'', 0)]):
        nb = n.encode() + b'\0'
        h = b'070701' + b''.join(b'%08X' % v for v in (k + 1, mode, 0, 0, 1, 0, len(d), 0, 0, 0, 0, len(nb), 0))
        out += h + nb + b'\0' * ((4 - (110 + len(nb)) % 4) % 4) + d + b'\0' * ((4 - len(d) % 4) % 4)
    return out


def _rpm_pack(files):
    def header(tags):
        idx, store = b'', b''
        for tag, val in tags:
            idx += struct.pack('>IIII', tag, 6, len(store), 1); store += val.encode() + b'\0'
        return b'\x8e\xad\xe8\x01\0\0\0\0' + struct.pack('>II', len(tags), len(store)) + idx + store
    sig = header([]); sig += b'\0' * ((8 - len(sig) % 8) % 8)
    main = header([(1000, 'tool'), (1001, '1.0'), (1022, 'x86_64'), (1124, 'cpio'), (1125, 'gzip')])
    lead = b'\xed\xab\xee\xdb\x03\x00' + b'\0' * 90
    return lead + sig + main + gzip.compress(_cpio_pack(files))


def selftest():
    fails = []
    def arm(name, ok, got=''):
        print(('ok    ' if ok else 'FAIL  ') + name + (f'   [{got}]' if not ok else ''))
        if not ok: fails.append(name)
    d = tempfile.mkdtemp(prefix='elf2mac-')
    def put(n, b):
        p = os.path.join(d, n); open(p, 'wb').write(b); return p
    try:
        static = _elf(etype=2, payload=b'\x90' * 32)
        dyn = _elf(etype=3, interp='/lib64/ld-linux-x86-64.so.2', needed=['libSDL2-2.0.so.0', 'libGL.so.1', 'libc.so.6'],
                   pie=True, versions=('libc.so.6', ['GLIBC_2.2.5', 'GLIBC_2.34', 'GLIBC_2.17']))
        spie = _elf(etype=3, pie=True)
        so = _elf(etype=3, soname='libfoo.so.1', needed=['libc.so.6'])
        a64 = _elf(machine=183, etype=3, interp='/lib/ld-linux-aarch64.so.1', needed=['libc.so.6'], pie=True)
        i386 = _elf(cls=32, machine=3)
        musl = _elf(etype=3, interp='/lib/ld-musl-x86_64.so.1', needed=['libc.so'], pie=True)

        f = identify(put('static', static))
        arm('a static x86-64 ELF reads static, x86_64, route lift-x86_64',
            f['kind'] == 'elf' and f['type'] == 'static' and f['machine'] == 'x86_64' and f['route'] == 'lift-x86_64', f.get('type'))
        f = identify(put('game', dyn))
        arm('a dynamic PIE names its interpreter, DT_NEEDED in order, and needs sdl2+gl',
            f['type'] == 'pie' and f['interp'] == '/lib64/ld-linux-x86-64.so.2' and f['needed'] == ['libSDL2-2.0.so.0', 'libGL.so.1', 'libc.so.6']
            and f['needs'] == ['gl', 'sdl2'], f'{f["type"]} {f["needed"]} {f["needs"]}')
        arm('the newest glibc symbol version it asks for is GLIBC_2.34 (version order, not text order)',
            f.get('glibc_min') == 'GLIBC_2.34' and f.get('libc') == 'glibc', f.get('glibc_min'))
        f = identify(put('spie', spie))
        arm('a static-pie (ET_DYN, no interpreter, DF_1_PIE) reads static-pie', f['type'] == 'static-pie' and f['route'] == 'lift-x86_64', f['type'])
        f = identify(put('libfoo.so.1', so))
        arm('a shared library reads shared-library with its soname', f['type'] == 'shared-library' and f['soname'] == 'libfoo.so.1', f['type'])
        f = identify(put('a64', a64))
        arm('an arm64 ELF takes the re-link route', f['machine'] == 'arm64' and f['route'] == 'relink-arm64', f['route'])
        f = identify(put('i386', i386))
        arm('a 32-bit x86 ELF takes the 32-bit lifter route', f['cls'] == 32 and f['machine'] == 'i386' and f['route'] == 'lift-i386', f['route'])
        f = identify(put('m', musl))
        arm('a musl program reads libc musl', f.get('libc') == 'musl', f.get('libc'))
        arm('a file that is not ELF is not called ELF', identify(put('txt', b'hello world, not a program' * 4))['kind'] == 'unknown')

        # AppImage type 2: the runtime is an ELF marked AI\x02, the squashfs starts where the ELF ends
        sq = b'hsqs' + struct.pack('<IIIIHHHHHH', 1, 0, 131072, 0, 4, 17, 0, 0, 0, 0) + b'\0' * 64
        rt = _elf(etype=2, ident8=b'AI\x02\0\0\0\0\0')
        f = identify(put('Game.AppImage', rt + sq))
        arm('an AppImage (type 2) is found, its squashfs at the ELF end, xz compression read',
            f['kind'] == 'appimage' and f['fs_offset'] == len(rt) and f['fs_compression'] == 'xz', f'{f.get("kind")} {f.get("fs_offset")} {len(rt)}')
        rt2 = _elf(etype=2)
        f = identify(put('Unmarked.AppImage', rt2 + sq))
        arm('an AppImage without the AI mark is still found by the squashfs after the ELF', f['kind'] == 'appimage', f['kind'])
        prog = _elf(etype=3, interp='/lib64/ld-linux-x86-64.so.2', needed=['libSDL2-2.0.so.0', 'libc.so.6'], pie=True)
        desk = b'[Desktop Entry]\nExec=game\n'
        data = _tar_pack([('./usr/games/game', prog, 0o755), ('./usr/lib/x86_64-linux-gnu/libgame.so.1', so, 0o644),
                          ('./usr/share/applications/game.desktop', desk, 0o644)], 'xz')
        ctrl = _tar_pack([('./control', b'Package: game\nVersion: 1.0\nArchitecture: amd64\nDepends: libsdl2-2.0-0\n', 0o644)], 'gz')
        f = identify(put('game_1.0_amd64.deb', _ar_pack([('debian-binary', b'2.0\n'), ('control.tar.gz', ctrl), ('data.tar.xz', data)])))
        arm('a .deb: control fields, data.tar.xz listed, the program ranked before the library, the .desktop found',
            f['kind'] == 'deb' and f.get('package') == 'game' and f.get('architecture') == 'amd64' and f['candidates'][0]['path'] == 'usr/games/game'
            and f['desktop'] == ['usr/share/applications/game.desktop'], json.dumps(f.get('candidates')))
        f = identify(put('tool-1.0.x86_64.rpm', _rpm_pack([('./usr/bin/tool', static, 0o100755), ('./usr/share/doc/tool/README', b'x', 0o100644)])))
        arm('an .rpm: header tags read, gzip cpio payload listed, the program found',
            f['kind'] == 'rpm' and f.get('name') == 'tool' and f.get('arch') == 'x86_64' and f.get('payload_format') == 'cpio'
            and [c['path'] for c in f['candidates']] == ['usr/bin/tool'], json.dumps(f))
        f = identify(put('game-linux.tar.gz', _tar_pack([('game/bin/game.x86_64', static, 0o755), ('game/data/pak0', b'data', 0o644)], 'gz')))
        arm('a .tar.gz: the program inside is found', f['kind'] == 'tar' and [c['path'] for c in f['candidates']] == ['game/bin/game.x86_64'], json.dumps(f))
        f = identify(put('plain.tar', _tar_pack([('a/run', static, 0o755)])))
        arm('a plain .tar (ustar) is found', f['kind'] == 'tar' and len(f['candidates']) == 1, f['kind'])
        arm('a snap (squashfs) is found', identify(put('app.snap', sq))['kind'] == 'snap')
        arm('a Flatpak bundle is found by name', identify(put('app.flatpak', b'\0' * 128))['kind'] == 'flatpak')
        arm('a makeself .run installer is found', identify(put('setup.run', b'#!/bin/sh\n# This script was generated using Makeself 2.4.5\n' + b'\0' * 64))['kind'] == 'makeself')
        os.makedirs(os.path.join(d, 'folder', 'bin')); open(os.path.join(d, 'folder', 'bin', 'game'), 'wb').write(static)
        os.chmod(os.path.join(d, 'folder', 'bin', 'game'), 0o755)
        f = identify(os.path.join(d, 'folder'))
        arm('a folder: the ELF program inside is a candidate', f['kind'] == 'folder' and [c['path'] for c in f['candidates']] == ['bin/game'], json.dumps(f))

        # the system call table
        by = {n: (x, a, how, done) for n, x, a, how, done in SYSCALLS}
        xs = [x for _, x, _, _, _ in SYSCALLS]; as_ = [a for _, _, a, _, _ in SYSCALLS if a is not None]
        arm('every x86-64 number appears once and every arm64 number once', len(xs) == len(set(xs)) and len(as_) == len(set(as_)))
        known = {'read': (0, 63), 'write': (1, 64), 'close': (3, 57), 'mmap': (9, 222), 'brk': (12, 214), 'exit': (60, 93),
                 'exit_group': (231, 94), 'openat': (257, 56), 'futex': (202, 98), 'clock_gettime': (228, 113), 'arch_prctl': (158, None)}
        arm('the core numbers are Linux\'s (read 0/63, write 1/64, mmap 9/222, exit_group 231/94, openat 257/56, ...)',
            all(by[n][:2] == v for n, v in known.items()), str({n: by[n][:2] for n in known if by[n][:2] != known[n]}))
        arm('every core call a static program makes is implemented', all(by[n][3] for n in CORE), str([n for n in CORE if not by[n][3]]))
        csrc = open(os.path.join(H, 'linux', 'lx_sys.c')).read()
        import re
        cases = set(re.findall(r'case LX_([a-z0-9_]+):', csrc))
        done = {n for n, *_, dn in SYSCALLS if dn}
        arm('every call the table marks implemented has a case in linux/lx_sys.c, and no case is unmarked',
            cases == done, f'missing {sorted(done - cases)} unmarked {sorted(cases - done)}')
        hp = os.path.join(H, 'linux', 'lx_sysnr.h')
        arm('linux/lx_sysnr.h is the header this table makes (gen-header)', os.path.exists(hp) and open(hp).read() == gen_header())
        # a guard measured both ways: the case check must catch a case that is missing
        arm('the case check catches a missing case (negative control)', done != (cases - {'write'}))
        # the image adapter on a real layout: a fixed-address and a position-independent program
        e = Elf(static, 'static')
        arm('ElfImage-style facts: entry and loads read back', e.entry == 0x1000 and e.phdrs[0]['type'] == PT_LOAD)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print(f'{"PASS" if not fails else "FAIL"}: {len(fails)} failed')
    return 1 if fails else 0


def main():
    a = sys.argv[1:]
    if not a or a[0] in ('-h', '--help'): print(__doc__); return 0
    if a[0] == '--selftest': return selftest()
    if a[0] == 'gen-header':
        open(os.path.join(H, 'linux', 'lx_sysnr.h'), 'w').write(gen_header()); print('wrote linux/lx_sysnr.h'); return 0
    if a[0] == 'identify' and len(a) == 2:
        print(json.dumps(identify(a[1]))); return 0
    if a[0] == 'build' and len(a) >= 3:
        opt = lambda k, dflt=None: a[a.index(k) + 1] if k in a else dflt
        build(a[1], a[2], opt('--name'), opt('--arch', 'arm64')); return 0
    print(__doc__); return 2


if __name__ == '__main__':
    sys.exit(main())
