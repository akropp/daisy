#!/usr/bin/env python3
"""elf2mac.py: Linux programs into native Mac programs (DAISY 1.3 section D, docs/LINUX.md).

  elf2mac.py identify <file or folder>         one JSON line: what it is (ELF, AppImage, .deb, .rpm, tar, snap, ...),
                                                its machine, how it links, what it needs, and the route DAISY takes
  elf2mac.py unpack <package> <out folder>     any package identify names (AppImage, .deb, .rpm, tar.*, makeself, snap)
                                                becomes a folder (its Linux "/"); one JSON line: the folder, what was
                                                refused, and the programs in it best first ({path, score, why})
  elf2mac.py rank <folder> [name]               the programs in an unpacked folder, best first
  elf2mac.py build <elf> <out folder> [--name N] [--arch arm64] [--root <package folder>] [--kit <userland folder>]
                    [--dlopen libA.so.1,libB.so] [--no-cache]
                                                an x86-64 Linux program -> a native arm64 Mac program (a dynamic one
                                                linked at build time with its DT_NEEDED libraries from --root): its code
                                                lifted by pe2mac/lift_a64.py (the same lifter as the Windows 64-bit
                                                work), its system calls answered by linux/ (the Linux layer)
  elf2mac.py gen-header                         rewrite linux/lx_sysnr.h from SYSCALLS below
  elf2mac.py --selftest                         named arms: every format identified from tiny files made here, the
                                                system call table, the header in step with it

Nothing here runs the program's code at build time, and nothing translates at run time: the program's x86-64 code
becomes C, compiled once by clang into the Mac program."""
import sys; sys.dont_write_bytecode = True   # no .pyc cache: it records the folder the tools ran from
import os, io, re, json, hashlib, time, struct, stat, subprocess, tarfile, gzip, bz2, lzma, shutil, tempfile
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


def _ar_file(fh):
    """members of a Unix ar archive read from its headers only: [(name, offset, size)]"""
    out, o = [], 8
    fh.seek(0, 2); end = fh.tell()
    while o + 60 <= end:
        fh.seek(o); h = fh.read(60)
        nm, sz = h[:16].decode('ascii', 'replace').strip().rstrip('/'), int(h[48:58].strip() or 0)
        out.append((nm, o + 60, sz)); o += 60 + sz + (sz & 1)
    return out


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
    # Only the first 64 MB are read whole: a package or AppImage can be gigabytes, and intake.py asks this of every
    # Linux file dropped on DAISY. Archive members are listed by streaming from the file.
    b = _head(path, 64 << 20); size = os.path.getsize(path); name = os.path.basename(path).lower()
    if b[:4] == b'\x7fELF':
        # AppImage: type 2 marks itself "AI\x02" in e_ident and carries a squashfs right after the ELF runtime;
        # type 1 "AI\x01" carries an ISO 9660 image. The runtime is small, so its headers are in the head; the image
        # after it is never read here.
        e0 = Elf(b, path, end_only=True)
        with open(path, 'rb') as h: h.seek(e0.end); sq = h.read(96)
        if b[8:11] == b'AI\x02' or sq[:4] == b'hsqs':
            e = Elf(b, path); f = e.facts()
            comp = {1: 'gzip', 2: 'lzma', 3: 'lzo', 4: 'xz', 5: 'lz4', 6: 'zstd'}.get(struct.unpack_from('<H', sq, 20)[0] if len(sq) >= 22 else 0)
            return dict(kind='appimage', path=path, appimage_type=2, runtime=f, fs='squashfs', fs_offset=e.end,
                        fs_compression=comp, route='unpack squashfs at fs_offset, then AppRun / the .desktop Exec program')
        if b[8:11] == b'AI\x01':
            return dict(kind='appimage', path=path, appimage_type=1, runtime=Elf(b, path).facts(), fs='iso9660',
                        route='unpack ISO 9660, then AppRun')
        full = b if size <= len(b) else open(path, 'rb').read()   # a plain program: its section headers sit at the end
        e = Elf(full, path); f = e.facts()
        f['route'] = route(f)
        return dict(kind='elf', path=path, **f)
    if b[:8] == b'!<arch>\n':
        fh = open(path, 'rb')
        try:
            mem = _ar_file(fh)
            names = [m[0] for m in mem]
            if 'debian-binary' not in names:
                return dict(kind='ar', path=path, members=names)
            d = next((m for m in mem if m[0].startswith('data.tar')), None)
            out = dict(kind='deb', path=path, members=names, data=d[0] if d else None)
            if d:
                r = _stream(_Slice(fh, d[1], d[2]), d[0])
                if r is None: out['note'] = 'zstd data member: needs Python 3.14 compression.zstd'
                else:
                    files = _tar_names(r); out['candidates'] = _candidates(files); out['desktop'] = _desktop(files); out['files'] = len(files)
            c = next((m for m in mem if m[0].startswith('control.tar')), None)
            if c:
                r = _stream(_Slice(fh, c[1], c[2]), c[0])
                if r:
                    with tarfile.open(fileobj=r, mode='r|') as t:
                        for m in t:
                            if m.name.lstrip('./') == 'control':
                                for ln in t.extractfile(m).read().decode('utf-8', 'replace').splitlines():
                                    k, _, v = ln.partition(':')
                                    if k in ('Package', 'Version', 'Architecture', 'Depends'): out[k.lower()] = v.strip()
            return out
        finally:
            fh.close()
    if b[:4] == b'\xed\xab\xee\xdb':
        tags, po = _rpm(b)                     # the headers are in the head; the payload is streamed
        out = dict(kind='rpm', path=path, **tags)
        with open(path, 'rb') as fh:
            r = _stream(_Slice(fh, po))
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
        with open(path, 'rb') as fh:
            r = _stream(fh, name)
            try:
                files = _tar_names(r) if r else None
            except (tarfile.TarError, EOFError, OSError, lzma.LZMAError):
                files = None
        if files is not None:
            return dict(kind='tar', path=path, files=len(files), candidates=_candidates(files), desktop=_desktop(files))
    return dict(kind='unknown', path=path)


# ================================================================ unpack and rank (D1)
# A package becomes a folder that stands for the Linux file system root (a .deb's data.tar, an rpm's cpio, an AppImage's
# squashfs), and the program to run is chosen from what the package itself says starts it: a .desktop entry's Exec=,
# an AppImage's AppRun, a start script, and only then the ELF files themselves. Archives are untrusted input: no
# member is written outside the folder, an absolute symbolic link is re-aimed inside it (the folder IS "/" for the
# package), and a link that still leaves the folder is removed and listed.
_KITBIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'bin')   # DAISY.app's Resources/bin
SEVENZ = shutil.which('7zz') or next((p for p in (os.path.join(_KITBIN, '7zz'), '/opt/homebrew/bin/7zz') if os.path.isfile(p)), '/opt/homebrew/bin/7zz')   # 7-Zip, which intake.py already uses: squashfs and ISO 9660
ZSTD = next((p for p in (os.path.join(_KITBIN, 'zstd'), shutil.which('zstd') or '', '/opt/homebrew/bin/zstd') if p and os.path.isfile(p)), '')
# names of programs a package ships beside the one to run (crash reporters, sandboxes, updaters, launchers' helpers)
HELPER = ('crash', 'reporter', 'helper', 'sandbox', 'updater', 'update', 'uninstall', 'unins', 'minidump', 'breakpad',
          'crashpad', 'bwrap', 'zsync', 'xdg-', 'desktop-file', 'gdb', 'chrome_crashpad', 'test', 'bench', 'debug',
          'symbolizer', 'checker', 'diagnostic', 'unpack', 'mojosetup', 'xdg-open')
NOT_NAME = {'x86', '64', 'x86_64', 'amd64', 'x64', 'i386', 'i686', 'linux', 'appimage', 'setup', 'installer', 'run',
            'deb', 'rpm', 'tar', 'gz', 'xz', 'zst', 'bz2', 'tgz', 'snap', 'aarch64', 'arm64', 'release', 'portable', 'bin'}


class _Slice(io.RawIOBase):
    """a byte range of an open file as a readable, seekable stream (an ar member, an rpm payload, a makeself tail)"""
    def __init__(self, fh, start, size=None):
        self.fh, self.start = fh, start
        fh.seek(0, 2); end = fh.tell()
        self.size = (end - start) if size is None else min(size, end - start); self.pos = 0
    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos
    def seek(self, o, whence=0):
        self.pos = max(0, min(self.size, o if whence == 0 else self.pos + o if whence == 1 else self.size + o)); return self.pos
    def readinto(self, b):
        n = min(len(b), self.size - self.pos)
        if n <= 0: return 0
        self.fh.seek(self.start + self.pos); d = self.fh.read(n); b[:len(d)] = d; self.pos += len(d); return len(d)


def _stream(fobj, name=''):
    """a decompressing stream over fobj, chosen by magic (then name); None for zstd without Python 3.14"""
    p = fobj.tell(); hd = fobj.read(6); fobj.seek(p)
    if hd[:2] == b'\x1f\x8b' or (not hd and name.endswith('.gz')): return gzip.GzipFile(fileobj=fobj)
    if hd[:6] == b'\xfd7zXZ\0' or hd[:3] == b']\0\0': return lzma.LZMAFile(fobj)
    if hd[:3] == b'BZh': return bz2.BZ2File(fobj)
    if hd[:4] == b'\x28\xb5\x2f\xfd':
        try:
            from compression import zstd
            return zstd.ZstdFile(fobj)
        except ImportError:
            # Python before 3.14 (DAISY.app ships 3.12): the zstd program DAISY ships decompresses it as a stream.
            # Ubuntu and Debian packages hold data.tar.zst, so this is the common case, not a rare one.
            if not ZSTD: return None
            import threading
            pr = subprocess.Popen([ZSTD, '-dc', '-q'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            def feed():
                try:
                    while True:
                        b = fobj.read(1 << 20)
                        if not b: break
                        pr.stdin.write(b)
                except (BrokenPipeError, OSError): pass
                finally:
                    try: pr.stdin.close()
                    except OSError: pass
            threading.Thread(target=feed, daemon=True).start()
            return pr.stdout
    return io.BufferedReader(fobj) if isinstance(fobj, io.RawIOBase) else fobj


class _Root:
    """writes members under one folder and refuses any that would land outside it"""
    def __init__(self, root):
        self.root = os.path.realpath(root); os.makedirs(self.root, exist_ok=True)
        self.skipped, self.collisions, self.files, self.seen = [], [], 0, {}
        self.links = []

    def rel(self, name):
        n = name.replace('\\', '/').lstrip('/')
        while n.startswith('./'): n = n[2:]
        parts = [x for x in n.split('/') if x not in ('', '.')]
        if not parts or '..' in parts: return None
        low = '/'.join(parts).lower()   # a Mac disk is usually case-insensitive: two names that differ only in case collide
        prev = self.seen.setdefault(low, '/'.join(parts))
        if prev != '/'.join(parts): self.collisions.append(['/'.join(parts), prev])
        return '/'.join(parts)

    def _inside(self, p):
        rp = os.path.realpath(p)
        return rp == self.root or rp.startswith(self.root + os.sep)

    def _place(self, name):
        r = self.rel(name)
        if r is None: self.skipped.append([name, 'leaves the folder']); return None
        p = os.path.join(self.root, r)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if not self._inside(os.path.dirname(p)): self.skipped.append([name, 'its folder is a link out of the package']); return None
        if os.path.islink(p) or (os.path.exists(p) and not os.path.isdir(p)): os.unlink(p)
        return p

    def file(self, name, src, mode=0o644):
        p = self._place(name)
        if p is None: return None
        with open(p, 'wb') as o:
            if isinstance(src, (bytes, bytearray)): o.write(src)
            else: shutil.copyfileobj(src, o, 1 << 20)
        os.chmod(p, (mode & 0o777) | 0o600); self.files += 1
        return p

    def dir(self, name):
        r = self.rel(name)
        if r is None: return
        p = os.path.join(self.root, r)
        if not os.path.lexists(p): os.makedirs(p, exist_ok=True)

    def link(self, name, target):
        p = self._place(name)
        if p is None: return
        self.links.append(p); os.symlink(target, p)

    def finish(self):
        """re-aim absolute links inside the folder (it is the package's "/"), then drop any link that still leaves it"""
        self.files = 0
        for top, dirs, files in os.walk(self.root):
            for fn in dirs + files:
                p = os.path.join(top, fn)
                if not os.path.islink(p):
                    self.files += fn in files
                    continue
                t = os.readlink(p)
                if t.startswith('/'):
                    t2 = os.path.relpath(os.path.join(self.root, t.lstrip('/')), top)
                    os.unlink(p); os.symlink(t2, p)
                lex = os.path.normpath(os.path.join(top, os.readlink(p)))
                if not (lex == self.root or lex.startswith(self.root + os.sep)) or (os.path.exists(p) and not self._inside(p)):
                    self.skipped.append([os.path.relpath(p, self.root), 'link leaves the package: ' + t]); os.unlink(p)


def _untar(fobj, R):
    with tarfile.open(fileobj=fobj, mode='r|*') as t:
        for m in t:
            if m.isdir(): R.dir(m.name)
            elif m.issym(): R.link(m.name, m.linkname)
            elif m.islnk():
                r = R.rel(m.linkname)
                src = os.path.join(R.root, r) if r else None
                if src and os.path.isfile(src) and R._inside(src):
                    with open(src, 'rb') as h: R.file(m.name, h, m.mode)
                else: R.skipped.append([m.name, 'hard link to ' + m.linkname])
            elif m.isfile():
                x = t.extractfile(m)
                if x: R.file(m.name, x, m.mode)
            else: R.skipped.append([m.name, 'device or fifo'])


def _uncpio(fobj, R):
    hard = {}
    while True:
        h = fobj.read(110)
        if len(h) < 110 or h[:6] not in (b'070701', b'070702'): break
        ino, mode, nlink, fsz, nsz = int(h[6:14], 16), int(h[14:22], 16), int(h[38:46], 16), int(h[54:62], 16), int(h[94:102], 16)
        name = fobj.read(nsz)[:-1].decode('utf-8', 'replace'); fobj.read((4 - (110 + nsz) % 4) % 4)
        if name == 'TRAILER!!!': break
        data = fobj.read(fsz); fobj.read((4 - fsz % 4) % 4)
        kind = mode & 0o170000
        if kind == 0o040000: R.dir(name)
        elif kind == 0o120000: R.link(name, data.decode('utf-8', 'replace'))
        elif kind == 0o100000:
            # newc hard links: every name of the file comes with nlink > 1, the data only with the last one
            p = R.file(name, data, mode)
            if nlink > 1:
                hard.setdefault(ino, []).append(name)
                if fsz:
                    for other in hard[ino][:-1]: R.file(other, data, mode)
        else: R.skipped.append([name, 'device or fifo'])


def _rpm_payload(fh):
    """(header tags, payload offset) read from an open rpm without loading the whole file"""
    o, k = 96, 0
    while k < 2:
        fh.seek(o); h = fh.read(16)
        if h[:3] != b'\x8e\xad\xe8': raise ValueError('rpm: no header')
        n, sz = struct.unpack_from('>II', h, 8)
        end = o + 16 + 16 * n + sz
        if k == 1:
            fh.seek(0); tags, po = _rpm(fh.read(end))
            return tags, po
        o = (end + 7) & ~7; k += 1


def _makeself_size(fh):
    """the archive's length a makeself script declares (filesizes="N"), or None: a GOG installer has a zip after it"""
    import re
    fh.seek(0); m = re.search(rb'filesizes="?(\d+)', fh.read(1 << 18))
    return int(m.group(1)) if m else None


def _makeself_offset(fh):
    """where a makeself installer's archive starts: the script says how many lines it has (skip="N" / head -n N)"""
    import re
    fh.seek(0); hd = fh.read(1 << 18)
    m = re.search(rb'skip="?(\d+)"?', hd) or re.search(rb'head -n "?(\d+)"?', hd)
    if m:
        n, o = int(m.group(1)), 0
        for _ in range(n):
            o = hd.find(b'\n', o) + 1
            if o == 0: break
        if o: return o
    for mg in (b'\n\x1f\x8b\x08', b'\n\xfd7zXZ\0', b'\nBZh', b'\n\x28\xb5\x2f\xfd'):   # the first compressed stream after a line
        k = hd.find(mg)
        if k >= 0: return k + 1
    return None


def _7z(src, root, typ=None):
    if not os.path.exists(SEVENZ): raise SystemExit('elf2mac: unpack needs 7-Zip (7zz), which intake.py also uses')
    r = subprocess.run([SEVENZ, 'x', '-y', '-bd', '-o' + root] + (['-t' + typ] if typ else []) + [src], capture_output=True, text=True)
    # exit 1 is 7-Zip's warning (a link or attribute it could not set) with the files extracted: an extraction that
    # worked was wiped on it. 2 and above are errors.
    if r.returncode > 1 or (r.returncode == 1 and not os.listdir(root)):
        raise SystemExit(f'elf2mac: 7zz could not open {os.path.basename(src)}: {(r.stdout + r.stderr)[-600:]}')


def _pkg_name(path, info):
    """the package's own name, lower case: the control/rpm name, else the file name without version and machine"""
    import re
    if info.get('package') or info.get('name'): return (info.get('package') or info.get('name')).lower()
    base = os.path.basename(path.rstrip('/')).lower()
    toks = re.split(r'[-_. ]+', base)
    keep = []
    for t in toks:
        if not t or t[0].isdigit() or t in NOT_NAME or (t[0] == 'v' and t[1:2].isdigit()): break
        keep.append(t)
    return '-'.join(keep) or toks[0]


def unpack(path, out):
    """a package -> a folder (its Linux root) and the programs in it, best first (JSON like intake.py's)"""
    info = identify(path); kind = info['kind']
    if os.path.isdir(path):
        res = dict(kind=kind, path=path, root=os.path.abspath(path))
    else:
        if os.path.exists(out) and os.listdir(out): raise SystemExit(f'elf2mac: {out} is not empty')
        R = _Root(out); res = dict(kind=kind, path=path, root=R.root)
        with open(path, 'rb') as fh:
            if kind == 'appimage' and info.get('fs') == 'squashfs':
                # the squashfs starts where the ELF runtime ends; 7-Zip reads it from a file of its own
                tmp = R.root + '.squashfs'
                with open(tmp, 'wb') as o: shutil.copyfileobj(_Slice(fh, info['fs_offset']), o, 1 << 20)
                try: _7z(tmp, R.root, 'SquashFS')
                finally: os.unlink(tmp)
            elif kind == 'appimage':
                _7z(path, R.root, 'Iso')   # type 1: an ISO 9660 image with the runtime in its system area
            elif kind in ('snap', 'squashfs'):
                _7z(path, R.root, 'SquashFS')
            elif kind == 'deb':
                fh.seek(0); b = fh.read(8); o = 8
                fh.seek(0, 2); end = fh.tell()
                while o + 60 <= end:
                    fh.seek(o); h = fh.read(60)
                    nm, sz = h[:16].decode('ascii', 'replace').strip().rstrip('/'), int(h[48:58].strip() or 0)
                    if nm.startswith('data.tar'):
                        s = _stream(_Slice(fh, o + 60, sz), nm)
                        if s is None: raise SystemExit('elf2mac: zstd data member: needs Python 3.14 (compression.zstd)')
                        _untar(s, R)
                    o += 60 + sz + (sz & 1)
            elif kind == 'rpm':
                tags, po = _rpm_payload(fh)
                s = _stream(_Slice(fh, po))
                if s is None: raise SystemExit('elf2mac: zstd payload: needs Python 3.14 (compression.zstd)')
                _uncpio(s, R)
            elif kind == 'tar':
                _untar(_stream(_Slice(fh, 0), path.lower()), R)
            elif kind == 'makeself':
                o = _makeself_offset(fh)
                if o is None: raise SystemExit('elf2mac: makeself: the archive offset is not in the script')
                ms = _makeself_size(fh)
                s = _stream(_Slice(fh, o, ms) if ms else _Slice(fh, o))
                if s is None: raise SystemExit('elf2mac: makeself: zstd archive needs Python 3.14')
                _untar(s, R)
                # a GOG Linux installer: the makeself part is only the installer (mojosetup); the game is a zip appended
                # after it, its files under data/noarch/. They are unpacked into game/, which is what the installer
                # would have installed (start.sh and game/ inside it).
                import zipfile
                if zipfile.is_zipfile(path):
                    with zipfile.ZipFile(path) as z:
                        for zi in z.infolist():
                            if zi.is_dir() or not zi.filename.startswith('data/noarch/'): continue
                            with z.open(zi) as zs: R.file('game/' + zi.filename[len('data/noarch/'):], zs, (zi.external_attr >> 16) & 0o777 or 0o644)
            elif kind == 'elf':
                R.file(os.path.basename(path), fh, 0o755)
            elif kind == 'flatpak':
                raise SystemExit('elf2mac: a Flatpak bundle is an OSTree delta; unpacking it needs ostree, which macOS does not have')
            else:
                raise SystemExit(f'elf2mac: {path}: not a Linux program or package')
        R.finish()
        res.update(files=R.files, skipped=R.skipped, collisions=R.collisions)
    res['name'] = _pkg_name(path, info)
    res.update(rank(res['root'], res['name']))
    return res


# ---------------------------------------------------------------- choosing the program
PATHDIRS = ('usr/bin', 'usr/games', 'bin', 'usr/local/bin', 'usr/sbin', 'sbin', 'usr/local/games')


def _elf_info(p):
    """(machine, kind) of an ELF file, or None"""
    try:
        with open(p, 'rb') as h: hd = h.read(1 << 16)
        if hd[:4] != b'\x7fELF': return None
        e = Elf(hd, p)
        return EM.get(e.machine, f'em{e.machine}'), e.kind()
    except (OSError, ValueError, struct.error):
        return None


def _exec_tokens(line):
    """the program a .desktop Exec= line runs: field codes and env wrappers taken away"""
    import shlex
    try: toks = shlex.split(line)
    except ValueError: toks = line.split()
    toks = [t for t in toks if not (len(t) == 2 and t[0] == '%')]
    while toks and (toks[0] in ('env', '/usr/bin/env') or ('=' in toks[0] and not toks[0].startswith('/'))): toks.pop(0)
    return toks


def rank(root, name=''):
    """the programs in an unpacked package, best first: [{path, score, why, machine, type}] (paths relative to root)"""
    import re
    root = os.path.realpath(root)
    inside = lambda p: (lambda rp: rp == root or rp.startswith(root + os.sep))(os.path.realpath(p))
    elfs, scripts, desktops, byname = {}, [], [], {}
    for top, dirs, files in os.walk(root):
        for fn in files:
            p = os.path.join(top, fn)
            if not inside(p) or not os.path.isfile(p): continue
            if fn.endswith('.desktop'): desktops.append(p); continue
            try:
                with open(p, 'rb') as h: hd = h.read(4)
            except OSError: continue
            if hd == b'\x7fELF':
                rp = os.path.realpath(p)
                inf = elfs.get(rp) or _elf_info(rp)
                if inf: elfs[rp] = inf; byname.setdefault(fn, set()).add(rp); byname.setdefault(os.path.basename(rp), set()).add(rp)
            elif hd[:2] == b'#!': scripts.append(p)
    credit = {}   # real path -> (score, why)

    def give(rp, pts, why):
        if rp in elfs and pts > credit.get(rp, (0, ''))[0]: credit[rp] = (pts, why)

    def resolve(tok, here):
        """a path a script or Exec= names, as a file inside the package"""
        t0 = tok.strip('"\'')
        # "$HERE/bin/x", "${APPDIR}/x", "$(dirname "$0")/x", "${0%/*}/x": a variable in front means beside the script
        t = re.sub(r'\$\(\s*dirname[^)]*\)|\$\{0%/\*\}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$0', '', t0)
        ts = t.lstrip('/')
        if not ts or t.endswith('/'): return None
        if '/' not in t:
            tries = [os.path.join(here, ts)] + [os.path.join(root, d, ts) for d in PATHDIRS]
        elif t0.startswith('/'):
            tries = [os.path.join(root, ts), os.path.join(here, ts)]   # an absolute path is the package's own "/"
        else:
            tries = [os.path.join(here, ts), os.path.join(root, ts)]
        for c in tries:
            if os.path.isfile(c) and inside(c): return os.path.realpath(c)
        hit = byname.get(os.path.basename(t))
        return next(iter(hit)) if hit and len(hit) == 1 else None

    def follow(rp, pts, why, depth=0):
        """credit the ELF a file is, or the ELF a script runs (exec lines first, then any line naming one)"""
        if rp in elfs: give(rp, pts, why); return True
        if depth > 2 or not os.path.isfile(rp): return False
        try: txt = open(rp, 'rb').read(1 << 16).decode('utf-8', 'replace')
        except OSError: return False
        lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith('#')]
        found = False
        for want_exec in (True, False):
            for ln in lines:
                if want_exec != bool(re.match(r'(exec\b|.*\bexec\s)', ln)): continue
                for tok in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', ln):
                    if tok in ('exec', 'then', 'do', 'else') or tok.startswith('-'): continue
                    r = resolve(tok, os.path.dirname(rp))
                    if r and r != os.path.realpath(rp) and follow(r, pts - 50 * depth, why + f' (through {os.path.relpath(rp, root)})', depth + 1):
                        found = True
                if found: return True
        return found

    names = {name.lower()} if name else set()
    java_jar, runtime = [], set()
    # 1 .desktop entries: what the package says starts it
    for d in sorted(desktops):
        try: txt = open(d, encoding='utf-8', errors='replace').read(1 << 16)
        except OSError: continue
        sec, ex, typ, hidden = '', None, 'Application', False
        for ln in txt.splitlines():
            ln = ln.strip()
            if ln.startswith('['): sec = ln; continue
            if sec != '[Desktop Entry]': continue
            k, _, v = ln.partition('=')
            if k == 'Exec': ex = v
            elif k == 'Type': typ = v
            elif k in ('NoDisplay', 'Hidden') and v.lower() == 'true': hidden = True
            elif k == 'Name' and v: names.add(v.lower())
        names.add(os.path.basename(d)[:-8].lower())
        if not ex or typ != 'Application': continue
        toks = _exec_tokens(ex)
        if not toks: continue
        # "java -jar game.jar": the program is the jar, the bundled java beside it is a runtime (it was picked and
        # lifted as the game). Recorded for the caller, which refuses with that reason until the Java route exists.
        if os.path.basename(toks[0]).lower() in ('java', 'javaw') and '-jar' in toks[1:-1]:
            jar = toks[toks.index('-jar') + 1]; java_jar.append(jar)
            jr = resolve(toks[0], os.path.dirname(d))
            if jr: runtime.add(jr)
            continue
        names.add(os.path.basename(toks[0]).lower())
        r = resolve(toks[0], os.path.dirname(d))
        if r: follow(r, 1000 - (300 if hidden else 0), f'the .desktop entry {os.path.relpath(d, root)} starts it (Exec={ex.strip()})')
    # 2 AppRun: an AppImage's own start file (a script, or an ELF launcher that runs the .desktop Exec)
    ar = os.path.join(root, 'AppRun')
    if os.path.isfile(ar) and inside(ar) and os.path.realpath(ar) not in elfs:
        follow(os.path.realpath(ar), 800, 'AppRun starts it')
    # 2b a start script that runs "java ... -jar X.jar" (a game's bundled runtime): the program is the jar
    for sc in scripts:
        try: txt = open(sc, 'rb').read(1 << 16).decode('utf-8', 'replace')
        except OSError: continue
        for m in re.finditer(r'(\S*\bjavaw?)\s[^\n]*?-jar\s+["\']?([^\s"\']+\.jar)', txt):
            jp = resolve(m.group(2), os.path.dirname(sc)); jv = resolve(m.group(1), os.path.dirname(sc))
            if jp: java_jar.append(os.path.relpath(jp, root))
            if jv: runtime.add(jv)
    # 3 start scripts: shell scripts at the top or in a bin folder, named like the package or "start"/"run"/"launch"
    for s in scripts:
        rel = os.path.relpath(s, root); stem = os.path.basename(s).lower().rsplit('.', 1)[0]
        if rel.count('/') > 2 and not any(rel.startswith(d + '/') for d in PATHDIRS): continue
        named = stem in names or any(w in stem for w in ('start', 'run', 'launch', 'play')) or any(n and n in stem for n in names)
        follow(os.path.realpath(s), 600 if named else 400, 'a start script runs it')
    # 4 the ELF files themselves
    out = []
    for rp, (mach, kind) in elfs.items():
        rel = os.path.relpath(rp, root); fn = os.path.basename(rp).lower(); stem = fn.rsplit('.', 1)[0] if '.' in fn[1:] else fn
        if kind in ('shared-library', 'object', 'core') or re.search(r'\.so(\.\d+)*$', fn): continue
        pts, why = credit.get(rp, (0, ''))
        why = [why] if why else []
        if any(n and (stem == n or fn == n or stem.replace('_', '-') == n.replace(' ', '-')) for n in names):
            pts += 300; why.append('named after the package')
        elif any(n and len(n) > 2 and n in fn for n in names):
            pts += 150; why.append('its name holds the package name')
        if any(rel.startswith(d + '/') for d in PATHDIRS) or '/bin/' in '/' + rel: pts += 100; why.append('in a bin folder')
        if re.search(r'(^|/)(lib|lib64|libexec)/', rel): pts -= 200; why.append('in a library folder')
        # a helper word at the start of a word of the name (crash_reporter, chrome-sandbox), never inside one:
        # "contest", "latest" and "updatedgame" were helpers; and never in the program named after the package
        h = next((w for w in HELPER if re.search(r'(^|[^a-z0-9])' + re.escape(w), fn)), None)
        own = any(n and (stem == n or fn == n) for n in names)
        if h and not own and credit.get(rp, (0,))[0] < 800: pts -= 900; why.insert(0, f'"{h}" in its name: a helper, not the program')
        if rp in runtime: pts -= 2000; why.insert(0, 'the Java runtime a .desktop entry runs the program with')
        # the 64-bit build of a pair (game.x86 and game.x86_64 beside each other)
        if mach in ('x86_64', 'arm64'): pts += 200
        if fn == 'apprun': pts -= 500; why.insert(0, "the AppImage's launcher (it runs the .desktop program)")
        if mach not in ('x86_64', 'arm64', 'i386'): pts -= 2000; why.insert(0, f'{mach}: no route')
        sz = os.path.getsize(rp); pts += min(60, sz.bit_length() * 2)
        why.append(f'{mach} {kind}, {sz / 1048576:.1f} MB')
        out.append(dict(path=rel, score=pts, why=', '.join(why), machine=mach, type=kind))
    out.sort(key=lambda c: (-c['score'], c['path']))
    return dict(candidates=out, program=out[0]['path'] if out else None, java=java_jar,
                desktop=sorted(os.path.relpath(d, root) for d in desktops))


# ================================================================ system calls
# name, x86-64 number, arm64 (generic) number or None, what the Linux layer does, implemented in linux/lx_sys.c
D, T, E, R, N = 'same call', 'converted', 'emulated', 'refused', 'not yet'
SYSCALLS = [
    ('read', 0, 63, D, 1), ('write', 1, 64, D, 1), ('open', 2, None, T, 1), ('close', 3, 57, D, 1),
    ('stat', 4, None, T, 1), ('fstat', 5, 80, T, 1), ('lstat', 6, None, T, 1), ('poll', 7, None, D, 1),
    ('lseek', 8, 62, D, 1), ('mmap', 9, 222, T, 1), ('mprotect', 10, 226, T, 1), ('munmap', 11, 215, T, 1),
    ('brk', 12, 214, E, 1), ('rt_sigaction', 13, 134, E, 1), ('rt_sigprocmask', 14, 135, E, 1), ('rt_sigreturn', 15, 139, E, 1),
    ('ioctl', 16, 29, T, 1), ('pread64', 17, 67, D, 1), ('pwrite64', 18, 68, D, 1), ('readv', 19, 65, D, 1),
    ('writev', 20, 66, D, 1), ('access', 21, None, D, 1), ('pipe', 22, None, D, 1), ('select', 23, None, T, 1),
    ('sched_yield', 24, 124, D, 1), ('mremap', 25, 216, E, 0), ('msync', 26, 227, T, 0), ('madvise', 28, 233, E, 1),
    ('shmget', 29, 194, E, 1), ('shmat', 30, 196, E, 1), ('shmctl', 31, 195, E, 1), ('shmdt', 67, 197, E, 1), ('pselect6', 270, 72, T, 1),
    ('pause', 34, None, D, 1), ('alarm', 37, None, D, 1), ('dup', 32, 23, D, 1), ('dup2', 33, None, D, 1), ('nanosleep', 35, 101, D, 1), ('getpid', 39, 172, D, 1),
    ('socket', 41, 198, T, 0), ('connect', 42, 203, T, 0), ('clone', 56, 220, E, 1), ('fork', 57, None, D, 1),
    ('vfork', 58, None, D, 1), ('execve', 59, 221, E, 0), ('exit', 60, 93, D, 1), ('wait4', 61, 260, T, 1),
    ('kill', 62, 129, T, 1), ('uname', 63, 160, E, 1), ('fcntl', 72, 25, T, 1), ('fsync', 74, 82, D, 1),
    ('getcwd', 79, 17, D, 1), ('chdir', 80, 49, D, 1), ('rename', 82, None, D, 1), ('mkdir', 83, None, D, 1),
    ('rmdir', 84, None, D, 1), ('unlink', 87, None, D, 1), ('readlink', 89, None, E, 1), ('umask', 95, 166, D, 1),
    ('gettimeofday', 96, 169, D, 1), ('getrlimit', 97, 163, T, 1), ('sysinfo', 99, 179, E, 1), ('getuid', 102, 174, D, 1),
    ('getgid', 104, 176, D, 1), ('geteuid', 107, 175, D, 1), ('getegid', 108, 177, D, 1), ('getppid', 110, 173, D, 1),
    ('sigaltstack', 131, 132, E, 1), ('prctl', 157, 167, E, 1), ('arch_prctl', 158, None, E, 1), ('gettid', 186, 178, E, 1),
    ('time', 201, None, D, 1), ('futex', 202, 98, E, 1), ('sched_getaffinity', 204, 123, E, 1),
    ('getdents64', 217, 61, E, 1), ('set_tid_address', 218, 96, E, 1), ('clock_gettime', 228, 113, T, 1),
    ('clock_getres', 229, 114, T, 1), ('clock_nanosleep', 230, 115, T, 1), ('exit_group', 231, 94, D, 1),
    ('tgkill', 234, 131, T, 1), ('openat', 257, 56, T, 1), ('mkdirat', 258, 34, T, 1), ('newfstatat', 262, 79, T, 1),
    ('unlinkat', 263, 35, T, 1), ('renameat', 264, 38, T, 1), ('readlinkat', 267, 78, E, 1), ('faccessat', 269, 48, T, 1),
    ('ppoll', 271, 73, T, 0), ('set_robust_list', 273, 99, E, 1), ('epoll_create1', 291, 20, E, 0),
    ('dup3', 292, 24, T, 1), ('pipe2', 293, 59, T, 1), ('eventfd2', 290, 19, E, 0), ('prlimit64', 302, 261, T, 1),
    ('getrandom', 318, 278, D, 1), ('memfd_create', 319, 279, E, 0), ('statx', 332, 291, T, 0), ('rseq', 334, 293, R, 1),
    ('clone3', 435, 435, E, 1), ('faccessat2', 439, 439, T, 1),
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


# ================================================================ the build-time dynamic linker (D2)
# DAISY is the dynamic linker, at build time: the program and every library in its DT_NEEDED closure (found in the
# package folder) are laid out in one image, their relocations are applied here with symbols bound by name and
# version, and the result is lifted as one program. What ld.so does at run time and cannot be done here is left to
# the runtime as tables (linux/lx.h lx_link): IRELATIVE resolvers, DT_INIT/DT_INIT_ARRAY in dependency order, and the
# static TLS area (every module's block at a fixed offset from the thread pointer; __tls_get_addr is arithmetic).
DT_HASH, DT_SYMTAB, DT_INIT, DT_FINI, DT_INIT_ARRAY, DT_FINI_ARRAY, DT_INIT_ARRAYSZ, DT_FINI_ARRAYSZ = 4, 6, 12, 13, 25, 26, 27, 28
DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, DT_RELR, DT_RELRSZ = 32, 33, 36, 35
DT_VERSYM, DT_VERDEF, DT_VERDEFNUM = 0x6ffffff0, 0x6ffffffc, 0x6ffffffd
# what ld.so itself defines for the libraries; the runtime answers these (lx_rt.c stubs)
RUNTIME_SYMS = {'__tls_get_addr': 0}
LX_STUB_BASE = 0xfff00000000
LIBDIRS = ('lib/x86_64-linux-gnu', 'usr/lib/x86_64-linux-gnu', 'lib64', 'usr/lib64', 'lib', 'usr/lib', 'usr/local/lib')
GLIBC_SET = ('libc.so', 'libm.so', 'libpthread.so', 'libdl.so', 'librt.so', 'ld-linux', 'libstdc++.so', 'libgcc_s.so')
# a glibc set's userland libraries sit in fixed slots (name, MB), the same address in every program, so each one is
# lifted once and its compiled code reused (the lift cache, LIFT_CACHE): lifted code holds its guest addresses. The
# program and the package's own libraries go after the slots.
KIT_SLOTS = (('ld-linux-x86-64.so.2', 4), ('libc.so.6', 8), ('libm.so.6', 4), ('libgcc_s.so.1', 2), ('libstdc++.so.6', 8),
             ('libpthread.so.0', 2), ('libdl.so.2', 2), ('librt.so.1', 2), ('libresolv.so.2', 2), ('libutil.so.1', 2),
             ('libanl.so.1', 2), ('libmvec.so.1', 4), ('libnss_files.so.2', 2), ('libnss_dns.so.2', 2))
PROG_AT = LX_BASE + (64 << 20)
# libraries answered by the Mac's own (docs/LINUX.md 6): the program's calls go to a generated stub library of the same
# soname whose every function is `mov eax, LX_BRIDGE_NR + id; syscall; ret`; linux/lx_bridge.c calls the Mac
# function of that name with the SysV x86-64 arguments moved to the arm64 ones, by the classes read from the C headers
# the package was built against (in the kit). host: the Mac library's file names, looked for beside the program, in
# the FNA kit ($DAISY_FNALIBS/osx), then the usual folders; env: a variable naming the file directly.
LX_BRIDGE_NR = 0x4c580000
BRIDGES = {
    'libSDL2-2.0.so.0': dict(name='sdl2', headers=['usr/include/SDL2'], export=r'SDL_\w+', also=('libGL.so.1', 'libvulkan.so.1')),
    # OpenGL: Apple's OpenGL.framework (the context is the Mac's: SDL_GL_CreateContext makes it); glX/egl functions
    # other than their GetProcAddress have no Mac counterpart and are refused when called
    'libGL.so.1': dict(name='gl', headers=['usr/include/KHR/khrplatform.h', 'usr/include/X11/X.h', 'usr/include/X11/Xlib.h',
                                            'usr/include/X11/Xutil.h', 'usr/include/GL/gl.h', 'usr/include/GL/glext.h',
                                            'usr/include/GL/glx.h', 'usr/include/GL/glxext.h'], export=r'glX?\w+', decl='GLAPI|extern'),
    # X11: the layer's own Xlib on AppKit (linux/lx_x11.c, lx_x11mac.m). extra: functions only the layer hands out
    # (XImage's function pointers, which Xlib's macros call), with their argument classes
    'libX11.so.6': dict(name='x11', headers=['usr/include/X11/X.h', 'usr/include/X11/Xlib.h', 'usr/include/X11/Xutil.h',
                                              'usr/include/X11/extensions/XKBstr.h', 'usr/include/X11/XKBlib.h'], export=r'X\w+',
                        extra={'lx_XDestroyImage': 'ip', 'lx_XGetPixel': 'ppii', 'lx_XPutPixel': 'ippip', 'lx_XSubImage': 'ppiiuu', 'lx_XAddPixel': 'ipp'}),
    'libXext.so.6': dict(name='xext', headers=['usr/include/X11/X.h', 'usr/include/X11/Xlib.h', 'usr/include/X11/Xutil.h', 'usr/include/X11/extensions/XShm.h',
                                                'usr/include/X11/extensions/shape.h', 'usr/include/X11/extensions/Xext.h'],
                         export=r'XShm\w+|XShape\w+|XMissingExtension|XSetExtensionErrorHandler'),
    # extensions a program asks about and copes without: every function answers 0 (False, NULL), XIQueryVersion BadRequest
    'libXrender.so.1': dict(name='absent', headers=['usr/include/X11/X.h', 'usr/include/X11/Xlib.h', 'usr/include/X11/Xutil.h',
                                                      'usr/include/X11/extensions/render.h', 'usr/include/X11/extensions/Xrender.h'],
                            export=r'XRender\w+'),
    'libXi.so.6': dict(name='absent', headers=['usr/include/X11/X.h', 'usr/include/X11/Xlib.h', 'usr/include/X11/extensions/XInput.h',
                                                'usr/include/X11/extensions/XInput2.h'], export=r'XI\w+|X\w*Device\w*|XGetExtensionVersion'),
    # XCB: the same windows, events and pixels as the Xlib above, for programs that speak XCB directly
    'libxcb.so.1': dict(name='xcb', headers=['usr/include/xcb/xcb.h', 'usr/include/xcb/xproto.h'], export=r'xcb_\w+'),
    'libXrandr.so.2': dict(name='absent', headers=['usr/include/X11/X.h', 'usr/include/X11/Xlib.h', 'usr/include/X11/extensions/randr.h',
                                                    'usr/include/X11/extensions/Xrandr.h'],
                           export=r'XRR\w+'),
    'libEGL.so.1': dict(name='egl', headers=['usr/include/KHR/khrplatform.h', 'usr/include/EGL'], export=r'egl\w+', decl='EGLAPI|extern'),
    # Vulkan: MoltenVK (or a Vulkan loader) on Metal; with none on the Mac, VkResult functions answer
    # VK_ERROR_INITIALIZATION_FAILED and the GetProcAddr calls NULL, as a Linux box without a driver does
    'libvulkan.so.1': dict(name='vulkan', headers=['usr/include/vulkan/vk_platform.h', 'usr/include/vulkan/vulkan_core.h'],
                           export=r'vk\w+', decl='VKAPI_ATTR|extern'),
    # sound: the layer's own ALSA and PulseAudio (simple API) on AudioQueue (linux/lx_audio.c)
    'libasound.so.2': dict(name='alsa', headers=['usr/include/alsa'], export=r'snd_\w+'),
    'libpulse-simple.so.0': dict(name='pulse', headers=['usr/include/pulse/sample.h', 'usr/include/pulse/def.h', 'usr/include/pulse/simple.h'], export=r'pa_simple_\w+'),
    'libpulse.so.0': dict(name='pulse', headers=['usr/include/pulse/sample.h', 'usr/include/pulse/def.h', 'usr/include/pulse/error.h'], export=r'pa_\w+'),
}


def eh_targets(e):
    """landing pads: where the unwinder resumes a function to run a cleanup or a catch. Only the exception tables
    (.eh_frame's FDEs and each one's LSDA call-site table) name them, so descent from calls never reaches them. Returns
    file addresses (before the module is placed)."""
    sec = e.section('.eh_frame')
    if not sec or not sec['size']: return []
    b, out = e.b, []

    def uleb(o):
        v = s = 0
        while True:
            x = b[o]; o += 1; v |= (x & 0x7f) << s; s += 7
            if not x & 0x80: return v, o

    def sleb(o):
        v = s = 0
        while True:
            x = b[o]; o += 1; v |= (x & 0x7f) << s; s += 7
            if not x & 0x80: return (v - (1 << s) if x & 0x40 else v), o

    def ptr(o, enc, va):
        """a DW_EH_PE-encoded value at file offset o (va: its address, for pc-relative ones)"""
        if enc == 0xff: return None, o
        f = enc & 0x0f
        if f == 0x01: v, o2 = uleb(o)
        elif f == 0x09: v, o2 = sleb(o)
        else:
            fmt = {0x00: '<Q', 0x02: '<H', 0x03: '<I', 0x04: '<Q', 0x0a: '<h', 0x0b: '<i', 0x0c: '<q'}.get(f)
            if not fmt: raise ValueError(f'pointer encoding {enc:#x}')
            v = struct.unpack_from(fmt, b, o)[0]; o2 = o + struct.calcsize(fmt)
        if enc & 0x70 == 0x10: v += va
        return v & (2 ** 64 - 1), o2

    o0, end, va0, cies = sec['offset'], sec['offset'] + sec['size'], sec['addr'], {}
    o = o0
    try:
        while o + 4 <= end:
            ln = struct.unpack_from('<I', b, o)[0]
            if ln == 0: break
            if ln == 0xffffffff: return out          # 64-bit DWARF: not produced for x86-64 code
            body, nxt = o + 4, o + 4 + ln
            cid = struct.unpack_from('<I', b, body)[0]
            if cid == 0:                              # CIE: the augmentation says how FDEs encode pointers and LSDA
                p = body + 5
                q = b.index(b'\0', p); aug = b[p:q].decode('latin-1'); p = q + 1
                _, p = uleb(p); _, p = sleb(p); p = p + 1 if b[body + 4] == 1 else uleb(p)[1]
                fde_enc, lsda_enc = 0, 0xff
                if aug.startswith('z'):
                    _, p = uleb(p)
                    for ch in aug[1:]:
                        if ch == 'R': fde_enc = b[p]; p += 1
                        elif ch == 'L': lsda_enc = b[p]; p += 1
                        elif ch == 'P': pe_ = b[p]; _, p = ptr(p + 1, pe_ & 0x7f, va0 + p + 1 - o0)
                cies[o] = (aug, fde_enc, lsda_enc)
            else:                                     # FDE: the function, and its LSDA if the CIE says it has one
                cie = cies.get(body - cid)
                if cie and 'L' in cie[0]:
                    aug, fde_enc, lsda_enc = cie
                    p = body + 4
                    start, p = ptr(p, fde_enc, va0 + p - o0)
                    _, p = ptr(p, fde_enc & 0x0f, 0)
                    _, p = uleb(p)                    # augmentation data length
                    lsda, _ = ptr(p, lsda_enc, va0 + p - o0)
                    lo = e.off(lsda) if lsda else None
                    if lo is not None:
                        lsda_o = lo
                        lp_enc = b[lo]; lo += 1
                        lpstart = start
                        if lp_enc != 0xff: lpstart, lo = ptr(lo, lp_enc, lsda + lo - lsda_o)
                        tt_enc = b[lo]; lo += 1
                        if tt_enc != 0xff: _, lo = uleb(lo)
                        cs_enc = b[lo]; lo += 1
                        cs_len, lo = uleb(lo)
                        cs_end = lo + cs_len
                        while lo < cs_end:
                            _, lo = ptr(lo, cs_enc, 0); _, lo = ptr(lo, cs_enc, 0)
                            lp, lo = ptr(lo, cs_enc, 0); _, lo = uleb(lo)
                            if lp: out.append(lpstart + lp)
            o = nxt
    except (IndexError, ValueError, struct.error):
        pass                                          # a damaged table: the pads read so far are kept
    return out


# ---------------------------------------------------------------- bridges to the Mac's own libraries
# argument classes (linux/lx_bridge.c): p 64-bit or pointer, i/u 32-bit signed/unsigned, B/b 8-bit, H/h 16-bit (each
# extended: SysV leaves the upper bits of a narrow argument undefined, Apple's arm64 ABI wants them extended), f float,
# d double, c a callback (a guest function pointer, given to the Mac library as a host trampoline); v void (returns)
C_TYPES = {'Uint8': 'b', 'Sint8': 'B', 'char': 'B', 'signed char': 'B', 'unsigned char': 'b', 'Uint16': 'h', 'Sint16': 'H',
           'short': 'H', 'unsigned short': 'h', 'Uint32': 'u', 'unsigned int': 'u', 'unsigned': 'u', 'Sint32': 'i', 'int': 'i',
           'Uint64': 'p', 'Sint64': 'p', 'size_t': 'p', 'long': 'p', 'unsigned long': 'p', 'long long': 'p',
           'unsigned long long': 'p', 'intptr_t': 'p', 'uintptr_t': 'p', 'ptrdiff_t': 'p', 'float': 'f', 'double': 'd',
           'void': 'v', 'wchar_t': 'i', 'uint8_t': 'b', 'int8_t': 'B', 'uint16_t': 'h', 'int16_t': 'H', 'uint32_t': 'u',
           'int32_t': 'i', 'uint64_t': 'p', 'int64_t': 'p', 'long int': 'p', 'signed long int': 'p', 'unsigned long int': 'p',
           'long long int': 'p', 'signed long long int': 'p', 'unsigned long long int': 'p', 'signed int': 'i', 'short int': 'H',
           'unsigned short int': 'h', 'signed char': 'B', 'unsigned long long': 'p', 'bool': 'b', '_Bool': 'b',
           'ssize_t': 'p', 'off_t': 'p', 'time_t': 'p', 'pid_t': 'i', 'uid_t': 'u', 'gid_t': 'u', 'mode_t': 'u',
           'Bool': 'i', 'Status': 'i'}   # (Xlib.h #defines these two, and preprocessor lines are not read)


def struct_layouts(paths, names):
    """{struct name: (size, has floating-point member)} from clang's own record layouts, read against the program's
    Linux headers (x86-64 Linux target): how a structure passed by value travels depends on both"""
    import tempfile
    if not names: return {}
    hdr = []; inc = []
    for p in paths:
        d = p if os.path.isdir(p) else os.path.dirname(p)
        inc += ['-I', d]
        k = d.find('/usr/include')
        if k >= 0: inc += ['-I', d[:k] + '/usr/include', '-I', d[:k] + '/usr/include/x86_64-linux-gnu']
        if os.path.isdir(p):
            main = [f for f in ('SDL.h', os.path.basename(p) + '.h') if os.path.isfile(os.path.join(p, f))]
            hdr += [os.path.join(p, main[0])] if main else [os.path.join(p, f) for f in sorted(os.listdir(p)) if f.endswith('.h')]
        else: hdr.append(p)
    out = {}
    with tempfile.TemporaryDirectory() as t:
        pr = os.path.join(t, 'probe.c')
        body = ''.join(f'#include "{h}"\n' for h in hdr)
        body += ''.join(f'struct __daisy_{n} {{ {n} v; }};\nint __daisy_sz_{n} = sizeof(struct __daisy_{n});\n' for n in sorted(names))
        open(pr, 'w').write(body)
        r = subprocess.run(['clang', '-target', 'x86_64-linux-gnu', '-fsyntax-only', '-ferror-limit=0', '-w', '-D_REENTRANT',
                            '-Xclang', '-fdump-record-layouts-complete'] + inc + [pr], capture_output=True, text=True)
        cur = None; flt = False
        for ln in r.stdout.splitlines():
            m = re.search(r'\|\s*struct __daisy_(\w+)\s*$', ln)
            if m: cur, flt = m.group(1), False; continue
            if cur is None: continue
            if re.search(r'\|\s+(const\s+)?(float|double|long double)(\[\d+\])?\s+\w+\s*$', ln): flt = True
            sz = re.search(r'\[sizeof=(\d+)', ln)
            if sz and ln.strip().startswith('|'):
                out[cur] = (int(sz.group(1)), flt); cur = None
    return out


def c_api(paths, export, decl='extern'):
    """{name: (signature, why)} for every function the headers declare (paths: header files or folders of them) whose
    name matches export: signature is the return class then one class per argument; why says what the bridge cannot
    carry ('' when it can). Headers are read as data: comments and preprocessor lines dropped (both sides of an #if
    stay, so prototypes behind GL_GLEXT_PROTOTYPES count), typedefs collected (aliases, enums are int, Vulkan handles
    and pointer types are 64-bit, function pointer types are callbacks with their own return class, structures by
    value are refused), then each prototype: `[decl] type name(params) [ATTRIBUTE(...)];` (decl: extern, GLAPI,
    VKAPI_ATTR; ALSA writes none). A printf-like variadic (a format string, then ...) becomes F. (the layer formats it
    with the program's own vsnprintf); scanf-like ones and va_list are refused."""
    text = ''
    for p in paths:
        fs = [os.path.join(p, f) for f in sorted(os.listdir(p)) if f.endswith('.h')] if os.path.isdir(p) else [p]
        for f in fs: text += open(f, encoding='latin-1').read() + '\n'
    text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S); text = re.sub(r'//[^\n]*', ' ', text)
    text = re.sub(r'\\\n', ' ', text)
    text = re.sub(r'^\s*#[^\n]*', ' ', text, flags=re.M)
    # annotation macros: an all-capitals word followed by its arguments, or one that names a calling convention,
    # linkage or format (SDLCALL, DECLSPEC, GLAPIENTRY, VKAPI_CALL, SDL_PRINTF_FORMAT_STRING); a type spelled in
    # capitals (SDL_GUID, SDL_TLSID) stays
    strip = lambda s: re.sub(r'\b[A-Z][A-Z0-9_]{3,}\s*\([^()]*\)|\b[A-Z0-9_]*(?:CALL|DECLSPEC|APIENTRY|API|ATTR|PTR|FORMAT_STRING|DEPRECATED|INLINE|MALLOC|GCC_\w+)\b|\b_X[A-Z_]+\b', ' ', s)
    cbs = {n: r for r, n in re.findall(r'typedef\s+([^;{}()]*?)\(\s*(?:[A-Z_]+\s*)?\*\s*(\w+)\s*\)\s*\(', text)}
    enums = set(re.findall(r'typedef\s+enum\s*\w*\s*\{[^}]*\}\s*(\w+)\s*;', text))
    handles = set(re.findall(r'VK_DEFINE(?:_NON_DISPATCHABLE)?_HANDLE\s*\(\s*(\w+)\s*\)', text))
    structs = set(re.findall(r'typedef\s+(?:struct|union)\s*\w*\s*\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\}\s*(\w+)\s*;', text))
    # pointer typedefs written after a structure's body or in a list: } *GC;  } XkbDescRec, *XkbDescPtr;  *XOC, *XFontSet;
    for decl in re.findall(r'\}([^;{}()]*);', text) + re.findall(r'typedef\s+[^;{}()]*;', text):
        for n in re.findall(r'\*\s*(\w+)', decl): handles.add(n)
    alias = {}
    layouts = struct_layouts(paths, {n for n in structs if re.fullmatch(r'\w+', n)}) if structs else {}
    for t, n in re.findall(r'typedef\s+([\w\s]+?\**)\s*(?<=[\s*])(\w+)\s*;', text):
        alias.setdefault(n, t.strip())   # the first: X.h's client branch (XID is unsigned long) comes before the server's

    def cls(t):
        t = strip(t); t = re.sub(r'\b(const|volatile|extern|static|inline|restrict|__restrict)\b', ' ', t)
        if '*' in t or '[' in t: return 'p', ''
        kw = lambda x: ' '.join(re.sub(r'\b(struct|enum|union)\s+', ' ', x).split())   # whole words: GLenum stays GLenum
        t = kw(t)
        for _ in range(8):
            if t in C_TYPES: return C_TYPES[t], ''
            if t in handles: return 'p', ''
            # xcb's small structures by value: a cookie is one 32-bit sequence number; an iterator {data, rem, index}
            # is 16 bytes, two registers in both ABIs (Q: as a result rax:rdx -> x0:x1, as an argument two words)
            if t.endswith('_cookie_t'): return 'u', ''
            if t.endswith('_iterator_t'): return 'Q', ''
            if t in cbs:
                r, _ = cls(cbs[t]) if cbs[t].strip() != t else ('p', '')
                return ('C' if r in ('f', 'd') else 'c'), ''
            if t in enums: return 'i', ''
            if t in structs:
                # a structure of integers up to 16 bytes travels in one or two integer registers on both sides (x86-64
                # Linux and the Mac); larger ones and ones holding floats are classified differently by the two ABIs
                sz, fl = layouts.get(t, (0, True))
                if not sz: return None, f'{t} by value (its layout was not read)'
                if fl: return None, f'{t} by value (floating-point members)'
                if sz <= 8: return 'p', ''
                if sz <= 16: return 'Q', ''
                return None, f'{t} by value ({sz} bytes)'
            if t in alias:
                a = alias[t]
                if '*' in a: return 'p', ''
                t = kw(a); continue
            break
        return None, f'type {t}'

    out = {}
    pat = r'(?:^|[;}])\s*(?:(?:' + decl + r')\s+)?([^;{}()#=]*?)\b(' + export + r')\s*\(([^;{}]*?)\)\s*(?:[A-Z_]+(?:\s*\([^()]*\))?\s*)*;'
    for m in re.finditer(pat, text, re.S | re.M):
        ret, name, params = m.group(1), m.group(2), m.group(3)
        if re.search(r'\b(typedef|return|static)\b', ret) or name in out: continue
        r, why = cls(ret)
        sig, whys = [r or '?'], [why] if why else []
        ps, depth_, cur = [], 0, ''
        for ch in params:                      # commas inside a function pointer's own parameters do not split
            if ch == ',' and not depth_: ps.append(cur.strip()); cur = ''; continue
            depth_ += ch == '('; depth_ -= ch == ')'; cur += ch
        ps = ps + [cur.strip()] if params.strip() not in ('', 'void') else []
        for k, p in enumerate(ps):
            if p == '...':
                # printf-like: the argument before is the format (SDL_PRINTF_FORMAT_STRING, or a char pointer named so)
                if k and sig[-1] == 'p' and 'SCANF' not in params and re.search(r'char\s*\*\s*\w*(fmt|format)\w*\s*$', ps[k - 1]):
                    sig[-1] = 'F'; sig.append('.')
                else: whys.append('variadic')
                continue
            p = strip(p).strip()
            if '(' in p: sig.append('c'); continue               # a function pointer written out in place
            t = p if re.search(r'[\*\]]\s*$', p) or len(p.split()) == 1 or p in C_TYPES else re.sub(r'\s*\w+\s*(\[[^\]]*\])?$', lambda q: '*' if q.group(1) else '', p)
            c, why = cls(t)
            if why: whys.append(why)
            sig.append('pp' if c == 'Q' else c or '?')
        if 'va_list' in params: whys.append('va_list')
        # integers past the eighth go on the Mac's stack, packed at their natural size (lx_bridge.c); floats past v7 not
        if sum(1 for c in sig[1:] if c in 'fd') > 8: whys.append('more than 8 floating-point arguments')
        if sum(1 for c in sig[1:] if c not in 'fd.') > 16: whys.append('more than 16 integer arguments')
        out[name] = (''.join(sig), '; '.join(dict.fromkeys(whys)))
    return out


# Bridged functions that mean exactly what a C library function means: the call goes to the program's own (lifted)
# libc function, registers and stack as they are, so variadic and va_list forms are carried (they were refused)
LIBC_SAME = {'SDL_sscanf': 'sscanf', 'SDL_vsscanf': 'vsscanf', 'SDL_snprintf': 'snprintf', 'SDL_vsnprintf': 'vsnprintf',
             'SDL_asprintf': 'asprintf', 'SDL_vasprintf': 'vasprintf', 'SDL_strtol': 'strtol', 'SDL_strtoul': 'strtoul',
             'SDL_strtoll': 'strtoll', 'SDL_strtoull': 'strtoull', 'SDL_strtod': 'strtod', 'SDL_atoi': 'atoi', 'SDL_atof': 'atof',
             'SDL_qsort': 'qsort', 'SDL_bsearch': 'bsearch', 'SDL_setenv': 'setenv', 'SDL_getenv': 'getenv'}


def make_bridge(soname, spec, kit, ids, work, versions=None):
    """the stub library for a bridged soname: one exported function per name in the headers, each a system call the
    layer answers (LX_BRIDGE_NR + id). ids: the running list of (name, signature, why, library) it appends to."""
    paths = [os.path.join(r, h) for h in spec['headers'] for r in kit if os.path.exists(os.path.join(r, h))]
    if not paths: raise SystemExit(f'elf2mac: {soname} is answered by the Mac\'s {spec["name"]}, which needs its headers ({", ".join(spec["headers"])}) in the kit')
    api = c_api(paths, spec['export'], spec.get('decl', 'extern'))
    api.update({n: (sig, '') for n, sig in spec.get('extra', {}).items()})
    if not api: raise SystemExit(f'elf2mac: {soname}: no functions read from {", ".join(paths)}')
    s = ['.text']
    for nm in sorted(api):
        k = len(ids); ids.append((nm, api[nm][0], api[nm][1], spec['name']))
        s += [f'.globl {nm}', f'.type {nm},@function', f'{nm}:', f'  movl ${LX_BRIDGE_NR + k:#x}, %eax', '  syscall', '  ret']
    os.makedirs(work, exist_ok=True)
    asm, obj, so = (os.path.join(work, soname + x) for x in ('.s', '.o', ''))
    open(asm, 'w').write('\n'.join(s) + '\n')
    # the symbol versions the program's references ask for (ALSA_0.9, PULSE_0, ...): each name in its node, the rest
    # in a last one, so ld.so finds every version it checks for and binds each reference by name and version
    vs = []
    if versions:
        script = os.path.join(work, soname + '.map')
        nodes = {}
        for nm, ver in versions.items():
            if nm in api: nodes.setdefault(ver, []).append(nm)
        for ver in {v for v in versions.values()} - set(nodes): nodes[ver] = []
        open(script, 'w').write(''.join(f'{v} {{ global: {" ".join(n + ";" for n in sorted(ns))} }};\n' for v, ns in sorted(nodes.items()))
                                + 'LX_BRIDGE { global: *; };\n')
        vs = ['--version-script', script]
    for cmd in (['clang', '-target', 'x86_64-linux-gnu', '-c', asm, '-o', obj],
                [shutil.which('ld.lld') or 'ld.lld', '-shared', '-soname', soname, '--hash-style=both', '-o', so, obj] + vs):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode: raise SystemExit(f'elf2mac: bridge {soname}: {r.stderr[-1500:]}')
    return so, len(api), sum(1 for v in api.values() if v[1])


class Module:
    """one ELF in the link: where it lands (bias = final address - its own vaddr) and its symbols with versions"""

    def __init__(self, path, data):
        self.path, self.e = path, Elf(data, path)
        e = self.e
        if e.cls != 64 or e.machine != 62: raise SystemExit(f'{path}: not x86-64 ({EM.get(e.machine, e.machine)}, {e.cls}-bit)')
        loads = [p for p in e.phdrs if p['type'] == PT_LOAD]
        self.lo = min(p['vaddr'] for p in loads) & ~0xfff
        self.hi = (max(p['vaddr'] + p['memsz'] for p in loads) + 0xfff) & ~0xfff
        self.loads = loads
        self.tls = next((p for p in e.phdrs if p['type'] == PT_TLS), None)
        self.name = e.soname or os.path.basename(path)
        self.bias = None; self.tlsmod = 0; self.tpoff = 0
        self.syms = list(e.symbols('.dynsym'))
        n = len(self.syms)
        vs = e.dyn.get(DT_VERSYM, [None])[0]
        o = e.off(vs) if vs is not None else None
        self.versym = [struct.unpack_from('<H', e.b, o + 2 * k)[0] for k in range(n)] if o is not None else [1] * n
        self.vdef = {}                      # version index -> name (.gnu.version_d)
        vd = e.dyn.get(DT_VERDEF, [None])[0]; o = e.off(vd) if vd is not None else None
        for _ in range(e.dyn.get(DT_VERDEFNUM, [0])[0] if o is not None else 0):
            _, fl, ndx, cnt, _, aux, nxt = struct.unpack_from('<HHHHIII', e.b, o)
            if cnt: self.vdef[ndx] = e.dstr(struct.unpack_from('<I', e.b, o + aux)[0])
            if not nxt: break
            o += nxt
        self.vneed = {}                     # version index -> (library, name) (.gnu.version_r)
        vn = e.dyn.get(DT_VERNEED, [None])[0]; o = e.off(vn) if vn is not None else None
        for _ in range(e.dyn.get(DT_VERNEEDNUM, [0])[0] if o is not None else 0):
            _, cnt, fil, aux, nxt = struct.unpack_from('<HHIII', e.b, o)
            a = o + aux
            for _ in range(cnt):
                _, _, other, nm, an = struct.unpack_from('<IHHII', e.b, a)
                self.vneed[other] = (e.dstr(fil), e.dstr(nm)); a += an
                if not an: break
            if not nxt: break
            o += nxt

    def defs(self, name):
        """(value, size, type, version, hidden) of every definition of name here"""
        for k, (nm, val, sz, typ, bind, shn) in enumerate(self.syms):
            if nm == name and shn and bind in (1, 2, 10):
                vi = self.versym[k]
                # index 1 is the file's base version (its own name): the same as no version for binding
                yield val, sz, typ, self.vdef.get(vi & 0x7fff) if vi & 0x7fff > 1 else None, bool(vi & 0x8000)

    def rela(self):
        """(offset, type, symbol index, addend) of every dynamic relocation, RELR included"""
        e, out = self.e, []
        for tag, sz in ((DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)):
            if tag in e.dyn and sz in e.dyn:
                o = e.off(e.dyn[tag][0])
                for k in range(e.dyn[sz][0] // 24 if o is not None else 0):
                    off, info, add = struct.unpack_from('<QQq', e.b, o + 24 * k)
                    out.append((off, info & 0xffffffff, info >> 32, add))
        if DT_RELR in e.dyn and DT_RELRSZ in e.dyn:
            # packed relative relocations: an address, then bitmaps of the 63 words after it
            o, where = e.off(e.dyn[DT_RELR][0]), 0
            for k in range(e.dyn[DT_RELRSZ][0] // 8):
                w = struct.unpack_from('<Q', e.b, o + 8 * k)[0]
                if not w & 1: out.append((w, 8, 0, None)); where = w + 8
                else:
                    for b in range(63):
                        if w >> (b + 1) & 1: out.append((where + 8 * b, 8, 0, None))
                    where += 63 * 8
        return out

    def arr(self, tag, sz, img, base):
        """a pointer array (init, fini) as final addresses, read from the relocated image"""
        if tag not in self.e.dyn or sz not in self.e.dyn: return []
        a = self.e.dyn[tag][0] + self.bias - base
        return [v for v in struct.unpack_from(f'<{self.e.dyn[sz][0] // 8}Q', img, a) if v not in (0, 2 ** 64 - 1)]


class Link:
    """the program and its libraries as one image, laid out the way ElfImage lays out one ELF (Disc64's view)"""

    def __init__(self, exe, root=None, kit=None, dlopen=(), work=None, bridges=True):
        data = open(exe, 'rb').read()
        self.exe = Module(exe, data); self.elf = self.exe.e; self.path = exe
        if self.elf.type != 3: raise SystemExit(f'{exe}: a dynamic program linked at a fixed address (not PIE): not in this step')
        # the package's folder (its "/"), then the userland kit (Debian's libc6, libstdc++6, ... unpacked), searched in
        # that order: a package that ships its own copy of a library keeps it
        self.root = os.path.realpath(root or os.path.dirname(exe))
        self.roots = [self.root] + ([os.path.realpath(kit)] if kit else [])
        self.problems, self.missing = {}, []
        self.mods = [self.exe]; byname = {}
        self.bridge_ids, self.bridged = [], []
        self.work = work or tempfile.mkdtemp(prefix='elf2mac-')
        self._index()
        k = 0

        def add(n, by, dl=False):
            if bridges and n in BRIDGES:
                # answered by the Mac's own library: a stub of the same soname, never the package's file (its code
                # would need X11, ALSA, PulseAudio, a GPU driver: the things the Mac has its own of)
                want = {}
                for m in self.mods:                  # what each loaded module asks of this soname, by version
                    for k, (nm, val, sz, typ, bind, shn) in enumerate(m.syms):
                        vi = m.versym[k] & 0x7fff
                        if not shn and vi in m.vneed and m.vneed[vi][0] == n: want[nm] = m.vneed[vi][1]
                p, nfun, nref = make_bridge(n, BRIDGES[n], self.roots, self.bridge_ids, os.path.join(self.work, 'bridge'), want)
                self.bridged.append((n, BRIDGES[n]['name'], nfun, nref))
            else:
                p = self._find(n, by)
            if not p: return None
            lib = Module(p, open(p, 'rb').read()); lib.dlopened = dl; lib.bridge = n in BRIDGES and bridges; lib.bridge_name = n
            byname[n] = lib; byname[lib.name] = lib; self.mods.append(lib)
            return lib

        def closure():
            nonlocal k
            while k < len(self.mods):            # breadth first: the global scope's order, as ld.so searches it
                m = self.mods[k]; k += 1
                m.deps = []
                for n in m.e.needed:
                    if n in byname: m.deps.append(byname[n]); continue
                    lib = add(n, m)
                    if not lib: self.missing.append((n, m.name)); continue
                    m.deps.append(lib)
        closure()
        # libraries the program may dlopen: named on the command line, or found in the program's and its own
        # libraries' strings and the package's settings files, and present in the package. ld.so's dlopen then finds
        # them through the layer like the others (each is placed, shipped and lifted with every export as a seed,
        # since dlsym can return any of them)
        self.dlopened = []
        for n, why in [(n, 'asked for') for n in dlopen] + self._dlopen_names():
            if n in byname: continue
            lib = add(os.path.basename(n), self.exe, True)
            if lib: self.dlopened.append((lib.name, why)); closure()
            elif why == 'asked for': self.missing.append((n, '--dlopen'))
        # what a bridged library hands out by name at run time (SDL_GL_GetProcAddress, SDL's Vulkan loader): their stubs
        # are placed with the program even when nothing loads them (a stub needs no relocation), so a pointer to one
        # is callable
        for n in [x for m in list(self.mods) if getattr(m, 'bridge', False) for x in BRIDGES[m.bridge_name].get('also', ())]:
            if n in byname or not bridges: continue
            try: add(n, self.exe)
            except SystemExit as ex: self.problems.setdefault('bridge not added', []).append(f'{n}: {ex}')
        if self.missing:
            kit = [n for n, _ in self.missing if n.startswith(GLIBC_SET)]
            raise SystemExit('elf2mac: libraries not found in the package: ' + ', '.join(f'{n} (for {w})' for n, w in self.missing)
                             + ('; ' + ', '.join(kit) + ' come from the Linux userland kit (docs/LINUX.md D2 step 3)' if kit else ''))
        # a glibc set (docs/LINUX.md 2a): ld.so is in the closure (libc.so.6 needs it), so it is placed and lifted
        # like the others and does its own work at run time: the image keeps the files' bytes, and the relocations
        # are read only to find code. libc's private interface to ld.so (_rtld_global and the rest) is then glibc's
        # own, for whatever version the package ships.
        self.ldso = next((m for m in self.mods if m.name.startswith('ld-linux')), None)
        if self.ldso is self.exe: raise SystemExit(f'{exe}: this is ld.so itself, not a program')
        # layout: the program at LX_BASE, each library after it on a 2 MB boundary (16 KB Mac pages inside). A glibc
        # set's kit libraries go to their fixed slots and the program after them (KIT_SLOTS, the lift cache)
        at, slots, sa = (PROG_AT if self.ldso else LX_BASE), {}, LX_BASE
        for nm, mb in KIT_SLOTS: slots[nm] = (sa, mb << 20); sa += mb << 20
        for m in self.mods:
            m.slot = None
            if self.ldso and m.name in slots and m is not self.exe and m.hi - m.lo <= slots[m.name][1] and not getattr(m, 'bridge', False):
                m.slot = slots[m.name][0]; m.bias = m.slot - m.lo; continue
            m.bias = at - m.lo; at = (at + (m.hi - m.lo) + 0x1fffff) & ~0x1fffff
        self.base, self.size, self.is64 = LX_BASE, at - LX_BASE, True
        self.img = bytearray(self.size)
        for m in self.mods:
            for p in m.loads:
                r = p['vaddr'] + m.bias - self.base
                self.img[r:r + p['filesz']] = m.e.b[p['offset']:p['offset'] + p['filesz']]
        # static TLS (variant II): the program's block right below tp (its local-exec offsets assume that), then
        # each library's below the one before, in load order; module numbers count from 1 (DTPMOD64)
        off, self.tls = 0, []
        for m in self.mods:
            if not m.tls or self.ldso: continue     # glibc: ld.so lays out TLS itself
            al = max(m.tls['align'], 1)
            off = (off + m.tls['memsz'] + al - 1) // al * al
            m.tpoff = -off; self.tls.append(m); m.tlsmod = len(self.tls)
        self.tls_size = off
        self.irel, self.seeds = [], set()
        self._relocate()
        self.entry = self.elf.entry + self.exe.bias - self.base
        self.code, self.data, self.secs = [], [], []
        for m in self.mods:
            xs = [(s['addr'] + m.bias - self.base, s['addr'] + m.bias - self.base + s['size']) for s in m.e.shdrs
                  if s['flags'] & 4 and s['flags'] & 2 and s['type'] == 1]
            self.code += xs or [(p['vaddr'] + m.bias - self.base, p['vaddr'] + m.bias - self.base + p['memsz']) for p in m.loads if p['flags'] & 1]
            self.data += [(p['vaddr'] + m.bias - self.base, p['vaddr'] + m.bias - self.base + p['filesz']) for p in m.loads if not p['flags'] & 1]
            ch = lambda f: (0x20000000 if f & 1 else 0) | (0x40000000 if f & 4 else 0) | (0x80000000 if f & 2 else 0)
            self.secs += [(f'{m.name}:{k}', p['vaddr'] + m.bias - self.base, p['memsz'], p['filesz'], p['offset'], ch(p['flags']))
                          for k, p in enumerate(m.loads)]
        self.dirs = [(0, 0)] * 16
        ph = next((p for p in self.elf.phdrs if p['type'] == PT_PHDR), None)
        self.phdr = ph['vaddr'] + self.exe.bias - self.base if ph else None
        # start-up order: the program's preinit array, then each library's DT_INIT and init array, every library
        # after the ones it needs (ld.so's order); the program's own init array is its libc's to run
        order, seen = [], set()
        def visit(m):
            if id(m) in seen: return
            seen.add(id(m))
            for dd in m.deps: visit(dd)
            order.append(m)
        visit(self.exe)
        self.inits = self.exe.arr(DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, self.img, self.base) if not self.ldso else []
        for m in order:
            if m is self.exe or self.ldso: continue    # glibc: ld.so's _dl_init runs them
            if DT_INIT in m.e.dyn: self.inits.append(m.e.dyn[DT_INIT][0] + m.bias)
            self.inits += m.arr(DT_INIT_ARRAY, DT_INIT_ARRAYSZ, self.img, self.base)
        self.init_order = [m.name for m in order if m is not self.exe]
        for m in self.mods:
            # every function a module defines is a seed: a kit library is lifted once for every program that will use
            # it (so it must hold all it exports, not what this program reaches), a dlopened one answers dlsym, and ld.so
            # looks some of libc's up by name (__libc_early_init, the malloc family)
            for nm, val, sz, typ, bind, shn in list(m.e.symbols('.symtab')) + m.syms:
                if typ in (2, 10) and val and shn: self.seeds.add(val + m.bias - self.base)
            self.seeds.update(t + m.bias - self.base for t in eh_targets(m.e))
            for t, s_ in ((DT_INIT_ARRAY, DT_INIT_ARRAYSZ), (DT_FINI_ARRAY, DT_FINI_ARRAYSZ), (DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ)):
                self.seeds.update(v - self.base for v in m.arr(t, s_, self.img, self.base))
            for t in (DT_INIT, DT_FINI):
                if t in m.e.dyn: self.seeds.add(m.e.dyn[t][0] + m.bias - self.base)
        self.seeds.add(self.entry)
        # where the process starts: ld.so's entry for a glibc set (the kernel's auxv names the program to it)
        self.start = self.ldso.e.entry + self.ldso.bias - self.base if self.ldso else self.entry
        self.seeds.add(self.start)
        self.seeds = {s for s in self.seeds if any(a <= s < b for a, b in self.code)}

    def _index(self):
        self.files = {}
        for r in self.roots:
            for top, _, files in os.walk(r):
                for fn in files:
                    if '.so' in fn: self.files.setdefault(fn, []).append(os.path.join(top, fn))

    def _dlopen_names(self):
        """(name, why) of library names the program could dlopen: lib*.so* strings in the program and the package's
        own libraries, and in the package's settings files (.desktop, .conf, .ini, .cfg, .json, .xml), that name a file
        in the package or the kit"""
        pat = re.compile(rb'(?<![\w.+-])(lib[\w+-][\w.+-]*?\.so(?:\.[0-9]+)*)(?![\w.+-])')
        out, seen = [], set()
        texts = [(m.e.b, m.name) for m in self.mods if not m.name.startswith(GLIBC_SET) and not getattr(m, 'bridge', False)]
        for top, _, files in os.walk(self.root):
            for fn in files:
                p = os.path.join(top, fn)
                if fn.endswith(('.desktop', '.conf', '.ini', '.cfg', '.json', '.xml')) and os.path.isfile(p) and os.path.getsize(p) < (1 << 20):
                    texts.append((open(p, 'rb').read(), os.path.relpath(p, self.root)))
        for b, where in texts:
            for n in pat.findall(b):
                n = n.decode()
                if n in seen or not (self.files.get(n) or n in BRIDGES): continue
                seen.add(n); out.append((n, f'named in {where}'))
        return out

    def _find(self, name, by):
        """a DT_NEEDED name -> a file in the package: run paths ($ORIGIN), beside the program, the library folders"""
        dirs = []
        for rp in by.e.runpath:
            for d in (rp or '').split(':'):
                if d: dirs.append(d.replace('$ORIGIN', os.path.dirname(by.path)).replace('${ORIGIN}', os.path.dirname(by.path)))
        dirs += [os.path.dirname(by.path), os.path.dirname(self.path)] + [os.path.join(r, d) for r in self.roots for d in LIBDIRS]
        for d in dirs:
            if not d.startswith('/'): d = os.path.join(self.root, d)
            p = os.path.join(d, name)
            if os.path.isfile(p) and any(os.path.realpath(p).startswith(r) for r in self.roots): return p
        hits = [p for p in self.files.get(name, []) if os.path.isfile(p)]
        return hits[0] if hits else None

    def lookup(self, name, need=None, skip=None):
        """(module, value, size, type) of the definition the global scope gives a reference: the first module in
        load order with a matching version (a reference without a version takes the default one)"""
        for m in self.mods:
            if m is skip: continue
            for val, sz, typ, ver, hidden in m.defs(name):
                if need and ver != need: continue
                if not need and hidden: continue
                return m, val, sz, typ
        return None

    def _relocate(self):
        # a glibc set is placed, not relocated (ld.so does that at run time): the same pass then only finds code - a
        # RELATIVE target, an IRELATIVE resolver, whatever a symbol reference binds to
        only_seeds = self.ldso is not None
        def put(a, v):
            if not only_seeds: struct.pack_into('<Q', self.img, a - self.base, v & (2 ** 64 - 1))
        for m in self.mods:
            for off, t, si, add in m.rela():
                P = off + m.bias
                if t == 8:                                         # RELATIVE (add None: RELR, the addend is in place)
                    if add is None: add = struct.unpack_from('<Q', self.img, P - self.base)[0]
                    put(P, m.bias + add); self.seeds.add(m.bias + add - self.base); continue
                if t == 37:
                    if not only_seeds: self.irel.append((P, m.bias + add))
                    self.seeds.add(m.bias + add - self.base); continue
                if t == 0: continue
                if t == 7 and only_seeds:
                    # lazy binding: until its first call a PLT slot holds its own PLT entry's second instruction (push
                    # n; jmp PLT0), which ld.so moves by the bias; that is where the first call goes
                    self.seeds.add(struct.unpack_from('<Q', self.img, P - self.base)[0] + m.bias - self.base)
                S, dm, sz, typ = 0, m, 0, 0
                if si:
                    nm, val, ssz, styp, bind, shn = m.syms[si]
                    vi = m.versym[si] & 0x7fff
                    need = None if vi <= 1 else m.vdef.get(vi) if shn else (m.vneed.get(vi) or (None, None))[1]
                    if nm in RUNTIME_SYMS and not shn and not only_seeds:   # with ld.so lifted, ld.so defines them
                        S = LX_STUB_BASE + 16 * RUNTIME_SYMS[nm]; dm = None
                    else:
                        hit = self.lookup(nm, need, skip=m if t == 5 else None)
                        if hit is None and shn and styp != 6: hit = (m, val, ssz, styp)   # its own (protected/local)
                        if hit is None:
                            if bind == 2: S = 0                      # an undefined weak symbol stays 0
                            else: self.problems.setdefault('unresolved', []).append(f'{nm}{"@" + need if need else ""} (in {m.name})'); continue
                        else:
                            dm, val, sz, typ = hit
                            S = val + dm.bias if typ != 6 else val    # STT_TLS values are offsets in the TLS block
                if only_seeds:
                    if dm is not None and typ != 6 and S: self.seeds.add(S - self.base)
                    continue
                if typ == 10 and t in (1, 6, 7):                     # an ifunc: the resolver runs at start-up
                    self.irel.append((P, S)); self.seeds.add(S - self.base); continue
                if t in (1, 6, 7):
                    put(P, S + (add if t == 1 else 0))
                    if dm is not None and typ != 6: self.seeds.add(S + (add if t == 1 else 0) - self.base)
                elif t == 5:                                         # COPY: the program owns the data, initialised from the library
                    if dm is not None: self.img[P - self.base:P - self.base + sz] = self.img[S - self.base:S - self.base + sz]
                elif t == 16: put(P, dm.tlsmod if dm else 0)         # DTPMOD64
                elif t == 17: put(P, S + add)                        # DTPOFF64
                elif t == 18: put(P, (dm.tpoff if dm else 0) + S + add)   # TPOFF64
                elif t in (2, 10, 11):                               # PC32, 32, 32S (text relocations)
                    v = S + add - (P if t == 2 else 0)
                    struct.pack_into('<i' if t != 10 else '<I', self.img, P - self.base, v if t != 10 else v & 0xffffffff)
                else:
                    self.problems.setdefault(f'relocation type {t}', []).append(f'{m.name}+{off:#x}')

    def c_tables(self):
        """the lx_link tables for lx_image.c"""
        q = lambda v: f'{v & (2 ** 64 - 1):#x}ull'
        out = ['static const uint64_t lx_inits[] = {' + ', '.join(q(v) for v in self.inits) + (' 0' if not self.inits else '') + '};',
               'static const uint64_t lx_irels[][2] = {' + ', '.join(f'{{{q(p)}, {q(r)}}}' for p, r in self.irel) + ('{0, 0}' if not self.irel else '') + '};',
               'static const lx_tlsmod lx_tlsmods[] = {' + ', '.join(
                   f'{{{q(m.tls["vaddr"] + m.bias)}, {m.tls["filesz"]}ull, {m.tls["memsz"]}ull, {max(m.tls["align"], 1)}ull, {m.tpoff}ll}}'
                   for m in self.tls) + ('{0, 0, 0, 1, 0}' if not self.tls else '') + '};',
               # every module's placed range; a glibc set's libraries also carry their file (embedded: image.s), which
               # the layer gives ld.so when it opens one (linux/lx_sys.c)
               ''.join(f'extern const uint8_t lx_file_{k}[];\n' for k, m in enumerate(self.mods) if self.shipped(m)) +
               'static const lx_mod lx_mods[] = {' + ', '.join(
                   f'{{{json.dumps(m.name)}, {json.dumps(os.path.basename(m.path))}, {f"lx_file_{k}" if self.shipped(m) else "0"}, '
                   f'{len(m.e.b) if self.shipped(m) else 0}ull, {q(m.lo + m.bias)}, {q(m.hi + m.bias)}}}' for k, m in enumerate(self.mods)) + '};',
               # the bridged functions by id (LX_BRIDGE_NR + id): name, argument classes, why one cannot be carried
               # and each one's stub address, which the GetProcAddress calls hand out
               'static const lx_bridge_fn lx_bridge_fns[] = {' + ', '.join(
                   f'{{{json.dumps(n)}, {json.dumps(sig)}, {json.dumps(why)}, {json.dumps(lib)}, {q(self.stub_at().get(n, 0))}, {q(self.guest_fn(LIBC_SAME[n]) if n in LIBC_SAME else 0)}}}'
                   for n, sig, why, lib in self.bridge_ids)
               + ('{0, 0, 0, 0, 0, 0}' if not self.bridge_ids else '') + '};',
               f'static const lx_link lx_link_desc = {{{len(self.inits)}, lx_inits, {len(self.irel)}, lx_irels, {len(self.tls)}, lx_tlsmods, {self.tls_size}ull, '
               f'{q(self.ldso.bias) if self.ldso else 0}, {q(self.start + self.base)}, {len(self.mods)}, lx_mods, {len(self.bridge_ids)}, lx_bridge_fns, {q(self.guest_fn('vsnprintf'))}, {q(self.guest_fn('_dl_allocate_tls'))}, {q(self.guest_fn('malloc'))}}};']
        return '\n'.join(out) + '\n'

    def stub_at(self):
        """name -> guest address of every bridged stub function"""
        if not hasattr(self, '_stubs'):
            self._stubs = {nm: val + m.bias for m in self.mods if getattr(m, 'bridge', False)
                           for nm, val, sz, typ, bind, shn in m.syms if shn and typ == 2}
        return self._stubs

    def guest_fn(self, name):
        """the guest address the global scope gives name (0: none): libc's vsnprintf formats a bridged printf-like
        call; ld.so's _dl_allocate_tls makes TLS for a thread a Mac library created"""
        hit = self.lookup(name) if self.ldso else None
        return hit[1] + hit[0].bias if hit else 0

    def units(self):
        """(prefix, modules, cacheable): each kit library in its slot is lifted on its own (the same code for every
        program: cacheable); the program and the package's libraries are one unit"""
        out = [('lxa', [m for m in self.mods if m.slot is None], False)]
        for m in self.mods:
            if m.slot is not None: out.append((f'lk_{hashlib.sha256(m.e.b).hexdigest()[:16]}', [m], True))
        return out

    def shipped(self, m):
        """a library ld.so opens and maps at run time (a glibc set's; the program and ld.so are the kernel's to map)"""
        return self.ldso is not None and m is not self.exe and m is not self.ldso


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

        def __init__(self, path, base, only=None):
            linked = isinstance(path, Link)
            self.pe = path if linked else ElfImage(path); self.elf = self.pe.elf
            self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); self.cs.detail = True
            self.insns, self.entries, self.problems = {}, set(), defaultdict(list)
            self.import_targets = ()
            self.code = self.pe.code
            self.seeds = set()
            if linked:
                # the program and its libraries, already laid out and relocated at LX_BASE by Link
                self.seeds = set(path.seeds)
                if only:
                    # one unit of the link (a kit library lifted on its own, or the program with its package's
                    # libraries): its code and seeds only. Calls between units go through GOTs and PLTs, so through
                    # a64_go, never straight from one unit's code into another's
                    inside = lambda a: any(lo <= a < hi for lo, hi in only)
                    self.code = [(a, b) for a, b in self.code if inside(a)]
                    self.seeds = {x for x in self.seeds if inside(x)}
            else:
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
            self.entries = {e for e in self.entries if e in self.insns}   # (the program's entry, from another unit)
            self.stats['seeds'] = len(self.seeds)

        def jump_tables(self):
            """Disc64's two table shapes, plus gcc's computed goto (glibc's vfprintf: `goto *(&&base + table[i])`):
                 lea rT, [rip + T]; movsxd rX, dword ptr [rT + rI*4]; lea rB, [rip + B]; add rX, rB; jmp rX
            the entries are relative to a label B, not to the table. An ELF has no unwind table to bound the walk, so
            the index's width does (movzx from a byte: 256), and the walk stops at the first entry that leaves the code
            or lands more than 64 KB from the jump (the tables sit back to back; the next one has the same meaning)."""
            out = super().jump_tables()
            ins, base = self.insns, self.pe.base
            order = sorted(ins)
            for k, r in enumerate(order):
                i = ins[r]
                if L.flow_mn(i.mnemonic) != 'jmp' or i.operands[0].type != X.X86_OP_REG: continue
                jr, add, B, load, T = i.operands[0].reg, None, None, None, None
                for j in range(k - 1, max(-1, k - 12), -1):
                    b = ins[order[j]]; o = b.operands
                    if b.mnemonic in ('ret', 'call') or L.flow_mn(b.mnemonic) == 'jmp': break
                    if add is None:
                        if b.mnemonic == 'add' and o[0].type == X.X86_OP_REG and o[0].reg == jr and o[1].type == X.X86_OP_REG: add = o[1].reg
                    elif B is None:
                        if b.mnemonic == 'lea' and o[0].reg == add and o[1].type == X.X86_OP_MEM and o[1].mem.base == X.X86_REG_RIP:
                            B = b.address + b.size + o[1].mem.disp - base
                    elif load is None:
                        if b.mnemonic == 'movsxd' and o[0].reg == jr and o[1].type == X.X86_OP_MEM and o[1].mem.scale == 4 and not o[1].mem.disp:
                            load = o[1].mem.base
                    elif b.mnemonic == 'lea' and o[0].reg == load and o[1].type == X.X86_OP_MEM and o[1].mem.base == X.X86_REG_RIP:
                        T = b.address + b.size + o[1].mem.disp - base; break
                if T is None or T == B: continue
                for e in range(256):
                    if not 0 <= T + 4 * e <= len(self.pe.img) - 4: break
                    t = (B + struct.unpack_from('<i', self.pe.img, T + 4 * e)[0]) & 0xffffffff
                    if not self.in_code(t) or abs(t - r) > 0x10000: break
                    out.add(t); self.cases.add(t)
            out |= self.stride_targets()
            return out

        def stride_targets(self):
            """glibc's SSSE3 memmove/memcpy jump to one of 16 copy loops laid out at a fixed stride, one per source
            misalignment, with no table at all:
                 lea r9, [rip + X]; and ecx, 0xf; shl ecx, 6; add rcx, r9; jmp rcx             (X + 64 * k)
                 shl ecx, 5; lea r8d, [rcx + rcx*2]; lea rdx, [rip + X]; add rdx, r8; jmp rdx   (X + 96 * k)
            The index is the low 4 bits of an address difference, so 16 targets (fewer when an `and` says so)."""
            out, ins, base = set(), self.insns, self.pe.base
            order = sorted(ins)
            fam = lambda i, rg: re.sub(r'^[re]|[xlhdwb]$|[dwb]$', '', i.reg_name(rg)) if rg else ''   # rcx, ecx, cl -> c
            for k, r in enumerate(order):
                i = ins[r]
                if L.flow_mn(i.mnemonic) != 'jmp' or i.operands[0].type != X.X86_OP_REG: continue
                back = [ins[order[j]] for j in range(k - 1, max(-1, k - 8), -1)]
                if not back or back[0].mnemonic != 'add' or back[0].operands[1].type != X.X86_OP_REG: continue
                a0, a1 = back[0].operands[0].reg, back[0].operands[1].reg
                if a0 != i.operands[0].reg: continue
                B = idx = None; stride = mult = 0; n = 16
                for j, b in enumerate(back[1:]):
                    if b.mnemonic in ('ret', 'call') or L.flow_mn(b.mnemonic) == 'jmp': back = back[:j + 1]; break
                for b in back[1:]:                    # the base first: the shift can come before or after its lea
                    o = b.operands
                    if b.mnemonic == 'lea' and o[0].type == X.X86_OP_REG and o[1].type == X.X86_OP_MEM \
                            and o[1].mem.base == X.X86_REG_RIP and o[0].reg in (a0, a1):
                        B = b.address + b.size + o[1].mem.disp - base; idx = a1 if o[0].reg == a0 else a0; break
                for b in back[1:] if B is not None else ():
                    o = b.operands
                    if not o or o[0].type != X.X86_OP_REG: continue
                    if fam(b, o[0].reg) == fam(i, idx):
                        if b.mnemonic == 'lea' and o[1].type == X.X86_OP_MEM and o[1].mem.base == o[1].mem.index and o[1].mem.scale == 2 \
                                and not o[1].mem.disp:
                            mult = 3; idx = o[1].mem.base
                        elif b.mnemonic == 'shl' and o[1].type == X.X86_OP_IMM and not stride: stride = 1 << o[1].imm
                        elif b.mnemonic == 'and' and o[1].type == X.X86_OP_IMM and 0 < o[1].imm < 16: n = o[1].imm + 1
                if B is None or not stride: continue
                stride *= mult or 1
                for e in range(n):
                    t = B + stride * e
                    if not self.in_code(t): break
                    out.add(t); self.cases.add(t)
            return out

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
            # precise mode (the shared lifter's default) stores the registers and the instruction's address in cpu_t
            # before each access that can fault: a SIGSEGV handler then gets the exact mcontext (linux/lx_sig.c)

        def leaders(self):
            L_ = super().leaders()
            for rva, i in self.rw.insns.items():
                if L.flow_mn(i.mnemonic) == 'syscall':
                    L_.add(rva)                       # a SA_RESTART handler re-runs the syscall instruction itself
                    if rva + i.size in self.rw.insns:
                        L_.add(rva + i.size)          # a clone child, and a signal frame's return, start after it
            return L_

        RESUME_AFTER = ('div', 'idiv', 'int3', 'ud2')

        def block(self, start):
            """the shared lifter's block, plus a resume table: rt_sigreturn may send the program back to any
            instruction that can fault (retry the access) or the one after it (skip it), and to a division. On
            entry with LX_RESUME(c) set, the block jumps to that instruction's label with every register loaded from
            cpu_t (the frame's values); a normal entry pays one load and a branch not taken."""
            txt = super().block(start)
            ins, pts, r, prev = self.rw.insns, [], start, False
            while True:
                i = ins[r]; nxt = r + i.size; m = L.flow_mn(i.mnemonic)
                if r != start and (prev or self.faults(i) or m in ('div', 'idiv')): pts.append(i.address)
                prev = self.faults(i) or m in self.RESUME_AFTER
                if self.flow(i) or nxt in self.blocks or nxt not in ins: break
                r = nxt
            cases = []
            for a in pts:
                anchor = f'    /* {a:08x} '
                if txt.count(anchor) != 1: continue   # past an instruction that ended the block early
                txt = txt.replace(anchor, f'    a64r_{a:x}: __attribute__((unused));\n' + anchor)
                cases.append(f'case {a:#x}ull: goto a64r_{a:x};')
            lines = txt.split('\n')
            assert lines[0].startswith('void ') and lines[1].lstrip().startswith(self.LOAD[:20]), lines[:2]
            lines.insert(2, '    if (__builtin_expect(LX_RESUME(c) != 0, 0)) { uint64_t a64ra = LX_RESUME(c); LX_RESUME(c) = 0; '
                            f'switch (a64ra) {{ {" ".join(cases)} default: a64_trap(c, a64ra, 4); }} }}')
            return '\n'.join(lines)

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
            if L.opcode_byte(i) == 0x62:
                # EVEX (AVX-512): glibc's ifunc resolvers name these variants, so descent reaches them, but a64_cpuid
                # offers no AVX-512 and they are never chosen; one the shared lifter would half-translate (zmm has no
                # register slot) becomes a stop instead
                raise L.Unlifted(f'{i.mnemonic}: EVEX')
            if i.mnemonic in ('rdsspq', 'rdsspd', 'incsspq', 'incsspd'):
                # CET shadow-stack hints (libgcc's unwinder reads the shadow-stack pointer): on a CPU without CET they
                # are NOPs that leave the register as it was (0, set just before), which says "no shadow stack"
                self.cur = i
                return [], False
            if m == 'syscall':
                # nonzero: a signal frame was built or rt_sigreturn restored the registers; c->eip says where to go
                return [self.SYNC, f'if (lx_syscall(c, {self.gaddr(rva + i.size)})) {{ MUSTTAIL return a64_go(c); }}', self.RELOAD], False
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
                f.write('#include "lx_cpu.h"\n')
            return files

    return DiscElf, LinuxLifter


LIFT_CACHE = os.environ.get('DAISY_LIFT_CACHE') or os.path.expanduser('~/Library/Caches/DAISY/linux-lift')
CFLAGS_LIFT = ['-O2', '-fno-strict-aliasing']


def lift_fingerprint():
    """what lifted code depends on besides the library's own bytes: the lifter, the headers the C includes, the code
    that finds and seeds it here, the compiler and its flags. A change to any of them is a different cache key."""
    import inspect
    h = hashlib.sha256()
    for p in [os.path.join(H, 'pe2mac', 'lift_a64.py'), os.path.join(H, 'linux', 'lx_cpu.h')] + \
             sorted(os.path.join(H, 'runtime', 'arm64', f) for f in os.listdir(os.path.join(H, 'runtime', 'arm64')) if f.endswith('.h')):
        h.update(open(p, 'rb').read())
    for f in (lift_classes, eh_targets, Elf, Module, Link):
        h.update(inspect.getsource(f).encode())
    h.update(subprocess.run(['clang', '--version'], capture_output=True, text=True).stdout.encode())
    h.update(' '.join(CFLAGS_LIFT).encode())
    return h.hexdigest()


# ---------------------------------------------------------------- the userland kit a package does not carry (D2 1a)
# A Linux program links glibc, libgcc and libstdc++ from the system it runs on; a download rarely carries them. These
# are Debian 13's (trixie) runtime packages, pinned by SHA-256 (and SHA-1, snapshot.debian.org's permanent address for
# a file), fetched once into the user's cache and unpacked there. Licences: glibc LGPL-2.1+, libgcc and libstdc++ GPL-3
# with the GCC Runtime Library Exception; the sources are Debian's packages of the same versions (docs/LINUX.md 2a).
USERLAND = (
    ('libc6_2.41-12+deb13u5_amd64.deb', 'pool/main/g/glibc/', 'b59b0625cd1a791375d40dab23a4d5d3d0641e3d0a773501becdc3725b7f99cf', '2814165ecd61dee3d64ca4dedfbe47fc9da5e3d1'),
    ('libgcc-s1_14.2.0-19_amd64.deb', 'pool/main/g/gcc-14/', '3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150', 'bdc0b54ff7f971ecd56ae54aea604d2ab0e47aaf'),
    ('libstdc++6_14.2.0-19_amd64.deb', 'pool/main/g/gcc-14/', 'ab1fa05837aa7a92aae748fd07a18a35f7d18bb4a71c4724fe2bbf0e32089de0', '88eff3277c2e74be3878264096b958aab6ed33dd'),
)
KIT_DIR = os.environ.get('DAISY_LINUX_KIT') or os.path.expanduser('~/Library/Caches/DAISY/linux-kit/debian13')


def userland_kit(where=None, fetch=None):
    """the unpacked userland kit (a Linux "/" holding the USERLAND packages), fetched and checked on first use;
    fetch(url) -> bytes is for the selftest"""
    import urllib.request
    where = where or KIT_DIR; done = os.path.join(where, '.daisy-kit')
    want = '\n'.join(f for f, _, _, _ in USERLAND)
    if os.path.exists(done) and open(done).read() == want: return where
    def get(url):
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'DAISY'}), timeout=120) as r: return r.read()
    fetch = fetch or get
    os.makedirs(where, exist_ok=True)
    for f, pool, sha256, sha1 in USERLAND:
        data, tried = None, []
        for url in (f'https://deb.debian.org/debian/{pool}{f}', f'https://snapshot.debian.org/file/{sha1}'):
            try: b = fetch(url)
            except Exception as e: tried.append(f'{url}: {e}'); continue
            if hashlib.sha256(b).hexdigest() == sha256: data = b; break
            tried.append(f'{url}: not the pinned file (SHA-256 differs)')
        if data is None: raise SystemExit(f'elf2mac: the Linux userland kit could not be fetched: {f} ({"; ".join(tried)})')
        t = tempfile.mkdtemp(prefix='daisy-kit.')
        try:
            deb = os.path.join(t, f); open(deb, 'wb').write(data)
            r = unpack(deb, os.path.join(t, 'root'))
            shutil.copytree(r['root'], where, symlinks=True, dirs_exist_ok=True)
        finally: shutil.rmtree(t, ignore_errors=True)
        print(f'elf2mac: userland kit: {f} fetched and checked')
    open(done, 'w').write(want); return where


# ---------------------------------------------------------------- Linux plug-ins (linux/plug/lxplug.c)
def plugscan(path):
    """the Linux VST 2 plug-ins below path: x86-64 ELF shared objects that export VSTPluginMain"""
    files = [path] if os.path.isfile(path) else [os.path.join(t, f) for t, _, fs in os.walk(path) for f in sorted(fs)]
    out = []
    for p in files:
        if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > (512 << 20): continue
        try:
            with open(p, 'rb') as h: hd = h.read(20)
            if hd[:4] != b'\x7fELF' or hd[4] != 2 or struct.unpack_from('<HH', hd, 16) != (3, 62): continue
            if b'VSTPluginMain\x00' in open(p, 'rb').read(): out.append(p)
        except OSError: continue
    return out


def plugslot(helper, so_name, out):
    """a copy of the prebuilt Linux plug-in helper with the plug-in's file name in its slot"""
    b = bytearray(open(helper, 'rb').read()); mark = b'DAISY-LXPLUG-SLOT\x00'; k = b.find(mark)
    nm = so_name.encode()
    if k < 0 or b.find(mark, k + 1) >= 0: raise SystemExit(f'elf2mac: {helper} has no single plug-in slot')
    if len(nm) >= 256 or b'/' in nm: raise SystemExit(f'elf2mac: plug-in file name {so_name!r} does not fit the slot')
    if any(b[k + len(mark):k + 256]): raise SystemExit(f'elf2mac: {helper}: the slot is not 256 bytes of data')
    b[k:k + 256] = nm + bytes(256 - len(nm)); open(out, 'wb').write(b); os.chmod(out, 0o755)


def build(elf, out, name=None, arch='arm64', root=None, kit=None, dlopen=(), cache=True):
    """an x86-64 Linux program -> a native Mac program at <out>/<name>: static as it is, dynamic linked at build time
    with the libraries its DT_NEEDED names, found in root (the unpacked package; default: the program's folder) and
    then kit (the Linux userland kit); a glibc set's kit libraries come from the lift cache when they were lifted before"""
    # The lifted program is C (lift_a64.py) over portable runtime headers: compiled for this Mac's processor. On an
    # Intel Mac the same C is compiled for x86-64 (the Linux system calls and libraries are still rewritten onto the
    # Mac's, nothing runs the Linux code as it was)
    if arch not in ('arm64', 'x86_64'):
        raise SystemExit(f'elf2mac: --arch {arch}: arm64 or x86_64')
    name = name or os.path.basename(elf)
    out = os.path.abspath(out); src = os.path.join(out, 'src'); shutil.rmtree(src, ignore_errors=True); os.makedirs(src)
    DiscElf, LinuxLifter = lift_classes()
    with open(elf, 'rb') as h: hd = h.read(1 << 20)
    dyn = any(p['type'] == PT_INTERP for p in Elf(hd, elf, end_only=True).phdrs)
    try: link = Link(elf, root, kit, dlopen, work=os.path.join(src, 'work')) if dyn else None
    except SystemExit as ex:
        # glibc and the GCC runtime the package does not carry: the pinned userland kit, then the same link again
        if kit or 'come from the Linux userland kit' not in str(ex): raise
        kit = userland_kit(); print(f'elf2mac: glibc from the userland kit ({kit})')
        link = Link(elf, root, kit, dlopen, work=os.path.join(src, 'work'))
    if link:
        print(f'linked: {", ".join(f"{m.name} at {m.bias + m.lo:#x}" for m in link.mods)}; init order {link.init_order}; '
              f'{len(link.inits)} start-up functions, {len(link.irel)} IRELATIVE, TLS {link.tls_size} bytes in {len(link.tls)} modules')
        for n, why in link.dlopened: print(f'  dlopen: {n} ({why})')
        for n, what, nfun, nref in link.bridged: print(f'  bridged: {n} -> the Mac\'s {what} ({nfun} functions, {nref} refused by name: variadic, structures by value)')
        for k, v in sorted(link.problems.items()):
            print(f'  PROBLEM {k}: {len(v)}: ' + ', '.join(map(str, v[:12])))
    inc = ['-I', os.path.join(H, 'runtime', 'arm64'), '-I', os.path.join(H, 'linux')]
    # no build-machine paths in the program (debug info and __FILE__ name the folders relative to these)
    pm = [f'-ffile-prefix-map={out}=.', f'-ffile-prefix-map={H}=daisy']
    cc = ['clang', '-arch', arch, '-mmacosx-version-min=14.4', '-c', '-Wno-everything'] + pm + inc

    def compile_(f, opt, extra=()):
        o = f[:-2] + '.o'
        r = subprocess.run(cc + list(extra) + opt + [f, '-o', o], capture_output=True, text=True)
        if r.returncode: raise SystemExit(f'elf2mac: compile {os.path.basename(f)}:\n{r.stderr[-2000:]}')
        return o

    fp = lift_fingerprint() if link and cache else None
    lifted, prefixes, pe = [], [], None
    for prefix, mods, cacheable in (link.units() if link else [('lxa', None, False)]):
        prefixes.append(prefix)
        udir = os.path.join(src, prefix); os.makedirs(udir)
        cdir = None
        if cacheable and fp:
            m = mods[0]
            cdir = os.path.join(LIFT_CACHE, hashlib.sha256(f'{fp} {arch} {hashlib.sha256(m.e.b).hexdigest()} {m.slot:#x}'.encode()).hexdigest()[:32])
            meta = os.path.join(cdir, 'unit.json')
            if os.path.isfile(meta):
                info = json.load(open(meta))
                lifted += [os.path.join(cdir, f) for f in info['objects']]
                print(f'{m.name}: lifted code from the cache ({info["instructions"]} instructions in {info["blocks"]} blocks)')
                continue
        t0 = time.time()
        only = [(m.lo + m.bias - LX_BASE, m.hi + m.bias - LX_BASE) for m in mods] if link else None
        rw = DiscElf(link or elf, LX_BASE, only=only); rw.discover()
        pe = rw.pe
        lf = LinuxLifter(rw)
        files = lf.emit(prefix, udir)
        bad = sum(len(v) for v in lf.unimpl.values())
        what = ', '.join(m.name for m in mods) if link else os.path.basename(elf)
        print(f'{what}: {rw.elf.kind() if not link else "unit " + prefix}, base {LX_BASE:#x}, {lf.stats["instructions"]} instructions in {lf.stats["blocks"]} blocks'
              + (f', moved {rw.moved_pointers} pointers' if hasattr(rw, 'moved_pointers') else '')
              + (f', {bad} not lifted: ' + ', '.join(f'{k} x{len(v)}' for k, v in sorted(lf.unimpl.items(), key=lambda kv: -len(kv[1]))[:8]) if bad else ''))
        for k, v in sorted(rw.problems.items()):
            if link and (k == 'unresolved' or k.startswith('relocation')): continue   # the link's, printed once above
            print(f'  PROBLEM {k}: {len(v)}')
        objs = [compile_(f, CFLAGS_LIFT, ['-I', udir]) for f in files]
        print(f'  {prefix}: lifted and compiled in {time.time() - t0:.0f} s')
        if cdir:
            # stored whole or not at all: a half-written entry would be taken for a good one by the next build
            tmp = cdir + f'.tmp{os.getpid()}'; shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
            for o in objs: shutil.copyfile(o, os.path.join(tmp, os.path.basename(o)))
            json.dump(dict(module=mods[0].name, objects=[os.path.basename(o) for o in objs], instructions=lf.stats['instructions'],
                           blocks=lf.stats['blocks']), open(os.path.join(tmp, 'unit.json'), 'w'))
            shutil.rmtree(cdir, ignore_errors=True); os.makedirs(os.path.dirname(cdir), exist_ok=True); os.replace(tmp, cdir)
        lifted += objs
    if pe is None: pe = link
    img = link.img if link else pe.img
    # the image as chunks (each module's own span; the slots between them stay unmapped zero pages at run time)
    chunks = [(m.lo + m.bias - LX_BASE, m.hi - m.lo) for m in link.mods] if link else [(0, pe.size)]
    with open(os.path.join(src, 'image.s'), 'w') as f:
        for k, (o, n) in enumerate(chunks):
            open(os.path.join(src, f'image{k}.bin'), 'wb').write(bytes(img[o:o + n]))
            f.write(f'.section __DATA,__lximg\n.p2align 14\n.globl _lx_chunk_{k}\n_lx_chunk_{k}:\n.incbin "image{k}.bin"\n')
        for k, m in enumerate(link.mods if link else ()):
            if not link.shipped(m): continue
            shutil.copyfile(m.path, os.path.join(src, f'file{k}.so'))
            f.write(f'.section __TEXT,__lxfiles\n.p2align 4\n.globl _lx_file_{k}\n_lx_file_{k}:\n.incbin "file{k}.so"\n')
    e = link.elf if link else pe.elf
    entry = (link.entry if link else pe.entry) + LX_BASE
    phdr = link.phdr if link else pe.phdr
    nm = json.dumps(name)
    size = link.size if link else pe.size
    with open(os.path.join(src, 'lx_image.c'), 'w') as f:
        f.write('/* generated by tools/elf2mac.py - do not edit */\n#include "lx.h"\n' + (link.c_tables() if link else '') +
                ''.join(f'extern const uint8_t lx_chunk_{k}[];\n' for k in range(len(chunks))) +
                'static const lx_chunk lx_chunks[] = {' + ', '.join(f'{{{o:#x}ull, {n:#x}ull, lx_chunk_{k}}}' for k, (o, n) in enumerate(chunks)) + '};\n' +
                ''.join(f'extern const a64_mod64 {p}_mod;\n' for p in prefixes) +
                'static const a64_mod64 *const lx_maps[] = {' + ', '.join(f'&{p}_mod' for p in prefixes) + '};\n' +
                f'const lx_image lx_img_desc = {{{LX_BASE:#x}ull, {size:#x}ull, {entry:#x}ull, '
                f'{(phdr + LX_BASE) if phdr is not None else 0:#x}ull, {e.phnum}, {e.phentsize}, {nm}, ' + ('&lx_link_desc' if link else '0') +
                f', {len(chunks)}, lx_chunks, {len(prefixes)}, lx_maps}};\n')
    for nm_ in ('lx_lift_begin', 'lx_lift_end'):
        with open(os.path.join(src, nm_ + '.c'), 'w') as f:
            f.write(f'__attribute__((used, noinline)) void {nm_}(void) {{ __asm__ volatile(""); }}\n')
    # link order is address order in __text: the markers bracket the lifted code
    objs = [compile_(os.path.join(src, 'lx_lift_begin.c'), ['-O1'])] + lifted + [compile_(os.path.join(src, 'lx_lift_end.c'), ['-O1'])]
    rt = os.path.join(src, 'rt'); os.makedirs(rt)
    for n in ('lx_rt.c', 'lx_sys.c', 'lx_sig.c', 'lx_bridge.c', 'lx_audio.c'):
        shutil.copyfile(os.path.join(H, 'linux', n), os.path.join(rt, n))
        objs.append(compile_(os.path.join(rt, n), ['-O1']))
    # the X11 layer: its Xlib half is compiled with the kit's own X11 and GL headers (the structures programs read
    # through Xlib's macros are those), copied apart so the kit's C library headers stay out of a Mac compile
    xinc = os.path.join(src, 'x11inc')
    for r in (link.roots[1:] + link.roots[:1] if link else []):
        for sub in ('X11', 'GL', 'KHR', 'xcb'):
            p_ = os.path.join(r, 'usr', 'include', sub)
            if os.path.isdir(p_) and not os.path.isdir(os.path.join(xinc, sub)): shutil.copytree(p_, os.path.join(xinc, sub), symlinks=False)
    for n in ('lx_x11.c', 'lx_x11mac.m'):
        shutil.copyfile(os.path.join(H, 'linux', n), os.path.join(rt, n))
        objs.append(compile_(os.path.join(rt, n), ['-O1', '-fno-objc-arc'] + (['-I', xinc] if n.endswith('.c') and os.path.isdir(xinc) else [])))
    objs.append(compile_(os.path.join(src, 'lx_image.c'), ['-O1']))
    o = os.path.join(src, 'image.o')
    r = subprocess.run(['clang', '-arch', arch, '-c', 'image.s', '-o', o], cwd=src, capture_output=True, text=True)
    if r.returncode: raise SystemExit('elf2mac: image: ' + r.stderr[-1000:])
    objs.append(o)
    exe = os.path.join(out, name)
    fw = []   # AudioToolbox: lx_audio.c; Cocoa, QuartzCore, CoreText, OpenGL: the X11 layer
    for f_ in ('AudioToolbox', 'Cocoa', 'QuartzCore', 'CoreText', 'OpenGL'): fw += ['-framework', f_]
    r = subprocess.run(['clang', '-arch', arch, '-mmacosx-version-min=14.4', '-o', exe] + objs + fw, capture_output=True, text=True)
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


def _sqfs_pack(files):
    """a squashfs 4.0 image with nothing compressed (flags say so), for the AppImage and snap arms: files are
    (path, bytes | None for a folder | ('link', target), mode). One metadata block each for inodes and directories."""
    tree = {'': {}}
    for path, data, mode in files:
        parts = path.strip('/').split('/')
        for k in range(1, len(parts)):
            tree.setdefault('/'.join(parts[:k]), {})
        if data is None: tree.setdefault('/'.join(parts), {})
        else: tree['/'.join(parts)] = (data, mode)
    kids = {}
    for p in tree:
        if p: kids.setdefault(p.rsplit('/', 1)[0] if '/' in p else '', []).append(p)
    order = sorted((p for p in tree if p), key=lambda p: (p.count('/'), p)) + ['']   # the root last, numbered highest
    num = {p: k + 1 for k, p in enumerate(order)}
    BS = 131072
    body = bytearray(96)
    blocks = {}
    for p in order:
        v = tree[p]
        if isinstance(v, tuple) and isinstance(v[0], (bytes, bytearray)):
            blocks[p] = (len(body), [len(v[0][k:k + BS]) for k in range(0, len(v[0]), BS)]); body += v[0]
    # inode sizes first (they fix every inode's offset), then directory listings (they fix each folder's offset)
    def isz(p):
        v = tree[p]
        if isinstance(v, dict): return 32
        if isinstance(v[0], tuple): return 24 + len(v[0][1].encode())
        return 32 + 4 * len(blocks[p][1])
    ioff, o = {}, 0
    for p in order: ioff[p] = o; o += isz(p)
    def listing(p):
        ch = sorted(kids.get(p, []), key=lambda c: c.rsplit('/', 1)[-1].encode())
        if not ch: return b''
        out = struct.pack('<III', len(ch) - 1, 0, num[ch[0]])
        for c in ch:
            v = tree[c]; t = 1 if isinstance(v, dict) else 3 if isinstance(v[0], tuple) else 2
            nm = c.rsplit('/', 1)[-1].encode()
            out += struct.pack('<HhHH', ioff[c], num[c] - num[ch[0]], t, len(nm) - 1) + nm
        return out
    doff, dtab = {}, b''
    for p in order:
        if isinstance(tree[p], dict): doff[p] = len(dtab); dtab += listing(p)
    itab = b''
    for p in order:
        v = tree[p]; parent = (p.rsplit('/', 1)[0] if '/' in p else '') if p else None
        if isinstance(v, dict):
            nsub = sum(isinstance(tree[c], dict) for c in kids.get(p, []))
            itab += struct.pack('<HHHHII', 1, 0o755, 0, 0, 0, num[p])
            itab += struct.pack('<IIHHI', 0, 2 + nsub, len(listing(p)) + 3, doff[p], num[parent] if parent is not None else len(order) + 1)
        elif isinstance(v[0], tuple):
            t = v[0][1].encode()
            itab += struct.pack('<HHHHII', 3, 0o777, 0, 0, 0, num[p]) + struct.pack('<II', 1, len(t)) + t
        else:
            start, sizes = blocks[p]
            itab += struct.pack('<HHHHII', 2, v[1] & 0o7777, 0, 0, 0, num[p])
            itab += struct.pack('<IIII', start, 0xffffffff, 0, len(v[0])) + b''.join(struct.pack('<I', s | 1 << 24) for s in sizes)
    assert len(itab) <= 8192 and len(dtab) <= 8192
    it_start = len(body); body += struct.pack('<H', len(itab) | 0x8000) + itab
    dt_start = len(body); body += struct.pack('<H', len(dtab) | 0x8000) + dtab
    ids = len(body); body += struct.pack('<H', 4 | 0x8000) + struct.pack('<I', 0)
    idt = len(body); body += struct.pack('<Q', ids)
    flags = 0x1 | 0x2 | 0x8 | 0x10 | 0x200 | 0x800
    # the fragment table field points where that (empty) table would start: readers take the directory table as
    # the bytes between the two, as mksquashfs lays them out
    sb = struct.pack('<IIIIIHHHHHHQQQQQQQQ', 0x73717368, len(order), 0, BS, 0, 1, 17, flags, 1, 4, 0,
                     ioff[''], len(body), idt, 2 ** 64 - 1, it_start, dt_start, ids, 2 ** 64 - 1)
    body[:96] = sb
    return bytes(body) + b'\0' * (-len(body) % 4096)



def _raises(fn):
    try: fn()
    except SystemExit: return True
    return False


def selftest():
    fails = []
    def arm(name, ok, got=''):
        print(('ok    ' if ok else 'FAIL  ') + name + (f'   [{got}]' if not ok else ''))
        if not ok: fails.append(name)
    d = tempfile.mkdtemp(prefix='elf2mac-')
    # the userland kit: a download that is not the pinned file stops with both addresses named, and nothing is marked done
    kd = os.path.join(d, 'kit'); asked = []
    try: userland_kit(kd, fetch=lambda u: asked.append(u) or b'not a deb'); kerr = ''
    except SystemExit as ex: kerr = str(ex)
    pd = os.path.join(d, 'plugs'); os.makedirs(pd)
    elfso = lambda extra: b'\x7fELF\x02\x01\x01' + bytes(9) + struct.pack('<HH', 3, 62) + bytes(40) + extra
    open(os.path.join(pd, 'Verb.so'), 'wb').write(elfso(b'\x00VSTPluginMain\x00'))
    open(os.path.join(pd, 'libz.so.1'), 'wb').write(elfso(b'\x00inflate\x00'))
    open(os.path.join(pd, 'Win.dll'), 'wb').write(b'MZ' + b'\x00VSTPluginMain\x00')
    arm('a Linux VST plug-in is found by its VSTPluginMain; a plain library and a Windows one are not',
        [os.path.basename(x) for x in plugscan(pd)] == ['Verb.so'], plugscan(pd))
    hp = os.path.join(pd, 'lxplug'); open(hp, 'wb').write(b'\x7fELF' + b'x' * 64 + b'DAISY-LXPLUG-SLOT\x00' + bytes(256 - 18) + b'tail')
    plugslot(hp, 'Verb.so', hp + '.v'); hb = open(hp + '.v', 'rb').read()
    try: plugslot(hp, 'x' * 300 + '.so', hp + '.w'); long_ok = False
    except SystemExit: long_ok = True
    arm("the plug-in's file name goes into the helper's slot, same size, and one too long for it is refused",
        b'Verb.so\x00' in hb and len(hb) == os.path.getsize(hp) and hb.endswith(b'tail') and long_ok, (len(hb), long_ok))
    arm('a userland kit download that is not the pinned file is refused, from Debian and from the snapshot archive',
        'SHA-256 differs' in kerr and len(asked) == 2 and 'snapshot.debian.org/file/' in asked[1] and not os.path.exists(os.path.join(kd, '.daisy-kit')), kerr or asked)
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
        # ranking (review 12-07): java -jar, helper words inside names, 64-bit pairs
        def tree(name, files):
            r0 = os.path.join(d, name)
            for rel, data in files:
                q = os.path.join(r0, rel); os.makedirs(os.path.dirname(q), exist_ok=True); open(q, 'wb').write(data); os.chmod(q, 0o755)
            return r0
        big = _elf(etype=2, payload=b'\x90' * 400000)
        jr = rank(tree('JGame', [('jre/bin/java', big), ('game.jar', b'PK\3\4'),
                                 ('jgame.desktop', b'[Desktop Entry]\nType=Application\nName=JGame\nExec=jre/bin/java -jar game.jar\n')]), 'jgame')
        arm('Exec=java -jar: the jar is recorded and the bundled java is not the program', jr['java'] == ['game.jar'] and jr['candidates'][0]['score'] < 0, json.dumps(jr)[:300])
        cr = rank(tree('Contest', [('contest', static), ('bin/levelpack', big), ('bin/crash_reporter', big)]), 'contest')
        arm('a program named "contest" is not a "test" helper (a bigger tool beside it loses); crash_reporter still is',
            cr['program'] == 'contest' and 'helper' in cr['candidates'][-1]['why'], json.dumps(cr['candidates'])[:300])
        pr = rank(tree('Pair', [('pair.x86', _elf(machine=3, cls=32) + b'\0' * 400000), ('pair.x86_64', static)]), 'pair')
        sr = rank(tree('Mind', [('jre/bin/java', big), ('jre/lib/libjvm.so', big), ('desktop.jar', b'PK\3\4'),
                                ('Mind', b'#!/bin/sh\ncd "$(dirname "$0")"\n./jre/bin/java -Xmx2g -jar desktop.jar "$@"\n')]), 'mind')
        arm('a start script running "java -jar desktop.jar" records the jar, the bundled java is not the program', sr['java'] == ['desktop.jar'] and sr['candidates'][0]['score'] < 0, json.dumps(sr)[:300])
        arm('the 64-bit build of a pair wins over a bigger 32-bit one', pr['program'] == 'pair.x86_64', json.dumps(pr['candidates'])[:300])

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
        # ---- D1: unpack each package kind to a folder and choose the program the package itself says to run
        exe_ = _elf(etype=3, interp='/lib64/ld-linux-x86-64.so.2', needed=['libc.so.6'], pie=True)
        big = lambda: exe_ + b'\0' * 300000          # a helper made bigger than the program: size alone must not win
        def un(name, blob):
            o = os.path.join(d, 'u-' + name); return unpack(put(name, blob), o), o
        sqa = _sqfs_pack([('AppRun', static, 0o755), ('game.desktop', b'[Desktop Entry]\nType=Application\nName=Game\nExec=game %U\n', 0o644),
                          ('usr/bin/game', exe_, 0o755), ('usr/lib/game/crashreporter', big(), 0o755),
                          ('usr/lib/libfoo.so.1', so, 0o644), ('usr/lib/libfoo.so', ('link', 'libfoo.so.1'), 0o777)])
        if os.path.exists(SEVENZ):
            f, o = un('Game-1.2-x86_64.AppImage', rt + sqa)
            c = f['candidates']
            arm('an AppImage (type 2) unpacks from its squashfs offset; the .desktop Exec= program is first, not the bigger crash reporter or the ELF AppRun',
                f['program'] == 'usr/bin/game' and '.desktop' in c[0]['why'] and os.path.islink(os.path.join(o, 'usr/lib/libfoo.so'))
                and [x['path'] for x in c][-2:] in (['AppRun', 'usr/lib/game/crashreporter'], ['usr/lib/game/crashreporter', 'AppRun']), json.dumps(c))
            sqb = _sqfs_pack([('AppRun', b'#!/bin/sh\nHERE="$(dirname "$(readlink -f "${0}")")"\nexport LD_LIBRARY_PATH="$HERE/usr/lib"\nexec "$HERE/usr/bin/real.bin" "$@"\n', 0o755),
                              ('usr/bin/real.bin', exe_, 0o755), ('usr/bin/zsync-helper', big(), 0o755)])
            f, o = un('Tool.AppImage', rt + sqb)
            arm('an AppImage with a script AppRun: the program its exec line names is first', f['program'] == 'usr/bin/real.bin' and 'AppRun' in f['candidates'][0]['why'], json.dumps(f['candidates']))
            f, o = un('tool.snap', _sqfs_pack([('meta/snap.yaml', b'name: tool\napps:\n  tool:\n    command: bin/tool\n', 0o644), ('bin/tool', exe_, 0o755)]))
            arm('a snap unpacks (squashfs) and its program is found', f['kind'] == 'snap' and f['program'] == 'bin/tool', json.dumps(f))
            iso_dir = os.path.join(d, 'isosrc'); os.makedirs(os.path.join(iso_dir, 'usr', 'bin'))
            open(os.path.join(iso_dir, 'AppRun'), 'w').write('#!/bin/sh\nexec "${APPDIR}/usr/bin/old" "$@"\n')
            open(os.path.join(iso_dir, 'usr', 'bin', 'old'), 'wb').write(exe_)
            r = subprocess.run(['hdiutil', 'makehybrid', '-iso', '-joliet', '-o', os.path.join(d, 'old.iso'), iso_dir], capture_output=True, text=True) \
                if shutil.which('hdiutil') else None
            if r is not None and r.returncode == 0:
                iso = bytearray(open(os.path.join(d, 'old.iso'), 'rb').read()); rt1 = _elf(etype=2, ident8=b'AI\x01\0\0\0\0\0')
                iso[:len(rt1)] = rt1   # a type 1 AppImage: the runtime ELF sits in the ISO's unused system area
                f, o = un('Old.AppImage', bytes(iso))
                arm('an AppImage type 1 (ISO 9660) unpacks and AppRun names its program', f['kind'] == 'appimage' and f['program'] == 'usr/bin/old', json.dumps(f))
            else:
                arm('an AppImage type 1 (ISO 9660) arm needs hdiutil to make the ISO', False, r.stderr if r else 'no hdiutil')
        else:
            arm('the AppImage and snap arms need 7zz (7-Zip)', False, SEVENZ)
        data = _tar_pack([('./usr/games/game', b'', 0o755), ('./opt/game/game.x86_64', exe_, 0o755), ('./opt/game/crash-handler', big(), 0o755),
                          ('./usr/share/applications/game.desktop', b'[Desktop Entry]\nExec=env SDL_X=1 /usr/games/game\n', 0o644)], 'xz')
        # tarfile cannot add a symlink through _tar_pack's TarInfo default: make the absolute link by hand
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode='w:xz') as t:
            for n, b_, m in [('./opt/game/game.x86_64', exe_, 0o755), ('./opt/game/crash-handler', big(), 0o755),
                             ('./usr/share/applications/game.desktop', b'[Desktop Entry]\nExec=env SDL_X=1 /usr/games/game\n', 0o644)]:
                ti = tarfile.TarInfo(n); ti.size = len(b_); ti.mode = m; t.addfile(ti, io.BytesIO(b_))
            ti = tarfile.TarInfo('./usr/games/game'); ti.type = tarfile.SYMTYPE; ti.linkname = '/opt/game/game.x86_64'; t.addfile(ti)
        f, o = un('game_1.0_amd64.deb', _ar_pack([('debian-binary', b'2.0\n'), ('control.tar.gz', ctrl), ('data.tar.xz', bio.getvalue())]))
        lk = os.path.join(o, 'usr/games/game')
        arm('a .deb unpacks data.tar.xz; an absolute link is re-aimed inside the folder; Exec=env ... /usr/games/game reaches the real program',
            f['program'] == 'opt/game/game.x86_64' and os.path.islink(lk) and not os.readlink(lk).startswith('/')
            and os.path.realpath(lk) == os.path.realpath(os.path.join(o, 'opt/game/game.x86_64')), json.dumps(f))
        f, o = un('tool-1.0.x86_64.rpm', _rpm_pack([('./usr/bin/tool', exe_, 0o100755), ('./usr/bin/tool-helper', big(), 0o100755), ('./usr/share/doc/tool/README', b'x', 0o100644)]))
        arm('an .rpm unpacks its gzip cpio; the program named like the package beats a bigger helper',
            f['program'] == 'usr/bin/tool' and f['files'] == 3 and 'named after the package' in f['candidates'][0]['why'], json.dumps(f))
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode='w:gz') as t:
            for n, b_, m in [('game/start.sh', b'#!/bin/bash\ncd "$(dirname "$0")"\n./bin/game.x86_64 "$@"\n', 0o755), ('game/bin/game.x86_64', exe_, 0o755),
                             ('game/bin/CrashReporter', big(), 0o755), ('../evil', b'x', 0o644), ('game/Data/a', b'1', 0o644), ('game/data/a', b'2', 0o644)]:
                ti = tarfile.TarInfo(n); ti.size = len(b_); ti.mode = m; t.addfile(ti, io.BytesIO(b_))
            ti = tarfile.TarInfo('game/escape'); ti.type = tarfile.SYMTYPE; ti.linkname = '../../../../../../tmp'; t.addfile(ti)
        f, o = un('game-linux-1.0.tar.gz', bio.getvalue())
        arm('a .tar.gz with a start script: the program it runs is first; a ../ member and a link out of the folder are refused and listed; a case collision is named',
            f['program'] == 'game/bin/game.x86_64' and 'start script' in f['candidates'][0]['why']
            and {s_[0] for s_ in f['skipped']} == {'../evil', 'game/escape'} and not os.path.exists(os.path.join(d, 'evil'))
            and f['collisions'] == [['game/data/a', 'game/Data/a']], json.dumps(f))
        try:
            _raw = _tar_pack([('tool/bin/tool', exe_, 0o755)])
            try:
                from compression import zstd as _z; _zb = _z.compress(_raw); _how = 'Python 3.14 zstd'
            except ImportError:   # the zstd program DAISY ships (Python before 3.14)
                if not ZSTD: raise
                _zb = subprocess.run([ZSTD, '-q', '-c'], input=_raw, capture_output=True).stdout; _how = 'the zstd program'
            f, o = un('tool.tar.zst', _zb)
            arm(f'a .tar.zst unpacks ({_how})', f['program'] == 'tool/bin/tool', json.dumps(f))
        except ImportError:
            arm('a .tar.zst arm needs Python 3.14 or the zstd program', False)
        payload = _tar_pack([('./installer/game', exe_, 0o755), ('./installer/uninstall', big(), 0o755)], 'gz')
        head_ = b'#!/bin/sh\n# This script was generated using Makeself 2.4.5\nskip="5"\noffset=`head -n "$skip" "$0" | wc -c`\nexit 0\n'
        f, o = un('game-setup.run', head_ + payload)
        arm('a makeself .run unpacks from the line count its script gives (skip="5"); the uninstaller is not the program',
            f['kind'] == 'makeself' and f['program'] == 'installer/game' and f['candidates'][-1]['path'] == 'installer/uninstall', json.dumps(f))
        import io as _io, zipfile as _zf
        _zb = _io.BytesIO()
        with _zf.ZipFile(_zb, 'w') as z:
            zi = _zf.ZipInfo('data/noarch/game/questgame.x86_64'); zi.external_attr = 0o755 << 16; z.writestr(zi, exe_)
            zi = _zf.ZipInfo('data/noarch/start.sh'); zi.external_attr = 0o755 << 16
            z.writestr(zi, b'#!/bin/bash\ncd "$(dirname "$0")/game"\nexec ./questgame.x86_64 "$@"\n')
            z.writestr('scripts/config.lua', b'-- mojosetup')
        gpay = _tar_pack([('./startmojo.sh', b'#!/bin/sh\nexec ./bin/linux/x86_64/mojosetup "$@"\n', 0o755),
                          ('./bin/linux/x86_64/mojosetup', big(), 0o755)], 'gz')
        ghead = head_.replace(b'skip="5"\n', b'skip="6"\nfilesizes="%d"\n' % len(gpay))
        f, o = un('gog_quest_1.0.sh', ghead + gpay + _zb.getvalue())
        arm('a GOG Linux .sh: the zip appended after the installer is unpacked into game/ and its program is first, not mojosetup',
            f['program'] == 'game/game/questgame.x86_64', json.dumps(f['candidates'])[:400])
        arm('unpack refuses a folder that is not empty (never writes over files)', _raises(lambda: unpack(put('again.tar', _tar_pack([('x', exe_, 0o755)])), o)))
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
    if a[0] == 'unpack' and len(a) == 3:
        print(json.dumps(unpack(a[1], a[2]))); return 0
    if a[0] == 'rank' and len(a) >= 2:
        print(json.dumps(rank(a[1], a[2] if len(a) > 2 else ''))); return 0
    if a[0] == 'identify' and len(a) == 2:
        print(json.dumps(identify(a[1]))); return 0
    if a[0] == 'plugscan' and len(a) >= 2:
        for p in plugscan(a[1]): print(p)
        return 0
    if a[0] == 'plugslot' and len(a) >= 4:
        plugslot(a[1], a[2], a[3]); return 0
    if a[0] == 'build' and len(a) >= 3:
        opt = lambda k, dflt=None: a[a.index(k) + 1] if k in a else dflt
        build(a[1], a[2], opt('--name'), opt('--arch', 'arm64'), opt('--root'), opt('--kit'),
              [n for n in (opt('--dlopen') or '').split(',') if n], '--no-cache' not in a); return 0
    print(__doc__); return 2


if __name__ == '__main__':
    sys.exit(main())
