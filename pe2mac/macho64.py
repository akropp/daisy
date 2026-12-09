"""A 64-bit Intel Mac program (x86_64 Mach-O): its image, imports and code, for the arm64 lift (docs/MAC64.md).

  macho64.py <mach-o> [--dump]       what the image holds: segments, imports, Objective-C, the code found

MachO64 reads a thin x86_64 file or the x86_64 slice of a universal one: its segments laid out from the image's base
(every pointer final: the classic rebases already hold the program's own addresses, and chained fixups are resolved
here), its imports (classic bind opcodes, lazy ones included, or chained fixups' imports), static initializers,
thread-local variables, the Objective-C sections and the libraries it links.

Disc is the code discovery the arm64 lifter takes (pe2mac/lift_a64.py Lifter): the 64-bit PE discovery (Disc64) on
this image, seeded from LC_MAIN, LC_FUNCTION_STARTS (a linear sweep from each start to the next), the symbol table,
the initializers, every Objective-C method's implementation and every pointer in the data that points into code
(callbacks, block invoke functions, vtables). The import stubs (__stubs: jmp [rip + slot]) are code like any other;
their indirect jump reads the slot the loader bound."""
import os
import struct
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CPU_X86_64 = 0x01000007
LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB, LC_LOAD_DYLIB, LC_FUNCTION_STARTS = 0x19, 0x2, 0xb, 0xc, 0x26
LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_MAIN, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB = 0x22, 0x80000022, 0x80000028, 0x80000018, 0x8000001f
LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB, LC_DYLD_CHAINED_FIXUPS, LC_RPATH = 0x20, 0x80000023, 0x80000034, 0x8000001c
S_NON_LAZY_SYMBOL_POINTERS, S_LAZY_SYMBOL_POINTERS, S_MOD_INIT_FUNC_POINTERS = 0x6, 0x7, 0x9
S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_ZEROFILL, S_THREAD_LOCAL_VARIABLES, S_INIT_FUNC_OFFSETS = 0x11, 0x12, 0x13, 0x16
S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS = 0x80000000, 0x400


def uleb(b, p):
    v = s = 0
    while True:
        x = b[p]; p += 1; v |= (x & 0x7f) << s; s += 7
        if x < 0x80: return v, p


def sleb(b, p):
    v = s = 0
    while True:
        x = b[p]; p += 1; v |= (x & 0x7f) << s; s += 7
        if x < 0x80:
            if x & 0x40: v -= 1 << s
            return v, p


def cstr(b, p):
    e = b.index(b'\0', p); return b[p:e].decode('utf-8', 'replace')


def x86_64_slice(data, path):
    """the x86_64 code of a file: the file itself, or that slice of a universal one"""
    magic = struct.unpack_from('>I', data, 0)[0]
    if magic in (0xcafebabe, 0xcafebabf):
        n = struct.unpack_from('>I', data, 4)[0]; w = 32 if magic == 0xcafebabf else 20
        for k in range(n):
            if magic == 0xcafebabf: cpu, _, off, size = struct.unpack_from('>iiQQ', data, 8 + w * k)
            else: cpu, _, off, size, _ = struct.unpack_from('>iiIII', data, 8 + w * k)
            if cpu == CPU_X86_64: return data[off:off + size]
        raise SystemExit(f'{path}: a universal file with no x86_64 code')
    return data


class MachO64:
    def __init__(self, path):
        self.path = path
        b = self.b = x86_64_slice(open(path, 'rb').read(), path)
        magic, cpu, _, self.ftype, ncmds, _, self.flags, _ = struct.unpack_from('<IiiIIIII', b, 0)
        if magic != 0xfeedfacf or cpu != CPU_X86_64: raise SystemExit(f'{path}: not a 64-bit Intel (x86_64) Mach-O file')
        self.segs, self.sects, self.dylibs, self.rpaths = [], [], [], []
        self.main_off = None; self.symtab = self.dyld_info = self.chained = self.fstarts = None
        p = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from('<II', b, p)
            if cmd == LC_SEGMENT_64:
                name = b[p + 8:p + 24].rstrip(b'\0').decode()
                vm, vs, fo, fs, _, prot, ns, _ = struct.unpack_from('<QQQQiiII', b, p + 24)
                self.segs.append((name, vm, vs, fo, fs, prot))
                for k in range(ns):
                    q = p + 72 + 80 * k
                    sn = b[q:q + 16].rstrip(b'\0').decode(); sg = b[q + 16:q + 32].rstrip(b'\0').decode()
                    addr, ssz, off, _, _, _, fl, r1, r2 = struct.unpack_from('<QQIIIIIII', b, q + 32)
                    self.sects.append(dict(name=sn, seg=sg, addr=addr, size=ssz, off=off, flags=fl, r1=r1, r2=r2, segi=len(self.segs) - 1))
            elif cmd == LC_SYMTAB: self.symtab = struct.unpack_from('<IIII', b, p + 8)
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY): self.dyld_info = struct.unpack_from('<10I', b, p + 8)
            elif cmd == LC_DYLD_CHAINED_FIXUPS: self.chained = struct.unpack_from('<II', b, p + 8)
            elif cmd == LC_FUNCTION_STARTS: self.fstarts = struct.unpack_from('<II', b, p + 8)
            elif cmd == LC_MAIN: self.main_off = struct.unpack_from('<Q', b, p + 8)[0]
            elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB):
                self.dylibs.append((cstr(b, p + struct.unpack_from('<I', b, p + 8)[0]), cmd == LC_LOAD_WEAK_DYLIB))
            elif cmd == LC_RPATH: self.rpaths.append(cstr(b, p + struct.unpack_from('<I', b, p + 8)[0]))
            p += size
        live = [s for s in self.segs if s[2] and s[0] not in ('__PAGEZERO', '__LINKEDIT')]
        if not live: raise SystemExit(f'{path}: no segments')
        self.base = min(s[1] for s in live)
        self.size = (max(s[1] + s[2] for s in live) - self.base + 0x3fff) & ~0x3fff
        self.img = bytearray(self.size)
        for name, vm, vs, fo, fs, _ in live:
            self.img[vm - self.base:vm - self.base + fs] = b[fo:fo + fs]
        text = next((s for s in self.segs if s[0] == '__TEXT'), None)
        self.text_vm = text[1] if text else self.base
        self.entry = self.text_vm + self.main_off if self.main_off is not None else None
        self.binds, self.rebases = [], []      # binds: (address, symbol, addend, weak); rebases: pointer addresses
        if self.chained: self._chained()
        if self.dyld_info: self._dyld_info()
        self.code = [(s['addr'], s['addr'] + s['size']) for s in self.sects
                     if s['flags'] & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) and s['seg'] == '__TEXT']
        self.lazy = [s for s in self.sects if (s['flags'] & 0xff) == S_LAZY_SYMBOL_POINTERS]

    # ---------- pointers
    def u64(self, a): return struct.unpack_from('<Q', self.img, a - self.base)[0]
    def u32(self, a): return struct.unpack_from('<I', self.img, a - self.base)[0]
    def put64(self, a, v): struct.pack_into('<Q', self.img, a - self.base, v)
    def sect(self, name, segs=('__DATA', '__DATA_CONST', '__DATA_DIRTY', '__TEXT', '__OBJC_CONST')):
        return next((s for s in self.sects if s['name'] == name and s['seg'] in segs), None)
    def sects_of(self, kind): return [s for s in self.sects if (s['flags'] & 0xff) == kind]

    # ---------- classic dyld information
    def _dyld_info(self):
        b = self.b
        rb_off, rb_sz, bi_off, bi_sz, wb_off, wb_sz, lb_off, lb_sz, _, _ = self.dyld_info
        seg = lambda i: self.segs[i][1]
        # rebases: only their places (the pointers there already hold the program's own addresses)
        p, end, a, typ = rb_off, rb_off + rb_sz, 0, 1
        while rb_sz and p < end:
            op, imm = b[p] & 0xf0, b[p] & 0x0f; p += 1
            if op == 0x00: break
            elif op == 0x10: typ = imm
            elif op == 0x20: o, p = uleb(b, p); a = seg(imm) + o
            elif op == 0x30: o, p = uleb(b, p); a += o
            elif op == 0x40: a += imm * 8
            elif op == 0x50:
                for _ in range(imm): self.rebases.append(a); a += 8
            elif op == 0x60:
                n, p = uleb(b, p)
                for _ in range(n): self.rebases.append(a); a += 8
            elif op == 0x70: self.rebases.append(a); o, p = uleb(b, p); a += 8 + o
            elif op == 0x80:
                n, p = uleb(b, p); s, p = uleb(b, p)
                for _ in range(n): self.rebases.append(a); a += 8 + s
            else: raise SystemExit(f'{self.path}: rebase opcode {op:#x}')
        for off, sz, lazy in ((bi_off, bi_sz, False), (lb_off, lb_sz, True)):
            p, end, a, sym, add, weak = off, off + sz, 0, None, 0, False
            while sz and p < end:
                op, imm = b[p] & 0xf0, b[p] & 0x0f; p += 1
                if op == 0x00:
                    if not lazy: break
                    continue                                # a lazy stream: one entry per symbol
                elif op in (0x10, 0x30): pass               # library ordinal (two-level namespace: dlsym finds it)
                elif op == 0x20: _, p = uleb(b, p)
                elif op == 0x40: sym = cstr(b, p); p += len(sym.encode()) + 1; weak = bool(imm & 1)
                elif op == 0x50: pass
                elif op == 0x60: add, p = sleb(b, p)
                elif op == 0x70: o, p = uleb(b, p); a = seg(imm) + o
                elif op == 0x80: o, p = uleb(b, p); a = (a + o) & 0xffffffffffffffff
                elif op == 0x90: self.binds.append((a, sym, add, weak)); a += 8
                elif op == 0xa0: self.binds.append((a, sym, add, weak)); o, p = uleb(b, p); a = (a + 8 + o) & 0xffffffffffffffff
                elif op == 0xb0: self.binds.append((a, sym, add, weak)); a += 8 + imm * 8
                elif op == 0xc0:
                    n, p = uleb(b, p); s, p = uleb(b, p)
                    for _ in range(n): self.binds.append((a, sym, add, weak)); a += 8 + s
                else: raise SystemExit(f'{self.path}: bind opcode {op:#x}')

    # ---------- chained fixups (macOS 12 and later): pointers rebased here, binds recorded
    def _chained(self):
        b = self.b; d0, dsz = self.chained
        ver, starts, imps, syms, nimp, ifmt, sfmt = struct.unpack_from('<7I', b, d0)
        if sfmt != 0: raise SystemExit(f'{self.path}: compressed chained-fixup symbols are not read')
        imports = []
        for k in range(nimp):
            if ifmt == 1: v = struct.unpack_from('<I', b, d0 + imps + 4 * k)[0]; add = 0; weak = (v >> 8) & 1; name = v >> 9
            elif ifmt == 2: v, add = struct.unpack_from('<Ii', b, d0 + imps + 8 * k); weak = (v >> 8) & 1; name = v >> 9
            elif ifmt == 3: v, add = struct.unpack_from('<Qq', b, d0 + imps + 16 * k); weak = (v >> 16) & 1; name = v >> 32
            else: raise SystemExit(f'{self.path}: chained imports format {ifmt}')
            imports.append((cstr(b, d0 + syms + name), add, bool(weak)))
        si = d0 + starts; nseg = struct.unpack_from('<I', b, si)[0]
        for k in range(nseg):
            o = struct.unpack_from('<I', b, si + 4 + 4 * k)[0]
            if not o: continue
            q = si + o
            _, psz, fmt, segoff, _, npage = struct.unpack_from('<IHHQIH', b, q)
            if fmt not in (2, 6): raise SystemExit(f'{self.path}: chained pointer format {fmt} (x86_64 uses 2 and 6)')
            for pg in range(npage):
                st = struct.unpack_from('<H', b, q + 22 + 2 * pg)[0]
                if st == 0xffff: continue
                a = self.base + segoff + pg * psz + st
                while True:
                    v = self.u64(a); nxt = (v >> 51) & 0xfff
                    if v >> 63:
                        name, add, weak = imports[v & 0xffffff]
                        self.binds.append((a, name, add + ((v >> 24) & 0xff), weak)); self.put64(a, 0)
                    else:
                        t = v & 0xfffffffff; hi = (v >> 36) & 0xff
                        self.put64(a, ((t if fmt == 2 else self.base + t) | hi << 56)); self.rebases.append(a)
                    if not nxt: break
                    a += nxt * 4

    # ---------- what the program holds
    def function_starts(self):
        if not self.fstarts: return []
        off, sz = self.fstarts; p, a, out = off, self.text_vm, []
        while p < off + sz:
            d, p = uleb(self.b, p)
            if not d: break
            a += d; out.append(a)
        return out

    def symbols(self):
        """{address: name} of the defined symbols in code"""
        if not self.symtab: return {}
        so, n, stro, _ = self.symtab; out = {}
        for k in range(n):
            sx, typ, sect, _, val = struct.unpack_from('<IBBHQ', self.b, so + 16 * k)
            if typ & 0xe0 or (typ & 0x0e) != 0x0e or not sect: continue   # stabs, not N_SECT
            if any(lo <= val < hi for lo, hi in self.code): out[val] = cstr(self.b, stro + sx)
        return out

    def inits(self):
        out = []
        for s in self.sects_of(S_MOD_INIT_FUNC_POINTERS): out += [self.u64(s['addr'] + 8 * k) for k in range(s['size'] // 8)]
        for s in self.sects_of(S_INIT_FUNC_OFFSETS): out += [self.base + self.u32(s['addr'] + 4 * k) for k in range(s['size'] // 4)]
        return out

    def objc(self):
        """(address, count) of each Objective-C pointer section"""
        out = {}
        for n in ('__objc_classlist', '__objc_nlclslist', '__objc_catlist', '__objc_nlcatlist', '__objc_selrefs', '__objc_protolist', '__objc_protorefs'):
            s = self.sect(n)
            out[n] = (s['addr'], s['size'] // 8) if s else (0, 0)
        return out

    def objc_imps(self):
        """every method implementation the Objective-C metadata names (class, metaclass and category method lists)"""
        imps, cl = [], self.objc()
        def methods(ml):
            if not ml or not (self.base <= ml < self.base + self.size): return
            ef, n = struct.unpack_from('<II', self.img, ml - self.base); es = ef & 0xfffc
            for i in range(n):
                e = ml + 8 + es * i
                if ef & 0x80000000:
                    oi = struct.unpack_from('<i', self.img, e + 8 - self.base)[0]
                    if oi: imps.append(e + 8 + oi)
                else: imps.append(self.u64(e + 16))
        a, n = cl['__objc_classlist']
        for k in range(n):
            c = self.u64(a + 8 * k)
            for cc in (c, self.u64(c) if c else 0):
                if cc and self.base <= cc < self.base + self.size:
                    ro = self.u64(cc + 32) & ~7
                    if self.base <= ro < self.base + self.size: methods(self.u64(ro + 32))
        a, n = cl['__objc_catlist']
        for k in range(n):
            c = self.u64(a + 8 * k)
            if c: methods(self.u64(c + 16)); methods(self.u64(c + 24))
        return imps

    def tlv(self):
        """(descriptors, count, template, initialized size, total size)"""
        ds = self.sects_of(S_THREAD_LOCAL_VARIABLES)
        tm = self.sects_of(S_THREAD_LOCAL_REGULAR) + self.sects_of(S_THREAD_LOCAL_ZEROFILL)
        if not ds: return (0, 0, 0, 0, 0)
        lo = min(s['addr'] for s in tm) if tm else 0
        reg = [s for s in self.sects_of(S_THREAD_LOCAL_REGULAR)]
        init = max((s['addr'] + s['size'] for s in reg), default=lo) - lo
        tot = max((s['addr'] + s['size'] for s in tm), default=lo) - lo
        return (ds[0]['addr'], sum(s['size'] for s in ds) // 24, lo, init, tot)

    def code_binds(self):
        """the binds made through the lazy pointers (the stubs' slots): functions, whatever the SDK says"""
        return {a for a, *_ in self.binds if any(s['addr'] <= a < s['addr'] + s['size'] for s in self.lazy)}

    def is_pie(self): return bool(self.flags & 0x200000)   # MH_PIE

    def slid_image(self, slide):
        """the image as it is mapped slide bytes from the program's own base: every rebased pointer moved by slide"""
        img = bytearray(self.img)
        for a in self.rebases:
            r = a - self.base
            struct.pack_into('<Q', img, r, (struct.unpack_from('<Q', img, r)[0] + slide) & 0xffffffffffffffff)
        return img

    def link_flags(self):
        """the Mac libraries to link, from the libraries the program links; the program's own (@rpath, @executable_path,
        a path outside the system) are named as unsupported"""
        fl, own = [], []
        for path, _ in self.dylibs:
            if path.startswith('/System/Library/Frameworks/') or path.startswith('/System/Library/PrivateFrameworks/'):
                fw = path.split('/')[4].rsplit('.', 1)[0]
                fl += ['-F/System/Library/PrivateFrameworks'] * ('PrivateFrameworks' in path) + ['-framework', fw]
            elif path.startswith('/usr/lib/'):
                base = os.path.basename(path)
                if base.startswith('libSystem.'): continue
                n = base[3:].split('.')[0]
                fl.append('-l' + n)
            else: own.append(path)
        return fl, own


class Disc:
    """code discovery over a MachO64 for the arm64 lifter: Disc64's decoder and jump-table finder on this image.
    base: where the image is mapped when the program runs (the lifted code holds those addresses); the program's own
    base when it is not moved"""

    def __init__(self, m, base=None):
        import capstone
        from pe2mac import lift_a64
        self.m = m
        self.pe = self                     # the lifter reads pe.base and pe.img
        self.base, self.img, self.path = base or m.base, m.img, m.path
        self.dirs = [(0, 0)] * 16          # no PE directories
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); self.cs.detail = True
        self.insns, self.entries, self.problems = {}, set(), defaultdict(list)
        self.import_targets = ()
        self.code = [(lo - m.base, hi - m.base) for lo, hi in m.code]
        self.cases = set()
        D = lift_a64.Disc64
        for name in ('in_code', 'u32', 'decode', 'jump_tables'):
            setattr(self, name, getattr(D, name).__get__(self))

    def discover(self):
        m = self.m; b = m.base
        starts = sorted(set(a - b for a in m.function_starts()))
        seeds = set(starts)
        if m.entry is not None: seeds.add(m.entry - b)
        seeds.update(a - b for a in m.symbols())
        seeds.update(a - b for a in m.inits())
        seeds.update(a - b for a in m.objc_imps())
        for a in m.rebases:                # pointers in the data that point into code
            t = m.u64(a) - b
            if self.in_code(t): seeds.add(t)
        seeds = {s for s in seeds if self.in_code(s)}
        self.entries.update(seeds)
        # a linear sweep from each function start to the next (the stubs' section included): switch cases and code
        # reached only through tables are decoded too
        allst = sorted(seeds | {lo for lo, _ in self.code})
        for k, s in enumerate(allst):
            nxt = allst[k + 1] if k + 1 < len(allst) else max(hi for lo, hi in self.code if lo <= s)
            self.decode(s, nxt)
        for s in sorted(seeds): self.decode(s)
        for _ in range(4):
            new = self.jump_tables() - self.entries
            if not new: break
            self.entries.update(new)
            for t in new: self.decode(t)
        self.stats = dict(functions=len(starts), seeds=len(seeds), instructions=len(self.insns), cases=len(self.cases))


def dump(path):
    m = MachO64(path)
    print(f'{path}: base {m.base:#x} size {m.size:#x}, main {m.entry and hex(m.entry)}, {len(m.segs)} segments, {len(m.sects)} sections')
    print(f'  libraries: {", ".join(p for p, _ in m.dylibs)}')
    print(f'  binds: {len(m.binds)} ({len({s for _, s, _, _ in m.binds})} symbols), rebases: {len(m.rebases)}, chained: {bool(m.chained)}')
    print(f'  function starts: {len(m.function_starts())}, symbols in code: {len(m.symbols())}, initializers: {len(m.inits())}')
    o = m.objc(); print('  objc: ' + ', '.join(f'{k[7:]} {n}' for k, (_, n) in o.items() if n) + f'; method implementations {len(m.objc_imps())}')
    print(f'  thread-local: {m.tlv()}')
    print(f'  link: {" ".join(m.link_flags()[0])}; the program\'s own libraries: {m.link_flags()[1]}')


if __name__ == '__main__':
    if len(sys.argv) >= 2: dump(sys.argv[1])
    else: print(__doc__)
