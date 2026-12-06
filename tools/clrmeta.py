#!/usr/bin/env python3
"""clrmeta: what a .NET assembly needs from outside, read from its ECMA-335 metadata with no .NET installed.

  clrmeta.py <assembly>...           one line per native import: <assembly> TAB <module> TAB <entry point>
  clrmeta.py --refs <assembly>...    the assemblies each one references (name, version)

DAISY uses it to link each Windows function a program imports straight to DAISY's own (daisynet.py), and to tell
WinForms, WPF, XNA and Unity programs apart (intake.py).
"""
import struct, sys

# rows of every table that comes before ImplMap (0x1c) and AssemblyRef (0x23), as column kinds:
# 2/4 = fixed bytes, 's' string, 'g' guid, 'b' blob, ('t', n) index into table n, ('c', tag bits, tables) coded index
HDC = ('c', 2, (0x02, 0x01, 0x1b))                  # TypeDefOrRef
HC = ('c', 2, (0x04, 0x08, 0x17))                    # HasConstant
HCA = ('c', 5, tuple(range(22)))                     # HasCustomAttribute (22 kinds; only its width matters here)
HFM = ('c', 1, (0x04, 0x08))                         # HasFieldMarshal
HDS = ('c', 2, (0x02, 0x06, 0x20))                   # HasDeclSecurity
MRP = ('c', 3, (0x02, 0x01, 0x1a, 0x06, 0x1b))       # MemberRefParent
HS = ('c', 1, (0x14, 0x17))                          # HasSemantics
MDO = ('c', 1, (0x06, 0x0a))                         # MethodDefOrRef
MF = ('c', 1, (0x04, 0x06))                          # MemberForwarded
IMPL = ('c', 2, (0x26, 0x23, 0x27))                  # Implementation
CAT = ('c', 3, (0x06, 0x0a))                         # CustomAttributeType (5 kinds, 3 bits)
RS = ('c', 2, (0x00, 0x1a, 0x23, 0x01))              # ResolutionScope
TOMD = ('c', 1, (0x02, 0x06))                        # TypeOrMethodDef
SCHEMA = {
    0x00: [2, 's', 'g', 'g', 'g'], 0x01: [RS, 's', 's'], 0x02: [4, 's', 's', HDC, ('t', 0x04), ('t', 0x06)],
    0x03: [('t', 0x04)], 0x04: [2, 's', 'b'], 0x05: [('t', 0x06)], 0x06: [4, 2, 2, 's', 'b', ('t', 0x08)],
    0x07: [('t', 0x08)], 0x08: [2, 2, 's'], 0x09: [('t', 0x02), HDC], 0x0a: [MRP, 's', 'b'], 0x0b: [2, HC, 'b'],
    0x0c: [HCA, CAT, 'b'], 0x0d: [HFM, 'b'], 0x0e: [2, HDS, 'b'], 0x0f: [2, 4, ('t', 0x02)], 0x10: [4, ('t', 0x04)],
    0x11: ['b'], 0x12: [('t', 0x02), ('t', 0x14)], 0x13: [('t', 0x14)], 0x14: [2, 's', HDC], 0x15: [('t', 0x02), ('t', 0x17)],
    0x16: [('t', 0x17)], 0x17: [2, 's', 'b'], 0x18: [2, ('t', 0x06), HS], 0x19: [('t', 0x02), MDO, MDO], 0x1a: ['s'],
    0x1b: ['b'], 0x1c: [2, MF, 's', ('t', 0x1a)], 0x1d: [4, ('t', 0x04)], 0x1e: [4, 4], 0x1f: [4], 0x20: [4, 2, 2, 2, 2, 4, 'b', 's', 's'],
    0x21: [4], 0x22: [4, 4, 4], 0x23: [2, 2, 2, 2, 4, 'b', 's', 's', 'b'],
}


class Meta:
    def __init__(self, path):
        d = open(path, 'rb').read(); self.d = d
        pe = struct.unpack_from('<I', d, 0x3c)[0]; o = pe + 24
        dd = o + (112 if struct.unpack_from('<H', d, o)[0] == 0x20b else 96)
        n = struct.unpack_from('<H', d, pe + 6)[0]; so = o + struct.unpack_from('<H', d, pe + 20)[0]
        self.secs = [struct.unpack_from('<IIII', d, so + 40 * i + 8) for i in range(n)]
        cli = self.off(struct.unpack_from('<I', d, dd + 14 * 8)[0])
        if cli is None: raise ValueError(f'{path}: not a .NET assembly')
        root = self.off(struct.unpack_from('<I', d, cli + 8)[0])
        vl = struct.unpack_from('<I', d, root + 12)[0]; p = root + 16 + vl   # then flags (2), stream count (2)
        st = {}; cnt = struct.unpack_from('<H', d, p + 2)[0]; p += 4
        for _ in range(cnt):
            so_, sz = struct.unpack_from('<II', d, p); p += 8; e = d.index(b'\0', p); nm = d[p:e].decode()
            p = (e + 4) & ~3; st[nm] = (root + so_, sz)
        self.strs = st['#Strings'][0]; t = st.get('#~') or st['#-']; t = t[0]
        hs = d[t + 6]; self.wstr, self.wguid, self.wblob = (4 if hs & 1 else 2), (4 if hs & 2 else 2), (4 if hs & 4 else 2)
        valid = struct.unpack_from('<Q', d, t + 8)[0]; p = t + 24; self.rows = {}
        for i in range(64):
            if valid >> i & 1: self.rows[i] = struct.unpack_from('<I', d, p)[0]; p += 4
        self.tab = {}
        for i in range(64):
            if i not in self.rows: continue
            if i not in SCHEMA:
                if i > 0x23: break
                raise ValueError(f'{path}: metadata table {i:#x} has no layout here')
            cols = [self.width(c) for c in SCHEMA[i]]; self.tab[i] = (p, cols, sum(cols)); p += sum(cols) * self.rows[i]

    def off(self, rva):
        return next((rva - va + ro for vs, va, rs, ro in self.secs if va <= rva < va + max(vs, rs)), None)

    def width(self, c):
        if c in (2, 4): return c
        if c == 's': return self.wstr
        if c == 'g': return self.wguid
        if c == 'b': return self.wblob
        if c[0] == 't': return 2 if self.rows.get(c[1], 0) < 0x10000 else 4
        bits, tabs = c[1], c[2]
        return 2 if max(self.rows.get(x, 0) for x in tabs) < (1 << (16 - bits)) else 4

    def row(self, t, i):   # 1-based
        p, cols, size = self.tab[t]; p += (i - 1) * size; out = []
        for w in cols: out.append(struct.unpack_from('<H' if w == 2 else '<I', self.d, p)[0]); p += w
        return out

    def s(self, i):
        e = self.d.index(b'\0', self.strs + i); return self.d[self.strs + i:e].decode('utf-8', 'replace')

    def imports(self):
        out = []
        for i in range(1, self.rows.get(0x1c, 0) + 1):
            flags, fwd, name, scope = self.row(0x1c, i)
            out.append((self.s(self.row(0x1a, scope)[0]), self.s(name)))
        return out

    def refs(self):
        return [(self.s(r[6]), f'{r[0]}.{r[1]}.{r[2]}.{r[3]}') for r in (self.row(0x23, i) for i in range(1, self.rows.get(0x23, 0) + 1))]


if __name__ == '__main__':
    a = sys.argv[1:]; refs = a[:1] == ['--refs']; a = a[1:] if refs else a
    for f in a:
        try: m = Meta(f)
        except (ValueError, struct.error, IndexError, KeyError) as e: print(f'clrmeta: {f}: {e}', file=sys.stderr); continue
        for x, y in (m.refs() if refs else m.imports()): print(f'{f}\t{x}\t{y}')
