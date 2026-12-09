"""A library compressed with PEtite (a size compressor of the 2000s; every BASS audio library, bass.dll, bassmidi.dll
and the rest, ships that way) holds its code packed, and a small stub at its entry point unpacks it in memory
when the library loads. DAISY rewrites code before it runs, so the stub was all it ever saw: the build rewrote 87
instructions, and the program stopped on "indirect branch to 0x20ace000 ... which has no rewritten code" (the
stub's second stage, in memory it had just allocated). The unpacking is done here instead, at conversion: the file
in the clone of the game folder that convert.sh makes for packed programs (the user's files are never changed)
becomes the plain library the stub would have left in memory, and is rewritten like any other. PEtite only compresses; nothing is checked or protected by it.

    petite.py <folder>     unpacks every PEtite-compressed 32-bit library or program below <folder>, in place
    petite.py <file>       the same for one file

The format (PEtite 2.x, read from the stub of bass.dll 2.4 and bassmidi.dll 2.4):
- The entry point is in a last section named "petite". It allocates memory, unpacks a second stage (0x2b4 bytes)
  into it with the LZ decoder that follows, and runs it.
- The second stage ends in a table of 21-byte records {source, packed-data size out, destination, size in memory
  * 2 + 1 when calls are stored absolute, dwords to copy aside first, final page protection}. Each record is
  unpacked with the same decoder; in code, "e8/e9/0f 8x, marker, 3 bytes big-endian" is turned back into a
  relative call or jump; the rest of the range is zeroed.
- Imports: {address of the slots, library name relative to the stub's own import slots}, 8 bytes each; a slot holds
  the address of a function name or an ordinal with the top bit set.
- Relocations: a list of distances (1 byte, or 4 with a zero low byte) from one address field to the next; each
  field holds its address big-endian, relative to the library's start.
- Last, the stub turns its own entry into a jump to the real entry point and frees the second stage.
A stub that is not byte for byte the one described (constants aside) is left alone and reported."""
import os, struct, sys, zlib

# the stub's first stage from the entry point, and its second stage up to the table; '..' = a byte that varies
STAGE1 = ('b8........608da8........68........6a40680030000068........6a00ff90........8944241cbb........8db5........8bf8'
          '505581fb00000100730e6a056860c0ffff6860fcffffeb0c6a08680083ffff6800fbffff6aff33d233c9ac32c3aa4b7e62e8630000'
          '0073f233ede86600000083e90373068b042441eb228bc18b4c240ce84400000013c0e2f7f7d03b44240483d5013b44240883d50089'
          '0424e82800000013c9e82100000013c97508e82400000083c10203cd2bd97209568d3438f3a45eeb9c585858585dc303d275078b16'
          '83eefc13d2c341e8eeffffff13c9e8e7ffffff72f2c3')
STAGE2_LEN, STAGE2_CRC = 0x25c, 0xbf78e7a3
STAGE2_VARY = (0x8b, 0x91, 0x9c, 0xec, 0xed, 0xee, 0xef, 0x1c2, 0x1c3, 0x1c4, 0x1c5, 0x211, 0x212, 0x213, 0x214, 0x24c, 0x24d, 0x24e, 0x24f)
PROT = {0x10: 0x60000020, 0x20: 0x60000020, 0x40: 0xe0000020, 0x80: 0xe0000020, 0x02: 0x40000040, 0x04: 0xc0000040, 0x08: 0xc0000040}
NAMES = {0x60000020: b'.text', 0xe0000020: b'.textw', 0x40000040: b'.rdata', 0xc0000040: b'.data'}


class Unknown(Exception): pass


def u32(b, o): return struct.unpack_from('<I', b, o)[0]


def stage2_crc(s):
    b = bytearray(s[:STAGE2_LEN])
    for o in STAGE2_VARY: b[o] = 0
    return zlib.crc32(bytes(b))


def lz(img, src, n):
    """the stub's decoder: n bytes unpacked from the stream at img[src:]. Literal bytes are stored xor the low byte
    of the count still to come; control bits come 32 at a time from the same stream."""
    bits, near, far = (5, 0xfffffc60, 0xffffc060) if n < 0x10000 else (8, 0xfffffb00, 0xffff8300)
    out = bytearray(); pos = src; hold = 0; left = n; last = 0xffffffff
    def bit():
        nonlocal hold, pos
        hold <<= 1; c = hold >> 32; hold &= 0xffffffff
        if not hold:
            hold = (u32(img, pos) << 1) | 1; pos += 4
            c = hold >> 32; hold &= 0xffffffff
        return c
    def count():
        c = 1
        while True:
            c = c * 2 + bit()
            if not bit(): return c
    try:
        out.append(img[pos] ^ (left & 0xff)); pos += 1; left -= 1
        while left > 0:
            if not bit():
                out.append(img[pos] ^ (left & 0xff)); pos += 1; left -= 1
                continue
            more = 0; c = count() - 3
            if c < 0: off = last; c += 1
            else:
                for _ in range(bits): c = c * 2 + bit()
                off = ~c & 0xffffffff; last = off
                more = 1 + (off < near) + (off < far); c = 0
            c = c * 2 + bit(); c = c * 2 + bit()
            if not c: c = count() + 2
            c += more; left -= c
            back = (1 << 32) - off
            if left < 0 or back > len(out): raise Unknown('the packed data is damaged')
            for _ in range(c): out.append(out[-back])
    except (IndexError, struct.error):
        raise Unknown('the packed data is damaged')
    return out


def unpack(data):
    """the unpacked PE file for a PEtite-compressed one; None for any other file; Unknown for a stub not known"""
    b = data
    try:
        if b[:2] != b'MZ': return None
        pe = u32(b, 0x3c)
        if b[pe:pe + 4] != b'PE\0\0' or struct.unpack_from('<H', b, pe + 4)[0] != 0x14c: return None
        nsec, optsz = struct.unpack_from('<H', b, pe + 6)[0], struct.unpack_from('<H', b, pe + 20)[0]
        opt = pe + 24; sh = opt + optsz
        if struct.unpack_from('<H', b, opt)[0] != 0x10b or not nsec: return None
        ep, base, salign, falign, isize, hsize = u32(b, opt + 16), u32(b, opt + 28), u32(b, opt + 32), u32(b, opt + 36), u32(b, opt + 56), u32(b, opt + 60)
        secs = []
        for i in range(nsec):
            s = sh + 40 * i; vs, va, rs, rp = struct.unpack_from('<IIII', b, s + 8)
            secs.append([bytes(b[s:s + 8]), va, max(vs, rs), rs, rp, u32(b, s + 36)])
    except struct.error: return None
    name, pva, pvs = secs[-1][0], secs[-1][1], secs[-1][2]
    if name.rstrip(b'\0').lower() != b'petite' or not pva <= ep < pva + pvs: return None
    if isize > 256 << 20 or salign < 0x1000: raise Unknown('unusual image layout')
    img = bytearray(isize)
    img[:min(hsize, len(b))] = b[:hsize]
    for _, va, vs, rs, rp, _ in secs:
        if va + rs > isize: raise Unknown('unusual image layout')
        img[va:va + rs] = b[rp:rp + rs]
    # first stage: must be the stub this reader was written from
    s1 = bytes(img[ep:ep + len(STAGE1) // 2])
    if len(s1) * 2 != len(STAGE1) or any(STAGE1[2 * i:2 * i + 2] != '..' and int(STAGE1[2 * i:2 * i + 2], 16) != s1[i] for i in range(len(s1))):
        raise Unknown('its PEtite stub is a version DAISY does not know')
    if u32(img, ep + 1) != base + pva or (u32(img, ep + 8) + pva) & 0xffffffff: raise Unknown('its PEtite stub is a version DAISY does not know')
    stub_iat = u32(img, opt + 96 + 8 * 12)             # the stub's own import slots: library names are relative to them
    s2 = lz(img, u32(img, ep + 0x30), u32(img, ep + 0x2a))
    if len(s2) < STAGE2_LEN + 4 or stage2_crc(s2) != STAGE2_CRC or u32(s2, 0xd) != STAGE2_LEN:
        raise Unknown('its PEtite stub is a version DAISY does not know')
    marker, imports, relocs = s2[0x8b], u32(s2, 0xec), u32(s2, 0x1c2)
    oep = (ep + 5 + u32(s2, 0x211)) & 0xffffffff
    if s2[0x91] != marker or s2[0x9c] != marker or oep != u32(s2, 0x24c) or oep >= isize: raise Unknown('its PEtite stub is a version DAISY does not know')
    # the records
    recs = []; t = STAGE2_LEN
    while True:
        if t + 4 > len(s2): raise Unknown('the unpacking table is damaged')
        if not u32(s2, t): break
        if t + 0x15 > len(s2): raise Unknown('the unpacking table is damaged')
        src, size, dst, vs2, aside, prot = struct.unpack_from('<IIIIIB', s2, t); t += 0x15
        vsize = vs2 >> 1
        if dst + vsize > isize or size > vsize or src >= isize: raise Unknown('the unpacking table is damaged')
        if size:
            out = lz(img, src, size)       # the whole stream is read before any byte is written, as with "copy aside"
            if len(out) != size: raise Unknown('the packed data is damaged')
            img[dst:dst + size] = out
        if vs2 & 1:                        # calls and jumps stored as marker + 3-byte big-endian target, back to relative
            k = 0
            while k < size - 6:
                op, nx = img[dst + k], img[dst + k + 1]; k += 1
                if op in (0xe8, 0xe9) and nx == marker: pass
                elif op == 0x0f and nx & 0xf0 == 0x80 and img[dst + k + 1] == marker: k += 1
                else: continue
                v = int.from_bytes(img[dst + k + 1:dst + k + 4], 'big'); k += 4
                struct.pack_into('<I', img, dst + k - 4, (v - k) & 0xffffffff)
        img[dst + size:dst + vsize] = bytes(vsize - size)
        recs.append((dst, vsize, prot))
    def cstr(rva):
        e = img.find(b'\0', rva)
        if rva >= isize or e < 0 or e - rva > 512: raise Unknown('the import table is damaged')
        return bytes(img[rva:e])
    # imports
    libs = []; p = imports
    while True:
        if p + 8 > isize: raise Unknown('the import table is damaged')
        slots, nm = u32(img, p), u32(img, p + 4)
        if not slots: break
        dll = cstr((nm + stub_iat) & 0xffffffff); fns = []; q = slots
        while True:
            if q + 4 > isize: raise Unknown('the import table is damaged')
            e = u32(img, q)
            if not e: break
            if e & 0x80000000: fns.append(e & 0xffff)
            else:
                n = cstr(e); fns.append(n); img[e:e + len(n)] = bytes(len(n))     # the stub wipes each name it has used
            q += 4
        libs.append((dll, slots, fns)); img[p:p + 8] = bytes(8); p += 8
    # relocations
    fields = []; p = relocs; at = 0
    while True:
        if p + 4 > isize: raise Unknown('the relocation list is damaged')
        d = u32(img, p)
        if not d: break
        if d & 0xff: at += d & 0xff; p += 1
        else: at += d >> 8; p += 4
        if at + 4 > isize: raise Unknown('the relocation list is damaged')
        struct.pack_into('<I', img, at, (int.from_bytes(img[at:at + 4], 'big') + base) & 0xffffffff); fields.append(at)
    img[relocs:p] = bytes(p - relocs)
    img[ep:ep + 5 + 0xe6] = bytes(5 + 0xe6)            # the stub clears its decoder; its entry jump is not needed: the header names the real entry
    # ---- the new file: sections split where the records say what they hold, plus one section for the standard
    # import and relocation tables (the loader and the rewriter read those)
    cuts = []
    for name, va, vs, rs, rp, ch in secs:
        end = va + ((vs + salign - 1) & -salign); marks = sorted({va, end} | {x for d, n, _ in recs for x in (d, d + n) if va < x < end})
        for a, z in zip(marks, marks[1:]):
            pr = next((pr for d, n, pr in recs if d <= a < d + n), None)
            c = PROT.get(pr, ch & ~0x20000020 | 0x40) if pr is not None else ch & ~0x20000020 | 0x40
            if name.rstrip(b'\0').lower() == b'petite': c = 0x40000040
            nm = name if name.rstrip(b'\0') and pr is None else NAMES.get(c, b'.data') if not name.rstrip(b'\0') else name
            if name.rstrip(b'\0').lower() == b'petite': nm = b'.pstub'   # no longer a packed file (pe2mac/packers.py goes by this name)
            cuts.append([nm, a, z - a, c])
    xva = (isize + salign - 1) & -salign; x = bytearray()
    desc = bytearray(20 * (len(libs) + 1)); x += desc
    for i, (dll, slots, fns) in enumerate(libs):
        ents = []
        for f in fns:
            if isinstance(f, int): ents.append(0x80000000 | f)
            else:
                if len(x) & 1: x += b'\0'
                ents.append(xva + len(x)); x += b'\0\0' + f + b'\0'
        if len(x) & 3: x += bytes(4 - (len(x) & 3))
        oft = xva + len(x)
        for k, e in enumerate(ents): x += struct.pack('<I', e); struct.pack_into('<I', img, slots + 4 * k, e)
        x += bytes(4); nm = xva + len(x); x += dll + b'\0'
        if len(x) & 3: x += bytes(4 - (len(x) & 3))
        struct.pack_into('<IIIII', x, 20 * i, oft, 0, 0, nm, slots)
    imp_size = 20 * (len(libs) + 1)
    rel_rva = xva + len(x); pages = {}
    for f in sorted(fields): pages.setdefault(f & ~0xfff, []).append(f & 0xfff)
    for pg in sorted(pages):
        es = [0x3000 | o for o in pages[pg]]
        if len(es) & 1: es.append(0)
        x += struct.pack('<II', pg, 8 + 2 * len(es)) + b''.join(struct.pack('<H', e) for e in es)
    rel_size = xva + len(x) - rel_rva
    cuts.append([b'.daisy', xva, (len(x) + salign - 1) & -salign, 0x42000040])
    img += x + bytes(((len(x) + salign - 1) & -salign) - len(x))
    falign = max(falign, 0x200)
    hdr = sh + 40 * len(cuts)
    newh = (hdr + falign - 1) & -falign
    if newh > secs[0][1]: raise Unknown('no room for its section table')
    head = bytearray(newh); head[:sh] = img[:sh]
    body = bytearray(); fo = newh
    for i, (nm, va, vs, ch) in enumerate(cuts):
        raw = bytes(img[va:va + vs]).rstrip(b'\0'); raw += bytes(-len(raw) % falign)
        struct.pack_into('<8sIIIIIIHHI', head, sh + 40 * i, nm[:8], vs, va, len(raw), fo if raw else 0, 0, 0, 0, 0, ch)
        body += raw; fo += len(raw)
    struct.pack_into('<H', head, pe + 6, len(cuts))
    struct.pack_into('<I', head, opt + 16, oep)
    struct.pack_into('<I', head, opt + 56, len(img)); struct.pack_into('<I', head, opt + 60, newh)
    struct.pack_into('<I', head, opt + 64, 0)                                   # checksum
    for d, (r, s) in ((1, (xva, imp_size)), (4, (0, 0)), (5, (rel_rva, rel_size)), (11, (0, 0)), (12, (0, 0))):
        struct.pack_into('<II', head, opt + 96 + 8 * d, r, s)
    code = [c for c in cuts if c[3] & 0x20]
    if code: struct.pack_into('<I', head, opt + 20, code[0][1])
    return bytes(head + body)


def main():
    if len(sys.argv) != 2: sys.exit(__doc__)
    top = sys.argv[1]; files = []
    if os.path.isdir(top):
        for root, dirs, fs in os.walk(top):
            files += [os.path.join(root, f) for f in sorted(fs) if f.lower().endswith(('.dll', '.exe'))]
    else: files = [top]
    for f in sorted(files):
        try:
            with open(f, 'rb') as h: head = h.read(4096)
            if head[:2] != b'MZ' or b'petite' not in head.lower(): continue
            with open(f, 'rb') as h: data = h.read()
            out = unpack(data)
        except Unknown as e:
            print(f'petite: {os.path.basename(f)} is compressed with PEtite and was NOT unpacked ({e}); its code cannot be rewritten'); continue
        except OSError as e:
            print(f'petite: {os.path.basename(f)}: {e}'); continue
        if out is None: continue
        tmp = f + '.daisy-tmp'
        with open(tmp, 'wb') as h: h.write(out)
        os.replace(tmp, f)
        print(f'petite: unpacked {os.path.basename(f)} ({len(data)} -> {len(out)} bytes)')


if __name__ == '__main__':
    main()
