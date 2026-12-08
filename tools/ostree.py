#!/usr/bin/env python3
"""ostree.py: Flatpak's packaging read on a Mac, without ostree (DAISY, docs/LINUX.md section 1, Flatpak).

  GVariant     the serialisation every OSTree object is in (gv_parse, gv_build: GLib's normal form, little-endian)
  bundle       a .flatpak single-file bundle: an OSTree static delta superblock whose parts ride inline in its
               metadata (flatpak build-bundle); every object it makes is checked against its SHA-256 and the commit's
               tree is written out (read_bundle)
  repository   a remote OSTree repository in archive mode (a .flatpakref names one): the summary (or summary.idx and
               the per-arch subsummary), the ref's commit, its dirtrees, dirmetas and .filez objects, each fetched and
               checked against its SHA-256 (Repo, fetch_tree); a filter fetches only the files wanted (a runtime's
               libraries one by one)

Formats as ostree and flatpak define them (ostree-core.h, ostree-repo-static-delta-private.h,
ostree-repo-static-delta-processing.c, flatpak-repo-utils.c flatpak_bundle_load): commit (a{sv}aya(say)sstayay),
dirtree (a(say)a(sayay)), dirmeta (uuua(ayay)) with big-endian uid/gid/mode, a file object's checksum over its
length-prefixed header (uuuusa(ayay)) and its content, the archive .filez (a length-prefixed (tuuuusa(ayay)) header,
then raw deflate)."""
import sys; sys.dont_write_bytecode = True
import base64, hashlib, lzma, os, re, struct, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------- GVariant
FIXED = {'y': 1, 'b': 1, 'n': 2, 'q': 2, 'i': 4, 'u': 4, 'h': 4, 'x': 8, 't': 8, 'd': 8}
INTFMT = {'y': 'B', 'b': '?', 'n': 'h', 'q': 'H', 'i': 'i', 'u': 'I', 'h': 'i', 'x': 'q', 't': 'Q', 'd': 'd'}


def _split(sig):
    """a tuple's member types"""
    out, k = [], 0
    while k < len(sig):
        j = _one(sig, k); out.append(sig[k:j]); k = j
    return out


def _one(sig, k):
    """the end of the single complete type starting at sig[k]"""
    c = sig[k]
    if c in 'am': return _one(sig, k + 1)
    if c in '({':
        close = ')' if c == '(' else '}'; k += 1
        while sig[k] != close: k = _one(sig, k)
        return k + 1
    return k + 1


def align(t):
    c = t[0]
    if c in FIXED: return FIXED[c]
    if c in 'sog': return 1
    if c == 'v': return 8
    if c in 'am': return align(t[1:])
    if c in '({': return max([align(m) for m in _split(t[1:-1])] or [1])
    raise ValueError(f'GVariant type {t!r}')


def fixed_size(t):
    """the size of a fixed-size type, or None"""
    c = t[0]
    if c in FIXED: return FIXED[c]
    if c in '({':
        ms, off = _split(t[1:-1]), 0
        if not ms: return 1
        for m in ms:
            f = fixed_size(m)
            if f is None: return None
            a = align(m); off = (off + a - 1) // a * a + f
        a = align(t); return (off + a - 1) // a * a
    return None


def _osize(total):
    return 0 if total == 0 else 1 if total <= 0xff else 2 if total <= 0xffff else 4 if total <= 0xffffffff else 8


def _rd(b, o, w):
    return int.from_bytes(b[o:o + w], 'little') if w else 0


def gv_parse(t, b):
    """a GVariant of type t serialised in b -> Python: numbers, str, bytes (ay), list, tuple, dict (a{..}), and
    (type, value) for a variant"""
    c = t[0]
    if c in FIXED:
        if len(b) != FIXED[c]: return 0 if c != 'd' else 0.0      # GVariant's rule: a wrong size reads as zero
        return struct.unpack('<' + INTFMT[c], b)[0]
    if c in 'sog':
        return b[:-1].decode('utf-8', 'replace') if b and b[-1] == 0 else ''
    if c == 'v':
        z = b.rfind(b'\0')
        if z < 0: return ('()', ())
        vt = b[z + 1:].decode()
        return (vt, gv_parse(vt, b[:z]))
    if c == 'a':
        et = t[1:]
        if et == 'y': return bytes(b)
        fs = fixed_size(et)
        items = []
        if fs is not None:
            items = [gv_parse(et, b[k:k + fs]) for k in range(0, len(b) - len(b) % fs if fs else 0, fs)] if fs else []
        elif b:
            w = _osize(len(b)); last = _rd(b, len(b) - w, w)
            n = (len(b) - last) // w if w else 0
            start, a = 0, align(et)
            for k in range(n):
                end = _rd(b, last + k * w, w)
                start = (start + a - 1) // a * a
                items.append(gv_parse(et, b[start:end])); start = end
        if et[0] == '{': return dict(items)
        return items
    if c in '({':
        ms = _split(t[1:-1]); out = []
        if not ms: return ()
        w = _osize(len(b)); fend = len(b); off = 0
        for k, m in enumerate(ms):
            a = align(m); off = (off + a - 1) // a * a
            fs = fixed_size(m)
            if fs is not None: end = off + fs
            elif k == len(ms) - 1: end = fend
            else: fend -= w; end = _rd(b, fend, w)
            out.append(gv_parse(m, b[off:end])); off = end
        return tuple(out)
    raise ValueError(f'GVariant type {t!r}')


def gv_build(t, v):
    """Python -> a GVariant of type t (normal form): the inverse of gv_parse, for the synthetic bundles and
    repositories the selftest reads"""
    c = t[0]
    if c in FIXED: return struct.pack('<' + INTFMT[c], v)
    if c in 'sog': return v.encode() + b'\0'
    if c == 'v':
        vt, vv = v; return gv_build(vt, vv) + b'\0' + vt.encode()
    if c == 'a':
        et = t[1:]
        if et == 'y': return bytes(v)
        items = list(v.items()) if isinstance(v, dict) else list(v)
        fs = fixed_size(et)
        if fs is not None: return b''.join(gv_build(et, x) for x in items)
        if not items: return b''
        a = align(et); body = b''; ends = []
        for x in items:
            body += b'\0' * ((-len(body)) % a); body += gv_build(et, x); ends.append(len(body))
        for w in (1, 2, 4, 8):
            if _osize(len(body) + w * len(ends)) <= w: break
        return body + b''.join(e.to_bytes(w, 'little') for e in ends)
    if c in '({':
        ms = _split(t[1:-1])
        if not ms: return b'\0'
        body, frames = b'', []
        for k, (m, x) in enumerate(zip(ms, v)):
            a = align(m); body += b'\0' * ((-len(body)) % a); body += gv_build(m, x)
            if fixed_size(m) is None and k != len(ms) - 1: frames.append(len(body))
        fs = fixed_size(t)
        if fs is not None: return body + b'\0' * (fs - len(body))
        for w in (1, 2, 4, 8):
            if _osize(len(body) + w * len(frames)) <= w: break
        return body + b''.join(f.to_bytes(w, 'little') for f in reversed(frames))
    raise ValueError(f'GVariant type {t!r}')


# ---------------------------------------------------------------- OSTree objects
COMMIT, DIRTREE, DIRMETA, FILE = 'commit', 'dirtree', 'dirmeta', 'file'
OBJTYPE = {1: FILE, 2: DIRTREE, 3: DIRMETA, 4: COMMIT}
T_COMMIT, T_DIRTREE, T_DIRMETA = '(a{sv}aya(say)sstayay)', '(a(say)a(sayay))', '(uuua(ayay))'
T_FILEHDR, T_ZFILEHDR = '(uuuusa(ayay))', '(tuuuusa(ayay))'
T_SUPERBLOCK = '(a{sv}tayay' + T_COMMIT + 'aya(uayttay)a(yaytt))'
T_PART = '(a(uuu)aa(ayay)ayay)'
T_SUMMARY = '(a(s(taya{sv}))a{sv})'
T_SUMMARY_IDX = '(a{s(ayaaya{sv})}a{sv})'
be32 = lambda v: int.from_bytes(v.to_bytes(4, 'little'), 'big')


class Bad(Exception):
    pass


def file_header(uid, gid, mode, target='', xattrs=()):
    """the length-prefixed header a file object's checksum starts with (ostree-core.c _ostree_file_header_new)"""
    v = gv_build(T_FILEHDR, (be32(uid), be32(gid), be32(mode), 0, target, sorted(xattrs)))
    return len(v).to_bytes(4, 'big') + b'\0' * 4 + v


def file_checksum(uid, gid, mode, content, target='', xattrs=()):
    h = hashlib.sha256(file_header(uid, gid, mode, target, xattrs))
    if (mode & 0o170000) == 0o100000: h.update(content)
    return h.hexdigest()


class Store:
    """the objects of one commit, by checksum: metadata as bytes, files as (mode, uid, gid, target, content); each
    checked against its checksum as it is added"""

    def __init__(self):
        self.meta, self.files = {}, {}

    def add_meta(self, kind, csum, data):
        if hashlib.sha256(data).hexdigest() != csum: raise Bad(f'{kind} {csum}: its SHA-256 differs')
        self.meta[csum] = (kind, data)

    def add_file(self, csum, uid, gid, mode, content, target='', xattrs=()):
        got = file_checksum(uid, gid, mode, content, target, xattrs)
        if got != csum: raise Bad(f'file {csum}: its SHA-256 differs ({got})')
        self.files[csum] = (mode, uid, gid, target, content)

    def get(self, kind, csum, fetch=None):
        if csum not in self.meta and fetch: fetch(kind, csum)
        if csum not in self.meta: raise Bad(f'{kind} {csum} is not there')
        k, d = self.meta[csum]
        if k != kind: raise Bad(f'{csum} is a {k}, not a {kind}')
        return d


def walk_commit(store, commit_csum, fetch=None):
    """(path, kind, mode, file checksum) of every entry of a commit's tree, directories first"""
    c = gv_parse(T_COMMIT, store.get(COMMIT, commit_csum, fetch))
    out = []

    def tree(prefix, tcsum, mcsum):
        dm = gv_parse(T_DIRMETA, store.get(DIRMETA, mcsum, fetch))
        out.append((prefix, 'dir', be32(dm[2]) & 0o7777, None))
        files, dirs = gv_parse(T_DIRTREE, store.get(DIRTREE, tcsum, fetch))
        for name, fc in files:
            if '/' in name or name in ('.', '..', ''): raise Bad(f'a file named {name!r} in a dirtree')
            out.append((prefix + '/' + name if prefix else name, 'file', 0, fc.hex()))
        for name, tc, mc in dirs:
            if '/' in name or name in ('.', '..', ''): raise Bad(f'a directory named {name!r} in a dirtree')
            tree(prefix + '/' + name if prefix else name, tc.hex(), mc.hex())
    tree('', c[6].hex(), c[7].hex())
    return out


def write_tree(store, entries, root, want=None, fetch_file=None):
    """the entries into a DAISY package root (elf2mac's _Root: names that cannot leave it, links re-aimed inside).
    want(path) -> False skips a file; fetch_file(csum) gets one not yet in the store. Returns (files, links)"""
    nf = nl = 0
    for path, kind, mode, fc in entries:
        if kind == 'dir':
            if path: root.dir(path)
            continue
        if want and not want(path): continue
        if fc not in store.files and fetch_file: fetch_file(fc)
        if fc not in store.files: raise Bad(f'file {fc} ({path}) is not there')
        fmode, _, _, target, content = store.files[fc]
        if (fmode & 0o170000) == 0o120000:
            root.link(path, target); nl += 1
        elif (fmode & 0o170000) == 0o100000:
            import io
            root.file(path, io.BytesIO(content), fmode & 0o777); nf += 1
    return nf, nl


# ---------------------------------------------------------------- static deltas (a .flatpak bundle)
def _varint(b, o):
    r = sh = 0
    while True:
        if o >= len(b) or sh > 63: raise Bad('a static delta operation runs past its end')
        x = b[o]; o += 1; r |= (x & 0x7f) << sh; sh += 7
        if not x & 0x80: return r, o


def delta_part(raw):
    """a delta part (compression byte, then the payload variant): 0 none, 'x' xz/lzma"""
    if not raw: raise Bad('an empty static delta part')
    kind, body = raw[0], raw[1:]
    if kind == ord('x'): body = lzma.decompress(body)
    elif kind != 0: raise Bad(f'static delta part compression {kind!r}')
    return gv_parse(T_PART, body)


def execute_part(store, objects, part):
    """run a part's operations: each object it names (objects: 33-byte (type, checksum) entries) is made from the
    payload (open-splice-and-close, or open / write / close); set-read-source and bspatch need a commit to start from,
    which a bundle made from nothing never uses"""
    modes, xattrs, payload, ops = part
    targets = [(OBJTYPE.get(objects[k]), objects[k + 1:k + 33].hex()) for k in range(0, len(objects), 33)]
    ti, o, cur = 0, 0, None
    def content_open():
        nonlocal o
        mi, o = _varint(ops, o); xi, o = _varint(ops, o)
        if mi >= len(modes) or xi >= len(xattrs): raise Bad('a static delta mode or xattr index out of range')
        uid, gid, mode = (be32(x) for x in modes[mi])
        return uid, gid, mode, xattrs[xi]
    while o < len(ops):
        op = chr(ops[o]); o += 1
        if op in 'So':
            if ti >= len(targets): raise Bad('a static delta names more objects than its header')
            kind, csum = targets[ti]; ti += 1
        if op == 'S':
            if kind in (COMMIT, DIRTREE, DIRMETA):
                ln, o = _varint(ops, o); off, o = _varint(ops, o)
                if off + ln > len(payload): raise Bad('a static delta reads past its payload')
                store.add_meta(kind, csum, payload[off:off + ln])
            else:
                uid, gid, mode, xa = content_open()
                ln, o = _varint(ops, o); off, o = _varint(ops, o)
                if off + ln > len(payload): raise Bad('a static delta reads past its payload')
                data = payload[off:off + ln]
                if (mode & 0o170000) == 0o120000:
                    store.add_file(csum, uid, gid, mode, b'', data.decode('utf-8', 'surrogateescape'), xa)
                else: store.add_file(csum, uid, gid, mode, data, '', xa)
        elif op == 'o':
            uid, gid, mode, xa = content_open()
            size, o = _varint(ops, o)
            cur = [csum, uid, gid, mode, xa, size, bytearray()]
        elif op == 'w':
            ln, o = _varint(ops, o); off, o = _varint(ops, o)
            if cur is None: raise Bad('a static delta write with no object open')
            if off + ln > len(payload): raise Bad('a static delta reads past its payload')
            cur[6] += payload[off:off + ln]
        elif op == 'c':
            if cur is None: raise Bad('a static delta close with no object open')
            csum, uid, gid, mode, xa, size, data = cur
            if len(data) != size: raise Bad(f'file {csum}: {len(data)} bytes written, {size} announced')
            store.add_file(csum, uid, gid, mode, bytes(data), '', xa); cur = None
        elif op in 'rRB':
            raise Bad('this static delta starts from another commit (set-read-source/bspatch): a bundle is made from nothing')
        else:
            raise Bad(f'static delta operation {op!r}')
    if ti != len(targets): raise Bad(f'a static delta part made {ti} of its {len(targets)} objects')


def delta_path(to_hex):
    """where ostree keeps a delta to a commit made from nothing: deltas/ and the commit checksum in ostree's base64
    (standard base64, '/' written '_', no padding), its first two characters a folder (ostree-core.c
    static_delta_path_base). flatpak build-bundle puts the parts inline in the superblock's metadata under
    <this>/<part number>, and the commit's detached metadata (its signatures) under <this>/commitmeta"""
    b = base64.b64encode(bytes.fromhex(to_hex)).decode().rstrip('=').replace('/', '_')
    return f'deltas/{b[:2]}/{b[2:]}'


def sigs_of(detached):
    """the OpenPGP signatures in a detached metadata or summary.sig dictionary (ostree.gpgsigs: aay)"""
    v = detached.get('ostree.gpgsigs') if isinstance(detached, dict) else None
    return [bytes(x) for x in v[1]] if v and v[0] == 'aay' else []


def check_sigs(keys, sigs, data, what):
    """the key id that signed data, or Bad: unverified signature (none, or none by a trusted key)"""
    import openpgp
    if not sigs: raise Bad(f'unverified signature: {what} carries no signature, and its key is given')
    errs = []
    for sg in sigs:
        try: return openpgp.verify(keys, sg, data)
        except openpgp.Bad as ex: errs.append(str(ex))
    raise Bad(f'unverified signature on {what}: ' + '; '.join(errs))


def read_bundle(data, unsigned_ok=False):
    """a .flatpak bundle -> (store, commit checksum, info): info has the ref, the app's metadata (a key file), origin,
    runtime-repo, collection-id, and signed: the key id that signed the commit (with the keys the bundle carries, which
    is what flatpak install --bundle trusts), 'unsigned' when the bundle carries no keys, or (unsigned_ok, the user's
    DAISY_FLATPAK_UNSIGNED=1) 'NOT VERIFIED: why' when it carries keys and no signature they verify"""
    sb = gv_parse(T_SUPERBLOCK, data)
    meta, ts, frm, to, commit, deps, headers, fallback = sb
    if len(to) != 32: raise Bad('not a Flatpak bundle (the superblock names no commit)')
    if frm: raise Bad('this bundle is a delta from another commit, not a whole app')
    if fallback: raise Bad('this bundle leaves objects to fetch from the network (fallback entries)')
    to_hex = to.hex()
    store = Store()
    store.add_meta(COMMIT, to_hex, gv_build(T_COMMIT, commit))
    keys = {k: v for k, v in meta.items()}
    base = delta_path(to_hex)
    warnings = []
    for i, (ver, csum, size, usize, objects) in enumerate(headers):
        if ver > 0: raise Bad(f'static delta part version {ver}')
        part_key = f'{base}/{i}'
        if part_key not in keys:
            # not under the name ostree gives it: a part found by its number alone is taken with a warning
            part_key = next((k for k in keys if k.startswith('deltas/') and k.split('/')[-1] == str(i)), None)
            if part_key is None: raise Bad(f'static delta part {i} is not inline in the bundle (no {base}/{i})')
            warnings.append(f'part {i} is under {part_key}, not {base}/{i}')
        pt, pv = keys[part_key]
        if pt != '(yay)': raise Bad(f'static delta part {i} has type {pt}')
        raw = bytes([pv[0]]) + pv[1]
        if len(csum) == 32 and hashlib.sha256(raw).digest() != csum: raise Bad(f'static delta part {i}: its SHA-256 differs')
        execute_part(store, objects, delta_part(raw))
    info = {k: v[1] for k, v in keys.items() if k in ('ref', 'metadata', 'origin', 'runtime-repo', 'collection-id') and v[0] == 's'}
    info['warnings'] = warnings
    gk = keys.get('gpg-keys')
    if gk and gk[0] == 'ay' and gk[1]:
        import openpgp
        cm = keys.get(base + '/commitmeta')
        try:
            info['signed'] = check_sigs(openpgp.keyring(gk[1]), sigs_of(cm[1] if cm and cm[0] == 'a{sv}' else {}),
                                        store.meta[to_hex][1], 'the bundle\'s commit')
        except (Bad, openpgp.Bad) as ex:
            if not unsigned_ok: raise Bad(f'{ex} (DAISY_FLATPAK_UNSIGNED=1 converts it anyway)')
            info['signed'] = f'NOT VERIFIED: {ex}'
    else:
        info['signed'] = 'unsigned'
    return store, to_hex, info


# ---------------------------------------------------------------- a remote repository (archive mode)
class Repo:
    """an OSTree repository by URL (https:// or file://), read the way ostree pull reads an archive repository"""

    def __init__(self, url, get=None, keys=None, unsigned_ok=False):
        """keys: the trusted OpenPGP keys (the .flatpakref's or .flatpakrepo's GPGKey): the summary (or summary.idx)
        must carry a signature one of them made (its summary.sig), else Bad: unverified signature - unless unsigned_ok
        (DAISY_FLATPAK_UNSIGNED=1), which goes on and says so in .signed. No keys: nothing to check (.signed 'unsigned')"""
        self.url = url.rstrip('/') + '/'
        self.get = get or self._urlopen
        self.store = Store()
        self.keys, self.unsigned_ok, self.signed = keys, unsigned_ok, None

    def _signed(self, name, data):
        if not self.keys: self.signed = 'unsigned (no key given)'; return
        try:
            sig = gv_parse('a{sv}', self.get(self.url + name + '.sig')); what = name
        except Exception as ex:
            sig = {}; what = f'{name} ({name}.sig could not be read: {ex})'
        try: self.signed = check_sigs(self.keys, sigs_of(sig), data, what)
        except Bad as ex:
            if not self.unsigned_ok: raise Bad(f'{ex} (DAISY_FLATPAK_UNSIGNED=1 converts it anyway)')
            self.signed = f'NOT VERIFIED: {ex}'

    @staticmethod
    def _urlopen(url):
        import urllib.request
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'DAISY'}), timeout=120) as r: return r.read()

    def refs(self, arch=None):
        """{ref: commit checksum} from the summary, or from summary.idx and the subsummary of arch"""
        try:
            idxb = self.get(self.url + 'summary.idx'); idx = gv_parse(T_SUMMARY_IDX, idxb)
        except Exception:
            idx = None
        if idx and idx[0]:
            self._signed('summary.idx', idxb)        # the subsummaries are checked by the SHA-256 the index gives
            out = {}
            for name, (digest, _hist, _m) in idx[0].items():
                if arch and name != arch and not name.startswith(arch + '-'): continue
                z = self.get(self.url + f'summaries/{digest.hex()}.gz')
                try: s = zlib.decompress(z, 47)          # gzip or zlib
                except zlib.error: s = zlib.decompress(z, -15)
                if hashlib.sha256(s).hexdigest() != digest.hex(): raise Bad(f'subsummary {name}: its SHA-256 differs')
                out.update({r: v[1].hex() for r, v in gv_parse(T_SUMMARY, s)[0]})
            return out
        sb = self.get(self.url + 'summary')
        self._signed('summary', sb)
        return {r: v[1].hex() for r, v in gv_parse(T_SUMMARY, sb)[0]}

    def fetch(self, kind, csum):
        if not re.fullmatch(r'[0-9a-f]{64}', csum): raise Bad(f'a checksum {csum!r}')
        path = f'objects/{csum[:2]}/{csum[2:]}.' + (kind if kind != FILE else 'filez')
        b = self.get(self.url + path)
        if kind != FILE: self.store.add_meta(kind, csum, b); return
        if len(b) < 8: raise Bad(f'file {csum}: a truncated archive object')
        hl = int.from_bytes(b[:4], 'big')
        if hl > len(b) - 8: raise Bad(f'file {csum}: its header runs past it')
        size, uid, gid, mode, rdev, target, xattrs = gv_parse(T_ZFILEHDR, b[8:8 + hl])
        uid, gid, mode = be32(uid), be32(gid), be32(mode)
        content = zlib.decompress(b[8 + hl:], -15) if (mode & 0o170000) == 0o100000 else b''
        self.store.add_file(csum, uid, gid, mode, content, target, xattrs)

    def fetch_file(self, csum): self.fetch(FILE, csum)


def bundle_tree(path, root, unsigned_ok=False):
    """a .flatpak bundle written out into root (a _Root): (info, files, links)"""
    store, commit, info = read_bundle(open(path, 'rb').read(), unsigned_ok)
    ents = walk_commit(store, commit)
    nf, nl = write_tree(store, ents, root)
    return info, nf, nl


def fetch_tree(repo, ref, root, want=None, arch=None):
    """a ref of a remote repository written out into root: (commit, files, links). want(path) -> False skips a file
    (its object is never fetched)"""
    refs = repo.refs(arch)
    if ref not in refs: raise Bad(f'{ref} is not in {repo.url} (it has {len(refs)} refs)')
    commit = refs[ref]
    ents = walk_commit(repo.store, commit, repo.fetch)
    nf, nl = write_tree(repo.store, ents, root, want, repo.fetch_file)
    return commit, nf, nl
