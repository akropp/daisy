#!/usr/bin/env python3
"""openpgp.py: OpenPGP detached signatures checked in plain Python (DAISY: Flatpak summaries, commits and bundles).

What OSTree signs with GnuPG: a v4 signature packet over a binary document (signature type 0x00), made by an RSA key
(PKCS#1 v1.5) or an Ed25519 key (EdDSA, algorithm 22, or Ed25519, algorithm 27), with SHA-1/224/256/384/512. The
trusted keys are the ones the .flatpakref or the remote names (GPGKey, a keyring in binary or ASCII armour); a
subkey counts only with a valid binding signature from its primary key. Nothing here needs GnuPG, so every Mac can
check; the selftest checks this code against GnuPG's own keys and signatures where GnuPG is installed.

Not done (said where it matters): revocations and key or signature expiry are not read."""
import sys; sys.dont_write_bytecode = True
import base64, hashlib, re, struct

HASHES = {1: 'md5', 2: 'sha1', 8: 'sha256', 9: 'sha384', 10: 'sha512', 11: 'sha224'}
# DigestInfo prefixes for EMSA-PKCS1-v1_5 (RFC 8017 9.2)
DIGESTINFO = {
    'sha1': bytes.fromhex('3021300906052b0e03021a05000414'),
    'sha224': bytes.fromhex('302d300d06096086480165030402040500041c'),
    'sha256': bytes.fromhex('3031300d060960864801650304020105000420'),
    'sha384': bytes.fromhex('3041300d060960864801650304020205000430'),
    'sha512': bytes.fromhex('3051300d060960864801650304020305000440'),
}
ED25519_OID = bytes.fromhex('2b06010401da470f01')


class Bad(Exception):
    pass


# ---------------------------------------------------------------- packets
def dearmor(b):
    """binary OpenPGP data from binary or ASCII armour (every armoured block, concatenated)"""
    if b.lstrip()[:5] != b'-----': return b
    out = b''
    for block in re.findall(rb'-----BEGIN PGP [A-Z ]+-----\r?\n(.*?)-----END PGP', b, re.S):
        lines = block.split(b'\n')
        k = next((i for i, ln in enumerate(lines) if not ln.strip()), -1)   # headers end at the first empty line
        body = b''.join(ln.strip() for ln in lines[k + 1:] if ln.strip() and not ln.startswith(b'='))
        out += base64.b64decode(body)
    return out


def packets(b):
    """(tag, body) of every packet, old and new formats"""
    o, out = 0, []
    while o < len(b):
        h = b[o]; o += 1
        if not h & 0x80: raise Bad('not OpenPGP data')
        if h & 0x40:                                   # new format
            tag = h & 0x3f
            l0 = b[o]; o += 1
            if l0 < 192: n = l0
            elif l0 < 224: n = ((l0 - 192) << 8) + b[o] + 192; o += 1
            elif l0 == 255: n = struct.unpack_from('>I', b, o)[0]; o += 4
            else: raise Bad('partial-length OpenPGP packets are not used for keys or signatures')
        else:
            tag, lt = (h >> 2) & 0xf, h & 3
            if lt == 0: n = b[o]; o += 1
            elif lt == 1: n = struct.unpack_from('>H', b, o)[0]; o += 2
            elif lt == 2: n = struct.unpack_from('>I', b, o)[0]; o += 4
            else: n = len(b) - o
        if o + n > len(b): raise Bad('an OpenPGP packet runs past its data')
        out.append((tag, b[o:o + n])); o += n
    return out


def _mpi(b, o):
    bits = struct.unpack_from('>H', b, o)[0]; n = (bits + 7) // 8
    return int.from_bytes(b[o + 2:o + 2 + n], 'big'), o + 2 + n


class Key:
    """a v4 public key or subkey packet: algorithm, its numbers, fingerprint and key id"""

    def __init__(self, body):
        if body[0] != 4: raise Bad(f'OpenPGP key version {body[0]}')
        self.body, self.algo, self.pub = body, body[5], None
        self.fpr = hashlib.sha1(b'\x99' + len(body).to_bytes(2, 'big') + body).digest()
        self.keyid = self.fpr[-8:]
        o = 6
        if self.algo in (1, 3):
            self.n, o = _mpi(body, o); self.e, o = _mpi(body, o)
        elif self.algo in (22, 27):
            if self.algo == 22:
                ol = body[o]; oid = body[o + 1:o + 1 + ol]; o += 1 + ol
                if oid != ED25519_OID: raise Bad('an EdDSA key on a curve other than Ed25519')
                q, o = _mpi(body, o)
                qb = q.to_bytes((q.bit_length() + 7) // 8, 'big')
                if len(qb) != 33 or qb[0] != 0x40: raise Bad('an Ed25519 point not in the 0x40 form')
                self.pub = qb[1:]
            else:
                self.pub = body[o:o + 32]
        else:
            self.pub = None                            # an algorithm this module does not check (DSA, ECDSA)


class Sig:
    """a v4 signature packet: what it signs over, its issuer, its numbers"""

    def __init__(self, body):
        if body[0] != 4: raise Bad(f'OpenPGP signature version {body[0]}')
        self.type, self.algo, self.hash = body[1], body[2], body[3]
        hl = struct.unpack_from('>H', body, 4)[0]
        self.hashed = body[:6 + hl]
        ul = struct.unpack_from('>H', body, 6 + hl)[0]
        self.issuers = set()
        for sub in (body[6:6 + hl], body[8 + hl:8 + hl + ul]):
            o = 0
            while o < len(sub):
                l0 = sub[o]; o += 1
                if l0 < 192: n = l0
                elif l0 < 255: n = ((l0 - 192) << 8) + sub[o] + 192; o += 1
                else: n = struct.unpack_from('>I', sub, o)[0]; o += 4
                t, v = sub[o] & 0x7f, sub[o + 1:o + n]; o += n
                if t == 16: self.issuers.add(v)                      # issuer key id
                if t == 33 and v[:1] == b'\x04': self.issuers.add(v[-8:])   # issuer fingerprint (v4)
        o = 8 + hl + ul
        self.left16 = body[o:o + 2]; o += 2
        self.mpis = []
        while o < len(body):
            v, o = _mpi(body, o); self.mpis.append(v)

    def digest(self, data):
        name = HASHES.get(self.hash)
        if name is None or name == 'md5': raise Bad(f'OpenPGP hash algorithm {self.hash}')
        h = hashlib.new(name, data)
        h.update(self.hashed)
        h.update(b'\x04\xff' + len(self.hashed).to_bytes(4, 'big'))
        d = h.digest()
        if d[:2] != self.left16: raise Bad('the signature\'s hash does not start as it says (wrong data, or damaged)')
        return name, d


# ---------------------------------------------------------------- the two algorithms
def rsa_ok(key, sig, name, digest):
    if not sig.mpis: return False
    k = (key.n.bit_length() + 7) // 8
    em = pow(sig.mpis[0], key.e, key.n).to_bytes(k, 'big')
    t = DIGESTINFO[name] + digest
    return em == b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t


_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y, sign):
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P: x = x * _I % _P
    if (x * x - xx) % _P: return None
    if x & 1 != sign: x = _P - x
    return x


def _decode(b):
    y = int.from_bytes(b, 'little'); s = y >> 255; y &= (1 << 255) - 1
    if y >= _P: return None
    x = _xrecover(y, s)
    return None if x is None else (x, y, 1, x * y % _P)


def _add(P, Q):
    x1, y1, z1, t1 = P; x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _P; b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * t1 * t2 * _D % _P; d = 2 * z1 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1: Q = _add(Q, P)
        P = _add(P, P); s >>= 1
    return Q


def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _P == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _P == 0


_BY = 4 * pow(5, _P - 2, _P) % _P
_B = (_xrecover(_BY, 0), _BY, 1, _xrecover(_BY, 0) * _BY % _P)


def ed25519_ok(pub, sig64, msg):
    """RFC 8032 Ed25519 verification"""
    A, R = _decode(pub), _decode(sig64[:32])
    if A is None or R is None: return False
    S = int.from_bytes(sig64[32:], 'little')
    if S >= _L: return False
    h = int.from_bytes(hashlib.sha512(sig64[:32] + pub + msg).digest(), 'little') % _L
    return _eq(_mul(S, _B), _add(R, _mul(h, A)))


def check(key, sig, data):
    """True when sig is key's valid signature over data (the bytes the signature's own fields say it hashes)"""
    if key.pub is None and key.algo not in (1, 3): return False
    if sig.algo != key.algo and not (key.algo == 22 and sig.algo == 22): return False
    name, d = sig.digest(data)
    if key.algo in (1, 3): return rsa_ok(key, sig, name, d)
    if key.algo == 22:
        if len(sig.mpis) != 2: return False
        rs = sig.mpis[0].to_bytes(32, 'big') + sig.mpis[1].to_bytes(32, 'big')
        return ed25519_ok(key.pub, rs, d)            # EdDSA in OpenPGP v4 signs the digest
    if key.algo == 27:
        return False                                  # algorithm 27 keeps its signature as raw bytes: not in v4 use
    return False


# ---------------------------------------------------------------- keyrings and verdicts
def keyring(data):
    """the signing keys of a keyring: every primary key, and every subkey whose binding signature its primary made"""
    out, primary, last_sub = [], None, None
    for tag, body in packets(dearmor(data)):
        if tag == 6:
            primary = Key(body); out.append(primary); last_sub = None
        elif tag == 14 and primary is not None:
            last_sub = Key(body)
        elif tag == 2 and last_sub is not None:
            try: s = Sig(body)
            except Bad: continue
            if s.type != 0x18: continue
            bound = b'\x99' + len(primary.body).to_bytes(2, 'big') + primary.body + b'\x99' + len(last_sub.body).to_bytes(2, 'big') + last_sub.body
            try:
                if check(primary, s, bound): out.append(last_sub); last_sub = None
            except Bad: pass
    if not out: raise Bad('no OpenPGP public key in the keyring')
    return out


def verify(keys, sigdata, data):
    """the key id (hex) of the first trusted key whose signature in sigdata (one or more signature packets) covers
    data, else Bad naming why"""
    seen = []
    for tag, body in packets(dearmor(sigdata)):
        if tag != 2: continue
        s = Sig(body)
        if s.type not in (0x00, 0x01): seen.append(f'signature type {s.type:#x}'); continue
        for k in keys:
            if s.issuers and k.keyid not in s.issuers: continue
            try:
                if check(k, s, data): return k.keyid.hex()
            except Bad as ex: seen.append(str(ex)); continue
        seen.append('issuer ' + ','.join(i.hex() for i in s.issuers) + ' not trusted or not matching')
    raise Bad('unverified signature: ' + ('; '.join(seen) if seen else 'no signature packet'))
