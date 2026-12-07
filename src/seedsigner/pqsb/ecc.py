"""secp256k1 and ECDSA, as Bitcoin uses them. Plain Python, for keys and witnesses, not for search.

A multiplication runs in Jacobian coordinates, so it inverts once, at the end. Multiples of G come from a table of
d 16^i G, built at the first use: 64 additions and no doubling. Any other point takes four bits of the scalar a step.
Not constant time: Python's integers are not."""
import hashlib
import hmac

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141     # the group order, q in the formulas
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
INF = None


def inv(a, m=N):
    return pow(a % m, -1, m)


def add(p1, p2):
    if p1 is INF: return p2
    if p2 is INF: return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0: return INF
        lam = 3 * x1 * x1 * inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * inv(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def neg(pt):
    return INF if pt is INF else (pt[0], (-pt[1]) % P)


# ---- Jacobian coordinates: (X, Y, Z) is the point (X / Z^2, Y / Z^3), and Z = 0 the point at infinity
_JINF = (1, 1, 0)


def _jdbl(p):
    X, Y, Z = p
    YY = Y * Y % P
    S = 4 * X * YY % P
    M = 3 * X * X % P
    X3 = (M * M - 2 * S) % P
    return X3, (M * (S - X3) - 8 * YY * YY) % P, 2 * Y * Z % P


def _jadd(p, q):
    X1, Y1, Z1 = p
    X2, Y2, Z2 = q
    if not Z1: return q
    if not Z2: return p
    Z1Z1, Z2Z2 = Z1 * Z1 % P, Z2 * Z2 % P
    U1, S1 = X1 * Z2Z2 % P, Y1 * Z2 * Z2Z2 % P
    H, R = (X2 * Z1Z1 - U1) % P, (Y2 * Z1 * Z1Z1 - S1) % P
    if not H: return _jdbl(p) if not R else _JINF
    HH = H * H % P
    HHH, V = H * HH % P, U1 * HH % P
    X3 = (R * R - HHH - 2 * V) % P
    return X3, (R * (V - X3) - S1 * HHH) % P, H * Z1 * Z2 % P


def _jadd_affine(p, q):
    """p + q for q = (x, y), not the point at infinity."""
    X1, Y1, Z1 = p
    x2, y2 = q
    if not Z1: return x2, y2, 1
    Z1Z1 = Z1 * Z1 % P
    H, R = (x2 * Z1Z1 - X1) % P, (y2 * Z1 * Z1Z1 - Y1) % P
    if not H: return _jdbl(p) if not R else _JINF
    HH = H * H % P
    HHH, V = H * HH % P, X1 * HH % P
    X3 = (R * R - HHH - 2 * V) % P
    return X3, (R * (V - X3) - Y1 * HHH) % P, H * Z1 % P


def _affine(p):
    X, Y, Z = p
    if not Z: return INF
    zi = inv(Z, P)
    zz = zi * zi % P
    return X * zz % P, Y * zz * zi % P


_G_TABLE = []                                # _G_TABLE[i][d - 1] = d 16^i G, for d = 1 .. 15


def _g_table():
    rows, base = [], (G[0], G[1], 1)
    for _ in range(64):
        row = [base]
        for _ in range(14): row.append(_jadd(row[-1], base))
        rows.append(row)
        base = _jadd(row[-1], base)
    flat = [p for row in rows for p in row]  # to affine with one inversion: the inverse of every Z from their product
    acc, partial = 1, []
    for _, _, Z in flat:
        partial.append(acc); acc = acc * Z % P
    acc = inv(acc, P)
    out = [None] * len(flat)
    for k in range(len(flat) - 1, -1, -1):
        X, Y, Z = flat[k]
        zi = acc * partial[k] % P; acc = acc * Z % P
        zz = zi * zi % P
        out[k] = (X * zz % P, Y * zz * zi % P)
    _G_TABLE.extend(out[15 * i:15 * i + 15] for i in range(64))


def _mul_g(k):
    """k G in Jacobian coordinates, 0 <= k < N."""
    if not _G_TABLE: _g_table()
    out = _JINF
    for row in _G_TABLE:
        d = k & 15
        if d: out = _jadd_affine(out, row[d - 1])
        k >>= 4
        if not k: break
    return out


def _mul_point(k, pt):
    """k pt in Jacobian coordinates, 0 <= k < N, pt not the point at infinity."""
    one = (pt[0], pt[1], 1)
    if k < 16:
        out = _JINF
        for bit in bin(k)[2:]:
            out = _jdbl(out)
            if bit == '1': out = _jadd_affine(out, pt)
        return out
    table = [_JINF, one]
    for d in range(2, 16): table.append(_jdbl(table[d // 2]) if d % 2 == 0 else _jadd_affine(table[d - 1], pt))
    out = _JINF
    for shift in range((k.bit_length() + 3) // 4 * 4 - 4, -1, -4):
        out = _jdbl(_jdbl(_jdbl(_jdbl(out))))
        d = (k >> shift) & 15
        if d: out = _jadd(out, table[d])
    return out


def mul(k, pt=G):
    k %= N
    if pt is INF or not k: return INF
    return _affine(_mul_g(k) if pt == G else _mul_point(k, pt))


def lift_x(x, odd=False):
    """The point with x-coordinate x and the given parity of y, or None."""
    if not 0 <= x < P: return None
    ysq = (pow(x, 3, P) + 7) % P
    y = pow(ysq, (P + 1) // 4, P)
    if y * y % P != ysq: return None
    return (x, y if (y & 1) == odd else P - y)


def compress(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, 'big')


def decompress(b):
    if len(b) == 33 and b[0] in (2, 3):
        return lift_x(int.from_bytes(b[1:], 'big'), b[0] == 3)
    if len(b) == 65 and b[0] == 4:
        pt = (int.from_bytes(b[1:33], 'big'), int.from_bytes(b[33:], 'big'))
        return pt if (pt[1] ** 2 - pt[0] ** 3 - 7) % P == 0 else None
    return None


def verify(pub, z, r, s):
    """ECDSA as Bitcoin Core checks it, after the signature's second number is brought to the low half."""
    if pub is INF or not (1 <= r < N and 1 <= s < N): return False
    w = inv(s)
    pt = _affine(_jadd(_mul_g(z * w % N), _mul_point(r * w % N, pub)))
    return pt is not INF and pt[0] % N == r


def _rfc6979(key, z):
    x, h = key.to_bytes(32, 'big'), (z % N).to_bytes(32, 'big')
    v, k = b'\x01' * 32, b'\x00' * 32
    k = hmac.new(k, v + b'\x00' + x + h, hashlib.sha256).digest(); v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b'\x01' + x + h, hashlib.sha256).digest(); v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        n = int.from_bytes(v, 'big')
        if 1 <= n < N: return n
        k = hmac.new(k, v + b'\x00', hashlib.sha256).digest(); v = hmac.new(k, v, hashlib.sha256).digest()


def sign(key, z):
    """ECDSA with the nonce of RFC 6979 and a low second number."""
    k = _rfc6979(key, z)
    r = mul(k)[0] % N
    s = inv(k) * (z + r * key) % N
    assert r and s
    return r, min(s, N - s)


def der_int(v):
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, 'big')
    return b'\x00' + b if b[0] & 0x80 else b


def der(r, s, hashtype=1):
    """A signature in strict DER, with its hash-type byte."""
    a, b = der_int(r), der_int(s)
    body = b'\x02' + bytes([len(a)]) + a + b'\x02' + bytes([len(b)]) + b
    return b'\x30' + bytes([len(body)]) + body + bytes([hashtype])


def parse_der(sig):
    """(r, s, hashtype) of a signature with its type byte, or None if it is not strict DER."""
    try:
        if sig[0] != 0x30 or sig[1] != len(sig) - 3 or sig[2] != 2: return None
        lr = sig[3]; r = sig[4:4 + lr]
        if sig[4 + lr] != 2: return None
        ls = sig[5 + lr]; s = sig[6 + lr:6 + lr + ls]
        if 6 + lr + ls != len(sig) - 1: return None
        for x in (r, s):
            if not x or x[0] & 0x80 or (len(x) > 1 and x[0] == 0 and not x[1] & 0x80): return None
        return int.from_bytes(r, 'big'), int.from_bytes(s, 'big'), sig[-1]
    except IndexError:
        return None


def der_len(v):
    """Bytes of a positive number in a signature."""
    return len(der_int(v))
