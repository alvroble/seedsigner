"""The short-distance predicate, and its ECDSA form.

k = (q + 1) / 2 is public, R = kG, and r = X(R) has 21 bytes. A committed opening is the signature Sigma = (r, s).
For a digest pair (z0, z1) put d = (z0 - z1) / k. The opening passes with sign e when t = d + e s, folded to
u = min(t, q - t), gives a short signature T = (r, u) of exactly D bytes. The keys A, B then make the four checks

    (Sigma, A) at z1,  (T, B) at z1,  (Sigma, B) at z0,  (T, A) at z0

hold. An attacker may use any T within D bytes; the correction delta below bounds its chance.
"""
import functools
import math

from . import ecc

N = ecc.N
K = (N + 1) // 2
KINV = 2
R = ecc.mul(K)
r = R[0] % N
RINV = ecc.inv(r)
assert r == 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63 and ecc.der_len(r) == 21 and ecc.der_len(N - r) == 33


def bounds(D):
    """(a, L): T = (r, u) has exactly D bytes when a <= u <= L, with b = D - 28 bytes for u."""
    b = D - 28
    if b < 2: raise ValueError('D below 30')
    return 1 << (8 * b - 9), (1 << (8 * b - 1)) - 1


def sign_of(z0, z1, s, D):
    """The sign e in (1, -1) for which the opening (r, s) gives T of exactly D bytes, or 0."""
    a, L = bounds(D)
    d = (z0 - z1) * KINV % N
    for e in (1, -1):
        t = (d + e * s) % N
        if a <= min(t, N - t) <= L: return e
    return 0


def items(z0, z1, s, e):
    """(T, A, B) for an opening (r, s) that passes with sign e: T in strict DER with type ALL, the keys compressed.
    None when a key would be the point at infinity (the zero-key case; the signer tries another nonce)."""
    t = ((z0 - z1) * KINV + e * s) % N
    c = e * s * K % N                                   # e s R = c G
    a, b = (c - z1) * RINV % N, (-c - z0) * RINV % N
    if a == 0 or b == 0: return None
    return ecc.der(r, min(t, N - t)), ecc.compress(ecc.mul(a)), ecc.compress(ecc.mul(b))


def near_keys(keys, L, z0=0):
    """(n, prefixes): a digest z1 can pass against z0 only if its first n bytes are in `prefixes`. A first test
    that never refuses a passing digest; the exact test decides those it lets through.

    keys: the signed scalars e s mod q. A digest passes when 2 (z1 - z0) lies within L of one of them, k, mod q.
    With h = (q + 1) / 2, the inverse of 2, that is z1 within L / 2 + 1 of g = h (k + 2 z0) or of g + h: two windows
    a scalar. n is the most bytes, up to 15, for which a window is no wider than the 2^(256 - 8 n) digests of a
    prefix, so a window meets at most the prefixes of its two ends. A window that runs past q comes back at 0, where
    its end's prefix is; and a digest of q or more has every bit of its first 127 set, so the prefix of all ones is
    always let through."""
    half, m = (N + 1) // 2, L // 2 + 1
    n = max(0, min(15, (256 - (2 * m + 1).bit_length()) // 8))
    shift = 256 - 8 * n
    out = {(1 << 8 * n) - 1}
    for k in keys:
        g = (k + 2 * z0) * half % N
        for c in (g, g + half):
            out.add((c - m) % N >> shift); out.add((c + m) % N >> shift)
    return n, out


# ---------------------------------------------------------------- chances
def p_exact(D, s=None):
    """The chance that a uniform d lets one opening pass at exactly D bytes. s: a small public scalar, for the legacy
    lock, whose windows overlap; None for a secret scalar of the P2WSH lock, whose four windows are apart."""
    a, L = bounds(D)
    n = L - a + 1
    return (2 * n + 4 * s) / N if s else 4 * n / N


def p_upto(D, s=None):
    """The chance for T of at most D bytes, with first number r: the attacker's distance term."""
    a, L = bounds(D)
    return (2 * L + 2 * s + 1) / N if s else 4 * L / N


def _count_len(l):
    """Nonzero scalars below q whose DER payload has exactly l bytes."""
    if l < 1: return 0
    lo = 1 if l == 1 else 1 << (8 * l - 9)
    hi = min((1 << (8 * l - 1)) - 1, N - 1)
    return max(0, hi - lo + 1)


@functools.lru_cache(maxsize=None)
def delta(D):
    """The correction delta for a limit of D bytes: other first numbers x, x = -r, and other hash types."""
    c = D - 7 - ecc.der_len(N - r)
    Lc = (1 << (8 * c - 1)) - 1 if c >= 1 else 0
    pq = ecc.P - N                                      # first numbers below p - q have four points, not two
    KD = JD = 0
    for lx in range(1, 34):
        for lt in range(1, 34):
            if lx + lt > D - 7: continue
            n_t = _count_len(lt)
            KD += _count_len(lx) * n_t
            lo = 1 if lx == 1 else 1 << (8 * lx - 9)
            hi = min((1 << (8 * lx - 1)) - 1, pq - 1)
            JD += max(0, hi - lo + 1) * n_t
    return 4 * Lc / N + 256 * (16 * KD + 48 * JD) / N ** 2


def ff(n, k):
    """The falling factorial (n)_k."""
    return math.prod(range(n - k + 1, n + 1))
