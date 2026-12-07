"""Bitcoin Script: opcodes, pushes, numbers, parsing, and FindAndDelete as Bitcoin Core does it."""
import functools
import hashlib

OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_1 = 0x00, 0x4c, 0x4d, 0x51
OP_DROP, OP_2DROP, OP_DUP, OP_OVER, OP_PICK, OP_ROLL, OP_SWAP = 0x75, 0x6d, 0x76, 0x78, 0x79, 0x7a, 0x7c
OP_SIZE, OP_EQUALVERIFY, OP_ADD, OP_MIN, OP_HASH160 = 0x82, 0x88, 0x93, 0xa3, 0xa9
OP_RIPEMD160, OP_SHA1, OP_SHA256 = 0xa6, 0xa7, 0xa8
OP_DEPTH, OP_10 = 0x74, 0x5a
OP_2DUP, OP_2SWAP = 0x6e, 0x72
OP_3DUP, OP_ROT, OP_TUCK = 0x6f, 0x7b, 0x7d
OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY = 0xab, 0xac, 0xad, 0xae, 0xaf
OP_TRUE = OP_1

MAX_OPS, MAX_SCRIPT, MAX_PUSH, MAX_STACK = 201, 10_000, 520, 1_000


def ripemd160(b):
    """RIPEMD160 from OpenSSL where it is offered; OpenSSL 3 often leaves it out, so fall back to embit's."""
    try:
        return hashlib.new('ripemd160', b).digest()
    except ValueError:
        from embit.util.py_ripemd160 import ripemd160 as _r
        return _r(b)


def hash160(b):
    return ripemd160(hashlib.sha256(b).digest())


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def push(data):
    """The shortest push of a byte string."""
    n = len(data)
    if n == 0: return bytes([OP_0])
    if n <= 75: return bytes([n]) + data
    if n <= 255: return bytes([OP_PUSHDATA1, n]) + data
    if n <= MAX_PUSH: return bytes([OP_PUSHDATA2]) + n.to_bytes(2, 'little') + data
    raise ValueError('a push of more than 520 bytes')


def encode_num(v):
    """A script number in its shortest form."""
    if v == 0: return b''
    out, a = bytearray(), abs(v)
    while a:
        out.append(a & 0xff); a >>= 8
    if out[-1] & 0x80: out.append(0x80 if v < 0 else 0)
    elif v < 0: out[-1] |= 0x80
    return bytes(out)


def decode_num(b):
    if not b: return 0
    v = int.from_bytes(b, 'little'); top = 1 << (8 * len(b) - 1)
    return -(v ^ top) if v & top else v


def num(v):
    """The shortest push of a number: OP_0, OP_1 to OP_16, or bytes."""
    if v == 0: return bytes([OP_0])
    if 1 <= v <= 16: return bytes([OP_1 + v - 1])
    return push(encode_num(v))


def parse(script):
    """(opcode, the item's bytes) for each item."""
    i = 0
    while i < len(script):
        o = script[i]; j = i + 1
        if 1 <= o <= 0x4b: j += o
        elif o == OP_PUSHDATA1: j += 1 + script[i + 1]
        elif o == OP_PUSHDATA2: j += 2 + int.from_bytes(script[i + 1:i + 3], 'little')
        elif o == 0x4e: j += 4 + int.from_bytes(script[i + 1:i + 5], 'little')
        if j > len(script): raise ValueError('a push runs past the end of the script')
        yield o, script[i:j]
        i = j


def push_value(o, item):
    """The bytes a push puts on the stack, or None if the item is not a push."""
    if o == OP_0: return b''
    if o <= 0x4b: return item[1:]
    if o == OP_PUSHDATA1: return item[2:]
    if o == OP_PUSHDATA2: return item[3:]
    if o == 0x4f: return b'\x81'
    if 0x51 <= o <= 0x60: return bytes([o - 0x50])
    return None


def separators_after(script):
    """The byte offsets just after each OP_CODESEPARATOR."""
    out, at = [], 0
    for o, item in parse(script):
        at += len(item)
        if o == OP_CODESEPARATOR: out.append(at)
    return out


def strip_separators(script):
    """The script as a legacy digest serialises it: OP_CODESEPARATOR left out. The last results are kept: a spend's
    checks ask for the same few script codes many times."""
    return _strip_separators(bytes(script))


@functools.lru_cache(maxsize=64)
def _strip_separators(script):
    return b''.join(item for o, item in parse(script) if o != OP_CODESEPARATOR)


def find_and_delete(script, sig):
    """Bitcoin Core's FindAndDelete: removes the push of `sig` wherever it starts at an opcode boundary."""
    pat = push(sig)
    if pat not in script: return bytes(script)          # it starts nowhere, so at no opcode boundary: nothing goes
    out, i = bytearray(), 0
    while i < len(script):
        while script[i:i + len(pat)] == pat:
            i += len(pat)
        if i >= len(script): break
        start = i
        o = script[i]; i += 1
        if 1 <= o <= 0x4b: i += o
        elif o == OP_PUSHDATA1: i += 1 + script[i]
        elif o == OP_PUSHDATA2: i += 2 + int.from_bytes(script[i:i + 2], 'little')
        elif o == 0x4e: i += 4 + int.from_bytes(script[i:i + 4], 'little')
        out += script[start:i]
    return bytes(out)


def count_ops(script):
    """Counted operations as Bitcoin Core counts them for the 201 limit: every opcode above OP_16, and the keys of
    each OP_CHECKMULTISIG, read from the small number pushed in front of it."""
    n, last = 0, None
    for o, item in parse(script):
        if o > 0x60: n += 1
        if o in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY): n += last if last is not None else 20
        last = o - 0x50 if 0x51 <= o <= 0x60 else None
    return n


def is_strict_der(sig):
    """BIP 66's IsValidSignatureEncoding: whether Bitcoin Core reads these bytes, type byte included, as a strict DER
    signature. A string that does not is refused by CHECKSIG and CHECKMULTISIG under DERSIG, a consensus rule."""
    n = len(sig)
    if n < 9 or n > 73 or sig[0] != 0x30 or sig[1] != n - 3: return False
    lr = sig[3]
    if 5 + lr >= n: return False
    ls = sig[5 + lr]
    if lr + ls + 7 != n or sig[2] != 0x02 or lr == 0 or sig[4] & 0x80: return False
    if lr > 1 and sig[4] == 0 and not sig[5] & 0x80: return False
    if sig[lr + 4] != 0x02 or ls == 0 or sig[lr + 6] & 0x80: return False
    if ls > 1 and sig[lr + 6] == 0 and not sig[lr + 7] & 0x80: return False
    return True
