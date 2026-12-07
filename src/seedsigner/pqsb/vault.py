"""PQSB vaults for SeedSigner: seed derivation, the PSBT fields, the device's signer, and the coordinator's helpers.

EXPERIMENTAL reference design. Only SegWit PQSB (the P2WSH lock with pins, p2wsh_pins.py) is supported.

Vaults
------
A vault is one PQSB lock: one P2WSH output that can be spent once. It is derived from the seed, so the seed words back
it up and the device keeps no state:

    node = m / 20819' / coin' / level' / index'        (20819 = 0x5153, "QS": experimental, not a registered purpose)
    ordinary ECDSA key = node / 0'
    the secret scalars = a deterministic HMAC-SHA256 generator keyed by HMAC-SHA512("PQSB vault scalars v1",
                         node.secret || node.chain_code), used exactly as p2wsh.Lock.generate uses the OS's randomness:
                         each scalar in a cell of its own, the cells in a secret order.

coin is 0 on mainnet and 1 elsewhere. The level selects the layout of p2wsh_pins.LEVELS.

PSBT fields (BIP 174 v0)
------------------------
Input (exactly one input, the PQSB vault):
    PSBT_IN_WITNESS_UTXO          required: the amount is in every digest
    PSBT_IN_WITNESS_SCRIPT        required: the device rebuilds the script from the seed and refuses a mismatch
    PSBT_IN_NON_WITNESS_UTXO      optional: checked against the outpoint when present
    PSBT_IN_BIP32_DERIVATION      the vault's ordinary key, so that the usual fingerprint matching finds the seed
    PSBT_IN_PROPRIETARY           0xFC | "pqsb" | 0x00  ->  fingerprint(4) | network(1) | level(1) | index(4, LE)
Output that pays a new vault of the same seed (change):
    PSBT_OUT_WITNESS_SCRIPT       that vault's script
    PSBT_OUT_PROPRIETARY          the same key and value format as the input's

The signer chooses the transaction's nLockTime and input 0's nSequence (that is the PQSB search), writes them into the
PSBT's unsigned transaction, and returns PSBT_IN_FINAL_SCRIPTWITNESS. A BIP 174 signer may not change the unsigned
transaction, so a coordinator must expect that: it takes the transaction from the returned PSBT, not from its own copy.

One use
-------
A vault may be spent once: a second, different spend shows more openings and weakens the lock. The search is
deterministic, so signing the same PSBT twice gives the same transaction, but the device cannot know whether it signed a
different one before. The coordinator must refuse to build a second spend of a vault.
"""
import hashlib
import hmac
import struct
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from . import model, p2wsh_pins, predicate as pr
from .p2wsh import LOCKTIME_COUNT, LOCKTIME_START
from .script import parse as parse_script
from .tx import SEQ_NO_RELATIVE, parse_tx, p2wsh_address

N = pr.N
PURPOSE = 0x5153
LEVELS = p2wsh_pins.LEVELS
DEVICE_LEVELS = (64, 72, 80, 88)            # the levels the device offers; 87 and 95 use another layout and also work

NETWORK_CODES = {'main': 0, 'test': 1, 'regtest': 2, 'signet': 3}
NETWORK_NAMES = {v: k for k, v in NETWORK_CODES.items()}

PROPRIETARY_PREFIX = b'\xfc\x04pqsb'
KEY_VAULT = PROPRIETARY_PREFIX + b'\x00'

VAULT_MAGIC = b'PQSBVAULT'
VAULT_VERSION = 1

HARDENED = 0x80000000


class PQSBError(Exception):
    """A PSBT or vault this module refuses, with a message for the user."""


class SearchCancelled(Exception):
    pass


# ---------------------------------------------------------------- derivation
class _DRBG:
    """HMAC-SHA256 in counter mode: the deterministic stand-in for the OS's randomness in key generation."""

    def __init__(self, key: bytes):
        self.key, self.counter, self.buf = key, 0, b''

    def read(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += hmac.new(self.key, b'PQSB-DRBG' + self.counter.to_bytes(8, 'big'), hashlib.sha256).digest()
            self.counter += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def randbelow(self, n: int) -> int:
        bits = n.bit_length()
        nbytes = (bits + 7) // 8
        while True:
            v = int.from_bytes(self.read(nbytes), 'big') >> (8 * nbytes - bits)
            if v < n:
                return v

    def shuffle(self, xs: list):
        for i in reversed(range(1, len(xs))):
            j = self.randbelow(i + 1)
            xs[i], xs[j] = xs[j], xs[i]


def coin_type(network: str) -> int:
    return 0 if network == 'main' else 1


def vault_path_list(network: str, level: int, index: int) -> List[int]:
    return [PURPOSE | HARDENED, coin_type(network) | HARDENED, level | HARDENED, index | HARDENED]


def path_str(path: List[int]) -> str:
    return 'm/' + '/'.join(f"{p & ~HARDENED}'" if p & HARDENED else str(p) for p in path)


def _check_level(level: int):
    if level not in LEVELS:
        raise PQSBError(f'unknown PQSB level {level}; the levels are {sorted(LEVELS)}')


def derive_lock(seed_bytes: bytes, network: str, level: int, index: int) -> Tuple['p2wsh_pins.PinLock', bytes]:
    """(the lock, the seed's fingerprint) of vault `index` at `level`."""
    from embit import bip32
    _check_level(level)
    if not 0 <= index < HARDENED:
        raise PQSBError('vault index out of range')
    root = bip32.HDKey.from_seed(seed_bytes)
    node = root.derive(vault_path_list(network, level, index))
    key_node = node.derive([HARDENED])
    limits, n, k = LEVELS[level]
    drbg = _DRBG(hmac.new(b'PQSB vault scalars v1', node.secret + node.chain_code, hashlib.sha512).digest())
    L = pr.bounds(max(limits))[1]
    lo, hi = L + 1, (N - 1) // 2 - L
    width = (hi - lo + 1) // n
    spread = width - 2 * L - 1
    if spread < 1 << 200:
        raise PQSBError('the cells are too narrow for this layout')
    cells = list(range(n))
    drbg.shuffle(cells)
    scalars = [lo + c * width + drbg.randbelow(spread) for c in cells]
    key = int.from_bytes(key_node.secret, 'big')
    lock = p2wsh_pins.PinLock(scalars, key, limits, k)
    return lock, root.my_fingerprint


# ---------------------------------------------------------------- the public part of a vault
@dataclass
class Vault:
    """What anyone may know of a vault: no secrets. The coordinator keeps these."""
    fingerprint: bytes
    network: str
    level: int
    index: int
    script: bytes

    @property
    def script_pubkey(self) -> bytes:
        return b'\x00\x20' + hashlib.sha256(self.script).digest()

    @property
    def address(self) -> str:
        return p2wsh_address(self.network, self.script)

    @property
    def pubkey(self) -> bytes:
        """The ordinary key: the script ends <33-byte key> OP_CHECKSIG."""
        if len(self.script) < 35 or self.script[-35] != 33 or self.script[-1] != 0xac:
            raise PQSBError('this script does not end with an ordinary key')
        return self.script[-34:-1]

    @property
    def key_path(self) -> List[int]:
        return vault_path_list(self.network, self.level, self.index) + [HARDENED]

    @property
    def label(self) -> str:
        return f'{self.fingerprint.hex()}/{self.level}/{self.index}'

    def ref(self) -> bytes:
        """The value of the proprietary PSBT field."""
        return self.fingerprint + bytes([NETWORK_CODES[self.network], self.level]) + struct.pack('<I', self.index)

    def check_shape(self):
        """The script has the shape of its level: the right number of commitments and positions."""
        _check_level(self.level)
        limits, n, k = LEVELS[self.level]
        try:
            pushes = sum(1 for o, _ in parse_script(self.script) if o == 20)
        except ValueError as e:
            raise PQSBError(f'a malformed vault script: {e}')
        if pushes != n:
            raise PQSBError('the script has fewer commitments than its level')
        if len(self.script) > 3600:
            raise PQSBError('the script is over the P2WSH relay limit')

    # the export payload, sent from the device to the coordinator as UR bytes
    def to_payload(self) -> bytes:
        return (VAULT_MAGIC + bytes([VAULT_VERSION]) + self.ref() + struct.pack('<H', len(self.script)) + self.script)

    @classmethod
    def from_payload(cls, b: bytes) -> 'Vault':
        if not b.startswith(VAULT_MAGIC) or len(b) < len(VAULT_MAGIC) + 13:
            raise PQSBError('not a PQSB vault export')
        i = len(VAULT_MAGIC)
        if b[i] != VAULT_VERSION:
            raise PQSBError(f'unsupported PQSB vault export version {b[i]}')
        fp, net, level, index = parse_ref(b[i + 1:i + 11])
        (n,) = struct.unpack('<H', b[i + 11:i + 13])
        script = b[i + 13:i + 13 + n]
        if len(script) != n or i + 13 + n != len(b):
            raise PQSBError('a truncated PQSB vault export')
        v = cls(fp, net, level, index, script)
        v.check_shape()
        return v


def parse_ref(value: bytes) -> Tuple[bytes, str, int, int]:
    if len(value) != 10:
        raise PQSBError('a malformed PQSB PSBT field')
    fp, net, level = value[:4], value[4], value[5]
    (index,) = struct.unpack('<I', value[6:10])
    if net not in NETWORK_NAMES:
        raise PQSBError('unknown network in a PQSB PSBT field')
    return fp, NETWORK_NAMES[net], level, index


def device_vault(seed_bytes: bytes, network: str, level: int, index: int) -> Tuple[Vault, 'p2wsh_pins.PinLock']:
    lock, fp = derive_lock(seed_bytes, network, level, index)
    return Vault(fp, network, level, index, lock.script), lock


# ---------------------------------------------------------------- figures
def expected_tries(level: int) -> float:
    limits, n, k = LEVELS[level]
    if level not in _EXPECTED:
        lock = p2wsh_pins.PinLock.__new__(p2wsh_pins.PinLock)            # figures need only the layout
        lock.n, lock.h, lock.k, lock.D = n, len(limits), k, tuple(limits)
        lock.cutoff = __import__('math').factorial(lock.h - k)
        _EXPECTED[level] = lock.owner_tries()
    return _EXPECTED[level]


_EXPECTED = {}


def _varint_len(n: int) -> int:
    return 1 if n < 253 else 3 if n < 0x10000 else 5


def estimate_vsize(level: int, output_scripts: List[bytes], script_len: Optional[int] = None) -> int:
    """The most virtual bytes a spend of a vault at `level` paying `output_scripts` can take (p2wsh_pins.spend_vsize
    for any outputs). Openings are at most 60 bytes (r of 21 bytes, s of 32, low s), tags 32."""
    limits, n, k = LEVELS[level]
    if script_len is None:
        script_len = 1985 if n == 79 else 2176
    items = [73]
    for i, D in enumerate(limits):
        items += ([32] if i < k else []) + [D, 33, 60, 33, 1]
    items.append(script_len)
    witness = 2 + _varint_len(len(items)) + sum(_varint_len(x) + x for x in items)
    outs = sum(8 + _varint_len(len(s)) + len(s) for s in output_scripts)
    base = 4 + 1 + 41 + _varint_len(len(output_scripts)) + outs + 4
    return -(-(4 * base + witness) // 4)


# ---------------------------------------------------------------- the coordinator's PSBT
def build_spend_psbt(vault: Vault, txid: str, vout: int, amount: int, outputs: List[Tuple[bytes, int]],
                     change: Optional[Tuple[Vault, int]] = None, funding_tx: Optional[bytes] = None):
    """A PSBT spending `vault`'s output txid:vout of `amount` sats to `outputs` [(scriptPubKey, sats)], and the change
    to another vault of the same seed. The device sets nLockTime and nSequence."""
    from embit.ec import PublicKey
    from embit.psbt import PSBT, DerivationPath
    from embit.script import Script
    from embit.transaction import Transaction, TransactionInput, TransactionOutput

    vouts = [TransactionOutput(v, Script(spk)) for spk, v in outputs]
    if change:
        cv, cs = change
        if cv.fingerprint != vault.fingerprint or cv.network != vault.network:
            raise PQSBError('the change vault belongs to another seed or network')
        if (cv.level, cv.index) == (vault.level, vault.index):
            raise PQSBError('the change cannot go back to the vault being spent')
        vouts.append(TransactionOutput(cs, Script(cv.script_pubkey)))
    tx = Transaction(version=2, vin=[TransactionInput(bytes.fromhex(txid), vout, sequence=SEQ_NO_RELATIVE | 1)],
                     vout=vouts, locktime=0)
    psbt = PSBT(tx)
    inp = psbt.inputs[0]
    inp.unknown = {KEY_VAULT: vault.ref()}                 # a new dict: embit's default is shared between scopes
    inp.witness_utxo = TransactionOutput(amount, Script(vault.script_pubkey))
    inp.witness_script = Script(vault.script)
    inp.bip32_derivations = {PublicKey.parse(vault.pubkey): DerivationPath(vault.fingerprint, vault.key_path)}
    if funding_tx is not None:
        ftx = Transaction.parse(funding_tx)
        if ftx.txid().hex() != txid:
            raise PQSBError('the funding transaction is not the one the outpoint names')
        if ftx.vout[vout].script_pubkey.data != vault.script_pubkey or ftx.vout[vout].value != amount:
            raise PQSBError('that output does not pay this vault the amount given')
        inp.non_witness_utxo = ftx
    for o in psbt.outputs:
        o.unknown = {}
    if change:
        out = psbt.outputs[-1]
        out.unknown = {KEY_VAULT: cv.ref()}
        out.witness_script = Script(cv.script)
    return psbt


# ---------------------------------------------------------------- the device's side
def is_pqsb_psbt(psbt) -> bool:
    return any(KEY_VAULT in (inp.unknown or {}) for inp in psbt.inputs)


@dataclass
class SpendSummary:
    vault: Vault
    amount: int
    fee: int
    destinations: List[Tuple[str, int]] = field(default_factory=list)       # (address, sats)
    change: List[Tuple[Vault, int]] = field(default_factory=list)
    expected_tries: float = 0.0
    vsize: int = 0

    @property
    def spend_amount(self) -> int:
        return sum(v for _, v in self.destinations)

    @property
    def change_amount(self) -> int:
        return sum(v for _, v in self.change)


def _address_of(spk: bytes, network: str) -> str:
    from embit.networks import NETWORKS
    from embit.script import Script
    try:
        return Script(spk).address(NETWORKS[network])
    except Exception:
        return 'script:' + spk.hex()


def parse_spend(psbt, seed_bytes: bytes, network: str):
    """Checks a PQSB PSBT against the seed. Returns (SpendSummary, the lock). Raises PQSBError with the reason."""
    if psbt.version == 2:
        raise PQSBError('PSBT version 2 is not supported for PQSB yet')
    if len(psbt.inputs) != 1:
        raise PQSBError('a PQSB spend must have exactly one input, the vault')
    inp = psbt.inputs[0]
    if KEY_VAULT not in (inp.unknown or {}):
        raise PQSBError('the input is not a PQSB vault')
    fp, net, level, index = parse_ref(inp.unknown[KEY_VAULT])
    if net != network:
        raise PQSBError(f'this vault is for {net}, but the device is set to {network}')
    _check_level(level)
    from embit import bip32
    if bip32.HDKey.from_seed(seed_bytes).my_fingerprint != fp:
        raise PQSBError('this vault belongs to another seed')
    vault, lock = device_vault(seed_bytes, network, level, index)
    if inp.witness_script is None or inp.witness_script.data != vault.script:
        raise PQSBError("the PSBT's witness script is not this vault's script")
    if inp.witness_utxo is None:
        raise PQSBError('the PSBT does not give the amount of the vault (witness UTXO)')
    if inp.witness_utxo.script_pubkey.data != vault.script_pubkey:
        raise PQSBError('the coin spent is not at this vault')
    amount = inp.witness_utxo.value
    if inp.non_witness_utxo is not None:
        ftx = inp.non_witness_utxo
        if ftx.txid() != inp.txid or inp.vout >= len(ftx.vout) or ftx.vout[inp.vout].value != amount \
                or ftx.vout[inp.vout].script_pubkey.data != vault.script_pubkey:
            raise PQSBError('the funding transaction does not match the witness UTXO')
    summary = SpendSummary(vault=vault, amount=amount, fee=0)
    for out in psbt.outputs:
        spk, value = out.script_pubkey.data, out.value
        if KEY_VAULT in (out.unknown or {}):
            cfp, cnet, clevel, cindex = parse_ref(out.unknown[KEY_VAULT])
            if cfp != fp or cnet != network:
                raise PQSBError('a change output claims a vault of another seed or network')
            if (clevel, cindex) == (level, index):
                raise PQSBError('a change output pays the vault being spent')
            cvault, _ = device_vault(seed_bytes, network, clevel, cindex)
            if cvault.script_pubkey != spk:
                raise PQSBError(f'change output to vault {cindex} does not match its script')
            summary.change.append((cvault, value))
        else:
            summary.destinations.append((_address_of(spk, network), value))
    summary.fee = amount - sum(o.value for o in psbt.outputs)
    if summary.fee < 0:
        raise PQSBError('the outputs pay more than the vault holds')
    summary.expected_tries = expected_tries(level)
    summary.vsize = estimate_vsize(level, [o.script_pubkey.data for o in psbt.outputs])
    return summary, lock


def search(lock, tx, amount, progress: Optional[Callable[[int], Optional[bool]]] = None, every: int = 1 << 13,
           max_tries: Optional[int] = None):
    """p2wsh.Lock.search, with a progress callback every `every` tries (return False from it to cancel) and an optional
    limit. Deterministic: the sequence numbers from 1, the locktimes from LOCKTIME_START. Sets tx's locktime and input 0's
    sequence and returns (solution, tries); solution None if max_tries ran out."""
    import hashlib as _h
    tries = 0
    first = min(range(lock.h), key=lambda i: lock.D[i])
    n, prefixes = pr.near_keys(lock._table()[1], pr.bounds(lock.D[first])[1])
    shift = 256 - 8 * n
    sha, pack, from_bytes = _h.sha256, struct.Struct('<II').pack, int.from_bytes
    for seq in range(1, 1 << 31):
        tx.inputs[0].sequence = SEQ_NO_RELATIVE | seq
        h1, h0 = (sha(tx.bip143_preimage(0, lock.script[lock.codes[k]:], amount)[:-8]) for k in (first, first + 1))
        for lt in range(LOCKTIME_START, LOCKTIME_START + LOCKTIME_COUNT):
            tries += 1
            end = pack(lt, 1)
            x = h1.copy(); x.update(end); y = h0.copy(); y.update(end)
            z1 = from_bytes(sha(x.digest()).digest(), 'big'); z0 = from_bytes(sha(y.digest()).digest(), 'big')
            if (z1 - z0) % N >> shift in prefixes:
                tx.locktime = lt
                sol = lock.try_tx(tx, amount)
                if sol and lock.items_ok(tx, amount, sol):
                    return sol, tries
            if not tries % every:
                if progress is not None and progress(tries) is False:
                    raise SearchCancelled()
                if max_tries and tries >= max_tries:
                    tx.locktime = lt
                    return None, tries
    return None, tries


@dataclass
class SignResult:
    tries: int
    seconds: float
    txid: str
    vsize: int
    arrangements: int
    locktime: int
    sequence: int


def sign_spend(psbt, lock, progress=None, verify: bool = True, max_tries: Optional[int] = None) -> SignResult:
    """Searches, builds the witness, and writes it into the PSBT as its input's final witness, with the nLockTime and
    nSequence the search chose. parse_spend must have accepted the PSBT first."""
    from embit.script import Witness
    inp = psbt.inputs[0]
    amount = inp.witness_utxo.value
    tx = parse_tx(psbt.tx.serialize())
    t0 = time.time()
    sol, tries = search(lock, tx, amount, progress=progress, max_tries=max_tries)
    if sol is None:
        raise PQSBError(f'no spend found in {tries:,} tries')
    wit = lock.witness(tx, amount, sol)
    tx.inputs[0].witness = wit
    if verify:
        ok, why, _ = model.run(lock.script, wit[:-1], tx, 0, amount, legacy=False)
        if not ok:
            raise PQSBError(f'the spend failed the script check: {why}')
        rules = model.p2wsh_relay_rules(wit)
        if rules:
            raise PQSBError('the spend breaks the relay rules: ' + ', '.join(rules))
    psbt.locktime = tx.locktime
    inp.sequence = tx.inputs[0].sequence
    inp.final_scriptwitness = Witness(wit)
    inp.partial_sigs = {}
    return SignResult(tries=tries, seconds=time.time() - t0, txid=tx.txid(), vsize=tx.vsize(), arrangements=lock.left,
                      locktime=tx.locktime, sequence=tx.inputs[0].sequence)


def trim_signed(psbt):
    """The PSBT the device returns: the unsigned transaction (with the nLockTime and nSequence the search chose), the
    final witness, and the witness UTXO, so that the coordinator can check the spend on its own."""
    from embit.psbt import PSBT
    out = PSBT(psbt.tx)
    for src, dst in zip(psbt.inputs, out.inputs):
        dst.unknown = {}
        dst.final_scriptwitness = src.final_scriptwitness
        dst.witness_utxo = src.witness_utxo
    for o in out.outputs:
        o.unknown = {}
    return out


# ---------------------------------------------------------------- the coordinator's check of a signed PSBT
def finalize(psbt, vault: Vault, amount: Optional[int] = None) -> Tuple[bytes, str]:
    """(raw transaction, txid) of a PSBT the device signed, after the script model and the relay rules accept it.
    amount: the vault's amount as the coordinator knows it; checked against the PSBT's witness UTXO when both exist."""
    if len(psbt.inputs) != 1:
        raise PQSBError('a PQSB spend has exactly one input')
    inp = psbt.inputs[0]
    if inp.final_scriptwitness is None:
        raise PQSBError('the PSBT carries no final witness: it was not signed')
    wit = [bytes(x) for x in inp.final_scriptwitness.items]
    if wit[-1] != vault.script:
        raise PQSBError("the witness script is not this vault's")
    if inp.witness_utxo is not None:
        if amount is not None and amount != inp.witness_utxo.value:
            raise PQSBError("the signed PSBT's amount is not the vault's")
        amount = inp.witness_utxo.value
    if amount is None:
        raise PQSBError('the amount of the vault is unknown: the PSBT has no witness UTXO')
    tx = parse_tx(psbt.tx.serialize())
    tx.inputs[0].witness = wit
    ok, why, _ = model.run(vault.script, wit[:-1], tx, 0, amount, legacy=False)
    if not ok:
        raise PQSBError(f'the spend failed the script check: {why}')
    rules = model.p2wsh_relay_rules(wit)
    if rules:
        raise PQSBError('the spend breaks the relay rules: ' + ', '.join(rules))
    return tx.serialize(), tx.txid()
