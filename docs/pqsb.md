# PQSB on SeedSigner: reference design (experimental)

[PQSB](https://github.com/EspressoSystems/PQSB) (Practical Quantum Safe Bitcoin) locks coins in a script that a quantum
computer cannot spend: one-time openings committed with HASH160, and a search over the spending transaction that
only the holder of the openings can finish. This branch adds **SegWit PQSB** (the P2WSH lock with pins) to SeedSigner
as a reference design for testing, with a small coordinator in [`tools/pqsb_coordinator`](../tools/pqsb_coordinator).

**Not audited. Not for real funds.** PQSB itself is unaudited research code, and this integration is a test.

## What is where

| path | what it is |
|---|---|
| `src/seedsigner/pqsb/{ecc,predicate,script,tx,p2wsh,p2wsh_pins,model}.py` | copied from PQSB's `qsb2` (commit d021ad90): the lock, its search and a model of Script; only a RIPEMD160 fallback added |
| `src/seedsigner/pqsb/vault.py` | new: vaults from the seed, the PSBT fields, the device's checks and signer, the coordinator's helpers |
| `src/seedsigner/views/pqsb_views.py` | the device's screens: vault export, the spend's review, the search, errors |
| `tools/pqsb_coordinator/` | the coordinator (TUI and CLI): an xpub wallet with coin control, PQSB vaults, QR in and out, broadcast, explorer links; a regtest network in Docker; a simulated SeedSigner |
| `tests/test_pqsb.py`, `tests/test_pqsb_coordinator.py`, `tests/test_pqsb_tui.py` | unit, flow and round-trip tests; the whole flow on regtest |

The copied modules are under the MIT License, which PQSB applies to its implementation (upstream `LICENSE`, commit
ef9130a3; the copied files are the same there). Its notice is in `src/seedsigner/pqsb/LICENSE-PQSB`. PQSB's explorer
files stay unlicensed upstream, and none of them is copied here.

## Vaults

A vault is one PQSB lock, one P2WSH address, **spent once**. The device keeps no state, so every vault is derived from
the seed:

```
node   = m / 20819' / coin' / level' / index'     20819 = 0x5153 ("QS"); coin 0 on mainnet, 1 elsewhere
key    = node / 0'                               the lock's ordinary ECDSA key
scalars: PQSB's key generation (p2wsh.Lock.generate) with its randomness replaced by HMAC-SHA256 in counter mode,
         keyed by HMAC-SHA512("PQSB vault scalars v1", node.secret || node.chain_code)
```

So the seed words back up every vault, and the device rebuilds any vault from (level, index). 20819' is not a
registered BIP 43 purpose. The levels are those of `p2wsh_pins.LEVELS`; the device offers 64, 72, 80 and 88.

Tools > **PQSB vault** shows a vault's address and exports it to the coordinator as an animated UR `bytes` QR:

```
"PQSBVAULT" | version 1 | fingerprint (4) | network (1) | level (1) | index (4, LE) | script length (2, LE) | script
```

## PSBT fields

PSBT v0 (BIP 174), one input: the vault.

| field | where | what |
|---|---|---|
| `PSBT_IN_WITNESS_UTXO` | input, required | the amount is in every digest the search tries |
| `PSBT_IN_WITNESS_SCRIPT` | input, required | the device rebuilds the script from the seed and refuses a mismatch |
| `PSBT_IN_NON_WITNESS_UTXO` | input, optional | checked against the outpoint and the witness UTXO when present |
| `PSBT_IN_BIP32_DERIVATION` | input | the ordinary key at `node/0'`, so that SeedSigner's usual seed matching finds the seed |
| `PSBT_IN_PROPRIETARY` `0xFC 04 "pqsb" 00` | input | `fingerprint(4) network(1) level(1) index(4, LE)` |
| `PSBT_OUT_WITNESS_SCRIPT` + the same proprietary field | change output | change to a fresh vault of the same seed; the device verifies it |

What the device returns, as UR `crypto-psbt`:

* **nLockTime and input 0's nSequence changed.** Those are what the PQSB search varies (locktimes in 1985 to 2002,
  so always final; the sequence with bit 31 set, so no relative lock). A BIP 174 signer may not change the unsigned
  transaction, so this needs a coordinator that expects it. Ours accepts a change of those two and nothing else.
* `PSBT_IN_FINAL_SCRIPTWITNESS`: the whole witness, about 51 items, about 1,060 vB with one P2WPKH output.
* `PSBT_IN_WITNESS_UTXO`, so that the coordinator can check the spend alone.

## On the device

Scanning a PSBT whose input has the PQSB field routes from the PSBT overview to the PQSB views:

1. **Checks** against the selected seed: one input; the vault's fingerprint and network; the witness script is the
   one the seed gives at that (level, index); the coin is at that vault; the funding transaction matches if given;
   every change output pays the vault it claims, never the vault being spent; the fee is not negative.
2. **Review**: amount, change, fee, then each destination and change vault.
3. **Search**: a progress screen with the tries, the rate and the share of the expected tries. The search is the
   Python search of PQSB (`p2wsh.Lock.search`), deterministic: the same PSBT always gives the same spend, so showing a
   QR again or signing again shows no new openings.
4. **Check**: the spend runs through PQSB's model of Script and Bitcoin Core's relay limits before it is shown.

## Speed

The search is the cost. Expected tries (from `p2wsh_pins`): level 64, 2^15.8 (57 thousand); 72, 2^23.8 (15 million);
80, 2^31.8 (3.7 billion); 88, 2^39.8.

Measured here: about 550 thousand tries a second (2 million tries at level 80's lengths), one core of a 2.1 GHz Xeon with the SHA extensions, in Python. **Not measured on a Pi.**
`ESTIMATED_RATE` in `pqsb_views.py` (20 thousand a second) is a guess for a Pi Zero; the progress screen shows the real
rate, so a first run at level 64 measures it. At 20 thousand a second: level 64 about 3 s, 72 about 12 min, 80 about
2 days. Level 80 is the lowest level PQSB's authors suggest for real value: on SeedSigner it needs a native search
(PQSB has C, CUDA and Metal builds) or much faster hardware.

## Risks and limits

* **One use.** A second, different spend of a vault weakens it. The device cannot remember, so the coordinator must
  refuse to build one (ours does). A fee bump is a second spend: there is none.
* **One coin a vault.** Paying a vault twice leaves a coin that cannot be spent safely.
* **Coordinator support.** No wallet knows these scripts; `tools/pqsb_coordinator` is the only one.
* **Mempool policy.** The spend is a standard P2WSH spend (about 1,060 vB, 51 witness items of at most 80 bytes, a
  1,985-byte script): Bitcoin Core 28.1 relays and mines it on regtest with default policy.
* **Quantum safety needs the script hidden** until the spend: never reuse a vault, never reveal its script.
* **No audit.** The PQSB scheme and its implementation are unaudited research code, provided as is.

## Tests

```sh
pytest tests/test_pqsb.py tests/test_pqsb_coordinator.py
```

These sign real level 64 spends (its real lengths, under a second here) and check them with the PQSB script model.
`tests/test_pqsb_coordinator.py` also runs the whole round trip through the QR formats, and with `PQSB_VERIFIER` set to
PQSB's `verifier/target/release/qsb_verify` it checks the spend with Bitcoin Core's consensus library, and that the same
spend paying one satoshi more is refused.
