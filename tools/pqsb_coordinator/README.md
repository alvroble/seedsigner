# PQSB coordinator (experimental)

A small command-line coordinator for spending PQSB vaults with a SeedSigner. It is the "wallet" half of the reference
design in [`docs/pqsb.md`](../../docs/pqsb.md). It holds no secrets: only the public part of each vault (its script),
which the SeedSigner exports.

**Experimental. Regtest first, then testnet or signet. Never more than you can lose.**

## Install

From the repository root, in a virtualenv:

```sh
pip install embit qrcode Pillow urtypes      # what the coordinator needs
pip install opencv-python pyzbar             # optional: read the SeedSigner's QR with a webcam (needs the zbar library)
```

It runs on Python 3.10 or later and imports `src/seedsigner/pqsb` directly, so the coordinator and the device always
use the same code.

## A spend on regtest, start to finish

1. A node and coins to play with:

   ```sh
   bitcoind -regtest -daemon -fallbackfee=0.0001
   bitcoin-cli -regtest createwallet play
   bitcoin-cli -regtest -generate 101
   ```

2. On the SeedSigner: Settings > Advanced > Bitcoin network > **Regtest**. Load a seed. Then Tools > **PQSB vault**, choose the
   seed, a level (**64** for a first try: seconds on the device) and **Vault #0**, then **Export to coordinator**.

3. Read the export, either with a webcam or by pasting the UR parts:

   ```sh
   C="python3 tools/pqsb_coordinator/pqsb_coordinator.py --network regtest"
   $C import-vault --webcam
   ```

   Export **Vault #1** the same way: it will take the change.

4. Fund vault #0 from the node's wallet (this also mines a block on regtest), and check:

   ```sh
   $C fund 64/0 200000
   $C vaults --refresh
   ```

5. Build the spend. The QR loops in the terminal; `--gif DIR` also writes an animated GIF, which is easier to scan
   full screen:

   ```sh
   $C --gif /tmp spend 64/0 --to bcrt1q...:120000 --change-vault 64/1 --fee-rate 2
   ```

6. On the SeedSigner: **Scan**, scan the QR, select the seed. The device checks the vault against the seed, shows the
   amounts and the outputs, and then searches. It shows the signed PSBT as a QR.

7. Read it back. The coordinator accepts only a change of nLockTime and the input's nSequence, and checks the spend
   with the PQSB script model and Bitcoin Core's relay limits. Then broadcast it and mine it:

   ```sh
   $C finalize --webcam --out /tmp/spend.hex
   $C broadcast 64/0
   bitcoin-cli -regtest -generate 1
   ```

`$C tui` walks the same steps from a menu.

## Commands

| command | what it does |
|---|---|
| `import-vault [--input X] [--webcam]` | read a vault export: UR parts (pasted, a file, or one string), base64 or hex |
| `vaults [--refresh]` | list the vaults; `--refresh` looks up their coins |
| `fund VAULT SATS` | regtest/testnet: pay a vault from the node's wallet (and mine on regtest) |
| `spend VAULT --to ADDR:SATS ... --change-vault VAULT` or `--all ADDR` | build the PSBT and show its QR |
| `show VAULT` | show a pending spend's QR again (the same PSBT: safe to sign again) |
| `finalize [--input X] [--webcam] [--out FILE]` | read the signed PSBT, check it, write the transaction |
| `broadcast VAULT` | send the checked transaction |
| `tui` | an interactive menu |

A vault is named by its number in `vaults`, by `level/index`, by `fingerprint/level/index` or by its address.

Backends: your own node over RPC (default: `127.0.0.1` on the network's port, cookie from `~/.bitcoin`; or
`--rpc-url`, `--rpc-user`, `--rpc-password`, `--rpc-cookie`), or `--esplora URL` (a public Esplora learns your
addresses). State: `~/.pqsb-coordinator/NETWORK.json` (or `--state`).

## What the coordinator enforces

* **One spend a vault.** A second, different spend would show more of the vault's openings and weaken it. `spend`
  refuses a vault that already has a pending spend; `show` gives the same PSBT again, which the device signs to the
  same transaction (its search is deterministic).
* **Change goes to a fresh vault** of the same seed, never back to the vault being spent.
* **One coin a vault.** Pay each vault once. A second coin at a spent vault cannot be spent safely.
* **What the device returns** may differ from the PSBT built here only in nLockTime and nSequence.

## Tests

`tests/test_pqsb_coordinator.py` runs the whole round trip through the QR formats (device export, coordinator PSBT,
SeedSigner's own QR decoder, device signing, finalize). With `PQSB_VERIFIER` set to a build of PQSB's `verifier/`
(`cargo build --release`), it also checks the transaction with Bitcoin Core's consensus library.
