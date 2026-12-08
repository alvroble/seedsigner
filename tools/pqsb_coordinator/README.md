# PQSB coordinator (experimental)

A small coordinator for a SeedSigner: a watch-only wallet from the SeedSigner's xpub, with coin control, and PQSB vault
spends. It builds PSBTs, shows them as animated QRs, reads the signed PSBT back, checks it, broadcasts it, and links
every transaction to a block explorer. It holds no secrets. It is the "wallet" half of the reference design in
[`docs/pqsb.md`](../../docs/pqsb.md).

**Experimental. Regtest first, then testnet or signet. Never more than you can lose.**

| file | what it is |
|---|---|
| `tui.py` | the TUI (Textual): Wallet, PQSB vaults, Pending, History tabs |
| `pqsb_coordinator.py` | the same as commands, for scripts |
| `core.py` | the logic both use: state, Bitcoin Core / Esplora, the xpub wallet, QR in and out |
| `sim_seedsigner.py` | a simulated SeedSigner for tests: SeedSigner's own QR, PSBT and PQSB code, with a test seed |
| `regtest/` | Bitcoin Core 28.1, btc-rpc-explorer and (optional) mempool in Docker, and `demo.sh`, the whole flow in one script |

## Install

From the repository root, in a virtualenv (Python 3.10 or later):

```sh
pip install -r requirements.txt -r tools/pqsb_coordinator/requirements.txt
pip install opencv-python pyzbar             # optional: read the SeedSigner's QR with a webcam (needs the zbar library)
```

On macOS: `brew install zbar`, and allow the camera for the app the coordinator runs in (Terminal, iTerm, VS Code...)
in System Settings > Privacy & Security > Camera, then quit and reopen that app. **Webcam** (or `--webcam`) opens a
preview window that marks each QR it reads and shows the progress; Esc cancels. `PQSB_WEBCAM=1` picks another camera.

The coordinator imports `src/seedsigner` directly, so the coordinator and the device always run the same PQSB code.

## The regtest network

Docker and Docker Compose:

```sh
tools/pqsb_coordinator/regtest/regtest.sh up        # Bitcoin Core (txindex) + explorer; a "miner" wallet with 101 blocks
```

* Bitcoin Core RPC: `http://127.0.0.1:18443`, user `pqsb`, password `pqsb`
* Block explorer (btc-rpc-explorer): <http://127.0.0.1:3002>
* mempool, which labels vault spends **PQSB**: `regtest.sh mempool`, then <http://127.0.0.1:3006>. mempool's PQSB
  detection is newer than its published Docker images, so the first run builds them from source (about 10 minutes,
  ~2.7 GB). After that `regtest.sh up` starts it too, and the coordinator links to it whenever it is running.
* `regtest.sh mine [N]`, `regtest.sh send ADDRESS BTC`, `regtest.sh cli ...`, `regtest.sh down` (deletes the chain)

## The whole flow without a device

`demo.sh` runs every step with the simulated SeedSigner, which signs with SeedSigner's own code and the BIP 39 test
seed (`abandon ... about`):

```sh
tools/pqsb_coordinator/regtest/regtest.sh up
PYTHON=.venv/bin/python tools/pqsb_coordinator/regtest/demo.sh
```

1. export the xpub (UR crypto-account) and import it as a watch-only wallet in the node
2. fund the wallet with three coins from the miner
3. coin control: spend only the 0.3 BTC coin
4. export two fresh PQSB vaults (level 64) and import them
5. fund the first vault from the wallet
6. spend the first vault: part to the wallet, the change to the second vault
7. check that a second spend of the first vault is refused

It ends with the explorer link of each transaction. `tests/test_pqsb_tui.py` runs the same flow through the TUI
(`PQSB_REGTEST=1 pytest tests/test_pqsb_tui.py`).

## With a SeedSigner

1. On the SeedSigner: Settings > Advanced > Bitcoin network > **Regtest**. Load a seed.
2. Start the TUI:

   ```sh
   python3 tools/pqsb_coordinator/tui.py --network regtest --rpc-user pqsb --rpc-password pqsb
   ```

3. **Wallet > Import xpub.** On the SeedSigner: Seeds > your seed > Export Xpub > Single Sig > Native Segwit. Read the
   QR with **Webcam**, or paste the UR parts.
4. **Receive**, then pay that address from the node: `regtest.sh send ADDRESS 1`. Press `r` to refresh.
5. **Send with coin control:** Enter on the coins to use (none selected: automatic), the address, the amount (or *max*),
   the fee rate, **Create PSBT**. Scan the QR with the SeedSigner (Scan). **Save GIF** writes the QR as an animated GIF,
   which is easier to scan full screen. Then **Read signed PSBT** with the webcam, **Broadcast**, `m` to mine a block,
   and **Open in explorer**.
6. **PQSB vaults > Import vault.** On the SeedSigner: Tools > PQSB vault > the seed > level 64 > Vault #0 > Export vault.
   Import Vault #1 the same way: it will take the change.
7. **Fund** vault #0 from the wallet (it uses the wallet's coin control), sign, broadcast, mine.
8. **Spend** vault #0: an address, an amount, the change vault (e.g. `64/1`), **Create vault spend**. The SeedSigner
   checks the vault against its seed, shows the outputs, and searches (seconds at level 64). Read the signed PSBT back,
   broadcast, mine, and open it in the explorer.

Keys: `r` refresh, `m` mine a block (regtest), `q` quit. The **Pending** tab shows PSBTs waiting for the device: show
the QR again, read the signed one, broadcast, or discard a wallet PSBT. **History** lists the wallet's transactions and
the vault spends.

## Commands

The same operations without the TUI (`--help` for all options):

```sh
C="python3 tools/pqsb_coordinator/pqsb_coordinator.py --network regtest --rpc-user pqsb --rpc-password pqsb"
$C import-xpub [--webcam | --input FILE_OR_TEXT]
$C receive
$C coins
$C send --to ADDRESS:SATS [--coin TXID:VOUT ...] [--max] [--fee-rate R]
$C import-vault [--webcam | --input FILE_OR_TEXT]
$C vaults --refresh
$C spend VAULT --to ADDRESS:SATS --change-vault VAULT    # or --all ADDRESS
$C pending
$C show ID_OR_VAULT
$C read [--webcam | --input FILE_OR_TEXT]                 # the signed PSBT: checked, not broadcast
$C broadcast ID_OR_VAULT
$C history                                                # explorer links
$C mine [N]
```

`--gif DIR` writes each QR as an animated GIF; `--no-show` skips the terminal QR. Other backends: `--rpc-url`,
`--rpc-cookie` (default `~/.bitcoin/<network>/.cookie`), or `--esplora URL` (PQSB vaults only: the xpub wallet needs a
node). `--explorer URL` sets the explorer for links (default: on regtest the local mempool if it is running, else btc-rpc-explorer; mempool.space elsewhere). State:
`~/.pqsb-coordinator/NETWORK.json` (or `--state`).

## How it works

* **The xpub wallet** is a watch-only descriptor wallet in your Bitcoin Core (`wpkh([fp/84h/1h/0h]tpub.../0/*)` and
  `/1/*`). The coordinator accepts SeedSigner's static `[fp/path]xpub` QR (any SLIP-132 version), a descriptor, or the
  UR crypto-account. Coin control passes the chosen coins to `walletcreatefundedpsbt` with automatic selection off.
  The signed PSBT is combined with the one built here and finalized by the node.
* **PQSB vaults** are watched in a second watch-only wallet, so that their coins never mix with the xpub's coin
  control. The PSBT fields are in [`docs/pqsb.md`](../../docs/pqsb.md).

## What the coordinator enforces

* **One spend a vault.** A second, different spend would show more of the vault's openings and weaken it. A vault with
  a pending spend cannot get another one, and its pending spend cannot be discarded; `show` gives the same PSBT again,
  which the device signs to the same transaction (its search is deterministic).
* **Change goes to a fresh vault** of the same seed, never back to the vault being spent.
* **One coin a vault.** The TUI refuses to fund a vault that was funded before.
* **What the device returns** may differ from the PSBT built here only in nLockTime and the vault input's nSequence (a
  vault spend), or not at all (a wallet spend).

## Tests

* `tests/test_pqsb_coordinator.py`: the round trip through the QR formats, without a node. With `PQSB_VERIFIER` set to
  a build of PQSB's `verifier/` (`cargo build --release`), it also checks the spend with Bitcoin Core's consensus library.
* `tests/test_pqsb_tui.py`: the whole flow through the TUI against the regtest network (`PQSB_REGTEST=1`).
