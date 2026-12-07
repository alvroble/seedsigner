#!/usr/bin/env python3
"""A minimal PQSB coordinator for SeedSigner. EXPERIMENTAL: regtest/testnet first, small amounts only.

It keeps the public part of each vault (never a secret), builds the PSBTs the device signs, shows them as animated UR
QRs, reads the signed PSBT back, checks the spend with the PQSB script model, and broadcasts it through your own
Bitcoin Core node (RPC) or an Esplora server.

    python3 tools/pqsb_coordinator/pqsb_coordinator.py --network regtest tui

See tools/pqsb_coordinator/README.md.
"""
import argparse
import base64
import json
import math
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))

from embit.psbt import PSBT                                      # noqa: E402
from embit.script import address_to_scriptpubkey                 # noqa: E402

from seedsigner.pqsb import vault as V                           # noqa: E402

DUST = 330
DEFAULT_RPC_PORTS = {"main": 8332, "test": 18332, "signet": 38332, "regtest": 18443}
COOKIE_DIRS = {"main": "", "test": "testnet3", "signet": "signet", "regtest": "regtest"}


class CoordinatorError(Exception):
    pass


# ================================================================ state
class State:
    """The coordinator's file: the vaults it knows and what happened to each. No secrets."""

    def __init__(self, path: str, network: str):
        self.path, self.network = path, network
        self.data = {"network": network, "vaults": []}
        if os.path.exists(path):
            with open(path) as f:
                self.data = json.load(f)
            if self.data.get("network") != network:
                raise CoordinatorError(f"{path} holds {self.data.get('network')} vaults, not {network}")

    def save(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=2)
        os.replace(tmp, self.path)

    @property
    def vaults(self):
        return self.data["vaults"]

    def add(self, vault: V.Vault) -> dict:
        if vault.network != self.network:
            raise CoordinatorError(f"that vault is for {vault.network}, this coordinator runs {self.network}")
        for v in self.vaults:
            if v["label"] == vault.label:
                if v["script"] != vault.script.hex():
                    raise CoordinatorError(f"vault {vault.label} is already known with another script")
                return v
        entry = dict(label=vault.label, fingerprint=vault.fingerprint.hex(), network=vault.network, level=vault.level,
                     index=vault.index, script=vault.script.hex(), address=vault.address, status="new",
                     utxo=None, psbt=None, change_for=None, spend_txid=None, spend_tx=None, imported=int(time.time()))
        self.vaults.append(entry)
        return entry

    def find(self, ref: str) -> dict:
        """A vault by its number in the list (from 1), its label fp/level/index, level/index, or its address."""
        if ref.isdigit() and 1 <= int(ref) <= len(self.vaults):
            return self.vaults[int(ref) - 1]
        hits = [v for v in self.vaults if v["label"] == ref or v["label"].endswith("/" + ref) or v["address"] == ref]
        if len(hits) != 1:
            raise CoordinatorError(f"no single vault matches {ref!r}")
        return hits[0]

    @staticmethod
    def vault_of(entry: dict) -> V.Vault:
        return V.Vault(bytes.fromhex(entry["fingerprint"]), entry["network"], entry["level"], entry["index"],
                       bytes.fromhex(entry["script"]))


# ================================================================ chain backends
class Backend:
    def utxos(self, address: str) -> list:
        """[(txid, vout, sats, confirmations)]"""
        raise NotImplementedError

    def raw_tx(self, txid: str):
        return None

    def broadcast(self, raw_hex: str) -> str:
        raise NotImplementedError

    def fee_rate(self):
        return None


class RPCBackend(Backend):
    """Your own Bitcoin Core node: cookie or user/password authentication."""

    def __init__(self, url, user=None, password=None, cookie=None):
        self.url = url
        if cookie:
            with open(cookie) as f:
                user, password = f.read().strip().split(":", 1)
        self.auth = base64.b64encode(f"{user}:{password}".encode()).decode() if user else None

    def call(self, method, *params):
        body = json.dumps({"jsonrpc": "1.0", "id": "pqsb", "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        if self.auth:
            req.add_header("Authorization", "Basic " + self.auth)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                out = json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                out = json.loads(e.read())
            except Exception:
                raise CoordinatorError(f"RPC {method}: HTTP {e.code}")
        except urllib.error.URLError as e:
            raise CoordinatorError(f"cannot reach the node at {self.url}: {e.reason}")
        if out.get("error"):
            raise CoordinatorError(f"RPC {method}: {out['error'].get('message')}")
        return out["result"]

    def utxos(self, address):
        res = self.call("scantxoutset", "start", [f"addr({address})"])
        tip = res.get("height", 0)
        return [(u["txid"], u["vout"], round(u["amount"] * 1e8), (tip - u["height"] + 1) if u.get("height") else 0)
                for u in res.get("unspents", [])]

    def raw_tx(self, txid):
        try:
            return bytes.fromhex(self.call("getrawtransaction", txid))
        except CoordinatorError:
            return None                      # no txindex and not in the wallet: the PSBT goes without it

    def broadcast(self, raw_hex):
        return self.call("sendrawtransaction", raw_hex)

    def fee_rate(self):
        try:
            r = self.call("estimatesmartfee", 2)
            return r["feerate"] * 1e5 if "feerate" in r else None
        except CoordinatorError:
            return None


class EsploraBackend(Backend):
    """An Esplora server (your own, or a public one: it learns your addresses)."""

    def __init__(self, url):
        self.url = url.rstrip("/")

    def _get(self, path):
        try:
            with urllib.request.urlopen(self.url + path, timeout=60) as r:
                return r.read()
        except urllib.error.URLError as e:
            raise CoordinatorError(f"Esplora {path}: {e}")

    def utxos(self, address):
        out = []
        for u in json.loads(self._get(f"/address/{address}/utxo")):
            out.append((u["txid"], u["vout"], u["value"], 1 if u["status"].get("confirmed") else 0))
        return out

    def raw_tx(self, txid):
        return bytes.fromhex(self._get(f"/tx/{txid}/hex").decode())

    def broadcast(self, raw_hex):
        req = urllib.request.Request(self.url + "/tx", data=raw_hex.encode(), method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode().strip()
        except urllib.error.HTTPError as e:
            raise CoordinatorError(f"broadcast refused: {e.read().decode().strip()}")

    def fee_rate(self):
        try:
            return json.loads(self._get("/fee-estimates")).get("2")
        except Exception:
            return None


def make_backend(args):
    if args.esplora:
        return EsploraBackend(args.esplora)
    url = args.rpc_url or f"http://127.0.0.1:{DEFAULT_RPC_PORTS[args.network]}"
    if args.rpc_user:
        return RPCBackend(url, args.rpc_user, args.rpc_password)
    cookie = args.rpc_cookie
    if not cookie:
        cookie = os.path.expanduser(os.path.join("~/.bitcoin", COOKIE_DIRS[args.network], ".cookie"))
    return RPCBackend(url, cookie=cookie if os.path.exists(cookie) else None)


# ================================================================ QR in and out
def ur_parts(kind: str, payload: bytes, fragment: int):
    from seedsigner.helpers.ur2.ur import UR
    from seedsigner.helpers.ur2.ur_encoder import UREncoder
    if kind == "crypto-psbt":
        from urtypes.crypto import PSBT as UR_PSBT
        cbor = UR_PSBT(payload).to_cbor()
    else:
        from urtypes.bytes import Bytes
        cbor = Bytes(payload).to_cbor()
    enc = UREncoder(UR(kind, cbor), fragment)
    n = enc.fountain_encoder.seq_len()
    # a static QR for one part; otherwise twice the parts, so that the fountain's mixed parts help a slow scanner
    count = 1 if n == 1 else 2 * n
    return [enc.next_part().upper() for _ in range(count)]


def write_gif(parts, path, ms=300, box=6):
    import qrcode
    frames = []
    for p in parts:
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=box, border=4)
        qr.add_data(p)
        qr.make(fit=True)
        frames.append(qr.make_image(fill_color="black", back_color="white").convert("L"))
    size = max(f.size[0] for f in frames)
    frames = [f.resize((size, size)) for f in frames]
    frames[0].save(path, save_all=True, append_images=frames[1:], duration=ms, loop=0)


def show_terminal(parts, ms=400):
    """Loops the QR parts in the terminal until Ctrl-C."""
    import io
    import qrcode
    try:
        i = 0
        while True:
            qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, border=2)
            qr.add_data(parts[i % len(parts)])
            qr.make(fit=True)
            buf = io.StringIO()
            qr.print_ascii(out=buf, invert=True)
            sys.stdout.write("\x1b[2J\x1b[H" + buf.getvalue() + f"part {i % len(parts) + 1}/{len(parts)}   Ctrl-C when the device has it\n")
            sys.stdout.flush()
            if len(parts) == 1:
                input()
                return
            time.sleep(ms / 1000)
            i += 1
    except KeyboardInterrupt:
        print()


def present(kind, payload, args, name):
    parts = ur_parts(kind, payload, args.fragment)
    if args.gif:
        path = args.gif if args.gif.endswith(".gif") else os.path.join(args.gif, name + ".gif")
        write_gif(parts, path)
        print(f"QR written to {path} ({len(parts)} frames): open it full screen and scan it with the SeedSigner.")
    if not args.no_show:
        show_terminal(parts)


def decode_text(lines):
    """Bytes from what the device showed: UR parts (any order, repeats fine), base64 or hex. (kind, bytes)."""
    from seedsigner.helpers.ur2.ur_decoder import URDecoder
    lines = [l.strip() for l in lines if l.strip()]
    if not lines:
        raise CoordinatorError("nothing to read")
    if lines[0].lower().startswith("ur:"):
        dec = URDecoder()
        for l in lines:
            dec.receive_part(l.lower())
            if dec.is_complete():
                break
        if not dec.is_complete():
            raise CoordinatorError(f"incomplete UR: {dec.estimated_percent_complete():.0%} received; give more parts")
        msg = dec.result_message()
        if msg.type == "crypto-psbt":
            from urtypes.crypto import PSBT as UR_PSBT
            return "psbt", UR_PSBT.from_cbor(msg.cbor).data
        from urtypes.bytes import Bytes
        return "bytes", Bytes.from_cbor(msg.cbor).data
    text = "".join(lines)
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raw = base64.b64decode(text)
    return ("psbt" if raw.startswith(b"psbt\xff") else "bytes"), raw


def read_webcam(timeout=180):
    """Reads QR parts from a webcam until a UR completes (needs opencv-python and pyzbar)."""
    try:
        import cv2
        from pyzbar import pyzbar
    except ImportError:
        raise CoordinatorError("the webcam needs: pip install opencv-python pyzbar (and the zbar library)")
    from seedsigner.helpers.ur2.ur_decoder import URDecoder
    cam = cv2.VideoCapture(0)
    dec, seen, start = URDecoder(), set(), time.time()
    print("Point the webcam at the SeedSigner's QR...")
    try:
        while time.time() - start < timeout:
            ok, frame = cam.read()
            if not ok:
                continue
            for code in pyzbar.decode(frame):
                text = code.data.decode(errors="ignore").strip()
                if not text.lower().startswith("ur:"):
                    return decode_text([text])
                if text not in seen:
                    seen.add(text)
                    dec.receive_part(text.lower())
                    print(f"\r{dec.estimated_percent_complete():.0%}", end="", flush=True)
                if dec.is_complete():
                    print()
                    return decode_text(sorted(seen))
    finally:
        cam.release()
    raise CoordinatorError("timed out waiting for the QR")


def read_input(args):
    if getattr(args, "webcam", False):
        return read_webcam()
    src = getattr(args, "input", None)
    if src and src != "-" and os.path.exists(src):
        with open(src, "rb") as f:
            raw = f.read()
        if raw.startswith(b"psbt\xff"):
            return "psbt", raw
        return decode_text(raw.decode().splitlines())
    if src and src != "-":
        return decode_text([src])
    print("Paste what the device shows (UR parts one per line, base64 or hex), then an empty line:")
    lines = []
    while True:
        try:
            l = input()
        except EOFError:
            break
        if not l.strip():
            if lines:
                break
            continue
        lines.append(l)
        if l.lower().startswith("ur:"):
            try:
                return decode_text(lines)
            except CoordinatorError:
                continue
    return decode_text(lines)


# ================================================================ commands
def cmd_import_vault(args, state):
    kind, raw = read_input(args)
    vault = V.Vault.from_payload(raw)
    entry = state.add(vault)
    state.save()
    print(f"vault {entry['label']} (level {vault.level}): {vault.address}")


def cmd_vaults(args, state, backend=None):
    if not state.vaults:
        print("No vaults yet. Export one from the SeedSigner (Tools > PQSB vault) and run import-vault.")
        return
    if args.refresh and backend:
        refresh(state, backend)
    for n, v in enumerate(state.vaults, 1):
        bal = f"{v['utxo'][2]:,} sats" if v.get("utxo") else "-"
        extra = f" change of {v['change_for']}" if v.get("change_for") else ""
        print(f"{n:3}  {v['label']:<20} L{v['level']:<3} {v['status']:<9} {bal:>16}  {v['address']}{extra}")


def refresh(state, backend):
    for v in state.vaults:
        if v["status"] in ("spent",):
            continue
        us = backend.utxos(v["address"])
        if len(us) > 1:
            print(f"warning: vault {v['label']} holds {len(us)} coins. A vault is spent once: only the first is used,"
                  f" the others are lost to its one-time keys unless spent in the same transaction (not supported).")
        v["utxo"] = list(us[0]) if us else None
        if v["status"] == "spending" and not us and v.get("spend_txid"):
            v["status"] = "spent"
    state.save()


def parse_outputs(specs, network):
    outs = []
    for spec in specs or []:
        addr, _, amount = spec.rpartition(":")
        if not addr or not amount.isdigit():
            raise CoordinatorError(f"--to takes ADDRESS:SATS, not {spec!r}")
        outs.append((address_to_scriptpubkey(addr).data, int(amount), addr))
    return outs


def cmd_spend(args, state, backend):
    entry = state.find(args.vault)
    vault = State.vault_of(entry)
    if entry["status"] != "new":
        raise CoordinatorError(f"vault {entry['label']} is {entry['status']}: a vault is spent once. "
                               f"`show {args.vault}` shows its pending PSBT again.")
    if args.utxo:
        txid, vout, sats = args.utxo.split(":")
        utxo = (txid, int(vout), int(sats))
    else:
        us = backend.utxos(entry["address"])
        if not us:
            raise CoordinatorError(f"vault {entry['label']} has no coin yet: fund {entry['address']}")
        if len(us) > 1:
            print(f"warning: the vault holds {len(us)} coins; this spends the first only")
        utxo = us[0][:3]
    txid, vout, amount = utxo

    outs = parse_outputs(args.to, state.network)
    change_entry = state.find(args.change_vault) if args.change_vault else None
    if change_entry:
        if change_entry is entry:
            raise CoordinatorError("the change vault must be another vault")
        if change_entry["status"] != "new" or change_entry.get("utxo") or change_entry.get("change_for"):
            raise CoordinatorError(f"vault {change_entry['label']} is not fresh: change needs an unused vault")
    if args.send_all:
        outs.append((address_to_scriptpubkey(args.send_all).data, None, args.send_all))

    rate = args.fee_rate or backend.fee_rate() or 2.0
    scripts = [o[0] for o in outs] + ([State.vault_of(change_entry).script_pubkey] if change_entry else [])
    fee = math.ceil(rate * V.estimate_vsize(vault.level, scripts))
    fixed = sum(o[1] for o in outs if o[1] is not None)
    rest = amount - fixed - fee
    if args.send_all:
        if change_entry:
            raise CoordinatorError("--all leaves no change: drop --change-vault")
        outs = [(s, rest if v is None else v, a) for s, v, a in outs]
        rest = 0
    if rest < 0:
        raise CoordinatorError(f"the vault holds {amount:,} sats: {fixed:,} plus a fee of {fee:,} is more")
    change = None
    if rest >= DUST:
        if not change_entry:
            raise CoordinatorError(f"{rest:,} sats of change: give --change-vault (a fresh vault), or --all")
        change = (State.vault_of(change_entry), rest)
    elif rest:
        print(f"{rest} sats of change are below dust: they go to the fee")
        fee += rest
    if any(v < DUST for _, v, _ in outs):
        raise CoordinatorError("an output below dust")

    funding = backend.raw_tx(txid) if backend else None
    psbt = V.build_spend_psbt(vault, txid, vout, amount, [(s, v) for s, v, _ in outs], change=change, funding_tx=funding)
    b64 = base64.b64encode(psbt.serialize()).decode()
    entry.update(status="spending", utxo=[txid, vout, amount, None], psbt=b64)
    if change:
        change_entry["change_for"] = entry["label"]
    state.save()

    print(f"Spend of vault {entry['label']} (level {vault.level}): {amount:,} sats")
    for s, v, a in outs:
        print(f"  pay    {v:>14,}  {a}")
    if change:
        print(f"  change {change[1]:>14,}  vault {change_entry['label']}")
    print(f"  fee    {fee:>14,}  (~{fee / V.estimate_vsize(vault.level, scripts):.1f} sat/vB)")
    print(f"  the device expects ~{V.expected_tries(vault.level):,.0f} tries")
    if args.out:
        with open(args.out, "w") as f:
            f.write(b64 + "\n")
        print(f"PSBT written to {args.out}")
    present("crypto-psbt", psbt.serialize(), args, f"pqsb-{entry['label'].replace('/', '-')}")


def cmd_show(args, state):
    entry = state.find(args.vault)
    if not entry.get("psbt"):
        raise CoordinatorError(f"vault {entry['label']} has no pending spend")
    raw = base64.b64decode(entry["psbt"])
    if args.out:
        with open(args.out, "w") as f:
            f.write(entry["psbt"] + "\n")
    present("crypto-psbt", raw, args, f"pqsb-{entry['label'].replace('/', '-')}")


def cmd_finalize(args, state):
    kind, raw = read_input(args)
    if kind != "psbt":
        raise CoordinatorError("that is not a PSBT")
    signed = PSBT.parse(raw)
    if len(signed.inputs) != 1:
        raise CoordinatorError("a PQSB spend has one input")
    outpoint = (signed.inputs[0].txid.hex(), signed.inputs[0].vout)
    entry = next((v for v in state.vaults if v.get("utxo") and (v["utxo"][0], v["utxo"][1]) == outpoint), None)
    if entry is None:
        raise CoordinatorError("no pending spend of this coordinator spends that coin")
    ours = PSBT.parse(base64.b64decode(entry["psbt"]))
    # the device may change nLockTime and input 0's nSequence, nothing else
    if [(o.value, o.script_pubkey.data) for o in ours.outputs] != [(o.value, o.script_pubkey.data) for o in signed.outputs]:
        raise CoordinatorError("the signed PSBT pays other outputs than the one built here")
    if ours.tx_version != signed.tx_version and signed.tx_version is not None:
        raise CoordinatorError("the signed PSBT changed the transaction version")
    raw_tx, txid = V.finalize(signed, State.vault_of(entry), amount=ours.inputs[0].witness_utxo.value)
    entry.update(spend_txid=txid, spend_tx=raw_tx.hex())
    state.save()
    vsize = (3 * len(PSBT.parse(raw).tx.serialize()) + len(raw_tx) + 3) // 4
    print(f"Accepted by the PQSB script model and the relay rules: txid {txid}, ~{vsize} vB")
    if args.out:
        with open(args.out, "w") as f:
            f.write(raw_tx.hex() + "\n")
        print(f"transaction written to {args.out}")
    else:
        print(raw_tx.hex())
    return entry


def cmd_broadcast(args, state, backend):
    entry = state.find(args.vault)
    if not entry.get("spend_tx"):
        raise CoordinatorError(f"vault {entry['label']} has no finalized spend: run finalize first")
    txid = backend.broadcast(entry["spend_tx"])
    entry["status"] = "spent"
    state.save()
    print(f"broadcast: {txid}")


def cmd_fund(args, state, backend):
    """Regtest/testnet convenience: pay a vault from the node's wallet (and mine on regtest)."""
    entry = state.find(args.vault)
    if not isinstance(backend, RPCBackend):
        raise CoordinatorError("fund needs the RPC backend")
    txid = backend.call("sendtoaddress", entry["address"], f"{args.sats / 1e8:.8f}")
    print(f"funded {entry['label']}: {txid}")
    if state.network == "regtest":
        addr = backend.call("getnewaddress")
        backend.call("generatetoaddress", 1, addr)
        print("mined 1 block")


def cmd_tui(args, state, backend):
    """An interactive menu over the same commands."""
    def ask(prompt, default=None):
        v = input(f"{prompt}{f' [{default}]' if default is not None else ''}: ").strip()
        return v or default

    menu = [("List vaults (and balances)", "vaults"), ("Import a vault from the SeedSigner", "import"),
            ("Fund a vault (regtest/testnet node wallet)", "fund"), ("Build a spend and show its QR", "spend"),
            ("Show a pending spend's QR again", "show"), ("Read the signed PSBT and check it", "finalize"),
            ("Broadcast a checked spend", "broadcast"), ("Quit", "quit")]
    while True:
        print(f"\nPQSB coordinator ({state.network}, {state.path})")
        for i, (label, _) in enumerate(menu, 1):
            print(f"  {i}. {label}")
        choice = ask("choose")
        if not choice or not choice.isdigit() or not 1 <= int(choice) <= len(menu):
            continue
        what = menu[int(choice) - 1][1]
        ns = argparse.Namespace(**vars(args))
        try:
            if what == "quit":
                return
            if what == "vaults":
                ns.refresh = True
                cmd_vaults(ns, state, backend)
            elif what == "import":
                ns.input, ns.webcam = None, ask("use the webcam? (y/n)", "n").lower().startswith("y")
                cmd_import_vault(ns, state)
            elif what == "fund":
                ns.vault, ns.sats = ask("vault"), int(ask("sats", "100000"))
                cmd_fund(ns, state, backend)
            elif what == "spend":
                cmd_vaults(argparse.Namespace(refresh=True), state, backend)
                ns.vault = ask("vault to spend")
                to = ask("pay ADDRESS:SATS (empty to send everything)", "")
                ns.to = [to] if to else []
                ns.send_all = None if to else ask("send everything to address")
                ns.change_vault = ask("change vault (a fresh one)") if to else None
                ns.fee_rate = float(ask("fee rate sat/vB", "2"))
                ns.utxo = None
                cmd_spend(ns, state, backend)
            elif what == "show":
                ns.vault = ask("vault")
                cmd_show(ns, state)
            elif what == "finalize":
                ns.input, ns.webcam = None, ask("use the webcam? (y/n)", "n").lower().startswith("y")
                ns.out = None
                cmd_finalize(ns, state)
            elif what == "broadcast":
                ns.vault = ask("vault")
                cmd_broadcast(ns, state, backend)
        except (CoordinatorError, V.PQSBError, ValueError) as e:
            print(f"error: {e}")


def build_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--network", default="regtest", choices=sorted(V.NETWORK_CODES))
    p.add_argument("--state", help="the state file (default ~/.pqsb-coordinator/NETWORK.json)")
    p.add_argument("--rpc-url"), p.add_argument("--rpc-user"), p.add_argument("--rpc-password")
    p.add_argument("--rpc-cookie", help="Bitcoin Core's .cookie (default: ~/.bitcoin/<network>/.cookie)")
    p.add_argument("--esplora", help="an Esplora base URL instead of a node, e.g. https://mempool.space/testnet4/api")
    p.add_argument("--gif", help="also write the QR as an animated GIF (a file, or a folder)")
    p.add_argument("--no-show", action="store_true", help="do not loop the QR in the terminal")
    p.add_argument("--fragment", type=int, default=120, help="UR fragment size: smaller is easier to scan")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("import-vault", help="read a vault the SeedSigner exported")
    s.add_argument("--input", help="UR text, base64/hex, or a file (default: paste)")
    s.add_argument("--webcam", action="store_true")

    s = sub.add_parser("vaults", help="list the vaults")
    s.add_argument("--refresh", action="store_true", help="look up their coins")

    s = sub.add_parser("fund", help="regtest/testnet: pay a vault from the node's wallet")
    s.add_argument("vault"), s.add_argument("sats", type=int)

    s = sub.add_parser("spend", help="build the PSBT that spends a vault and show it")
    s.add_argument("vault")
    s.add_argument("--to", action="append", help="ADDRESS:SATS, repeatable")
    s.add_argument("--all", dest="send_all", metavar="ADDRESS", help="send everything left to ADDRESS")
    s.add_argument("--change-vault", help="a fresh vault for the change")
    s.add_argument("--fee-rate", type=float, help="sat/vB (default: the backend's estimate, else 2)")
    s.add_argument("--utxo", help="TXID:VOUT:SATS instead of looking it up")
    s.add_argument("--out", help="also write the PSBT (base64) here")

    s = sub.add_parser("show", help="show a pending spend's PSBT again")
    s.add_argument("vault"), s.add_argument("--out")

    s = sub.add_parser("finalize", help="read the signed PSBT back and check the spend")
    s.add_argument("--input", help="UR text, base64/hex, or a file (default: paste)")
    s.add_argument("--webcam", action="store_true")
    s.add_argument("--out", help="write the raw transaction here")

    s = sub.add_parser("broadcast", help="broadcast a checked spend")
    s.add_argument("vault")

    sub.add_parser("tui", help="an interactive menu")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    path = args.state or os.path.expanduser(f"~/.pqsb-coordinator/{args.network}.json")
    try:
        state = State(path, args.network)
        needs_backend = args.cmd in ("spend", "broadcast", "fund", "tui") or (args.cmd == "vaults" and args.refresh)
        backend = make_backend(args) if needs_backend and not (args.cmd == "spend" and args.utxo) else None
        if args.cmd == "import-vault":
            cmd_import_vault(args, state)
        elif args.cmd == "vaults":
            cmd_vaults(args, state, backend)
        elif args.cmd == "fund":
            cmd_fund(args, state, backend)
        elif args.cmd == "spend":
            cmd_spend(args, state, backend)
        elif args.cmd == "show":
            cmd_show(args, state)
        elif args.cmd == "finalize":
            cmd_finalize(args, state)
        elif args.cmd == "broadcast":
            cmd_broadcast(args, state, backend)
        elif args.cmd == "tui":
            cmd_tui(args, state, backend)
    except (CoordinatorError, V.PQSBError) as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
