"""The PQSB coordinator's logic, shared by the CLI (pqsb_coordinator.py) and the TUI (tui.py). EXPERIMENTAL.

* State: the coordinator's JSON file. Public data only: an xpub wallet's descriptors, PQSB vaults (their scripts),
  pending PSBTs and the transactions made.
* Backends: your own Bitcoin Core over RPC (needed for the xpub wallet), or Esplora (PQSB vaults only).
* XpubWallet: a watch-only descriptor wallet in Bitcoin Core for the SeedSigner's xpub, with coin control.
* QR helpers: UR parts out (terminal, GIF), and in (pasted text, files, a webcam).
* Coordinator: the operations the CLI and the TUI call.
"""
import base64
import json
import math
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "..", "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from embit import bip32                                          # noqa: E402
from embit.networks import NETWORKS                              # noqa: E402
from embit.psbt import PSBT                                      # noqa: E402
from embit.script import address_to_scriptpubkey                 # noqa: E402

from seedsigner.pqsb import vault as V                           # noqa: E402

DUST = 330
DEFAULT_RPC_PORTS = {"main": 8332, "test": 18332, "signet": 38332, "regtest": 18443}
COOKIE_DIRS = {"main": "", "test": "testnet3", "signet": "signet", "regtest": "regtest"}
DEFAULT_EXPLORERS = {"regtest": "http://127.0.0.1:3002", "signet": "https://mempool.space/signet",
                     "test": "https://mempool.space/testnet", "main": "https://mempool.space"}


REGTEST_MEMPOOL = "http://127.0.0.1:3006"


def default_explorer(network: str) -> str:
    """On regtest, mempool (`regtest.sh mempool`, which labels PQSB spends) when it is running, else btc-rpc-explorer."""
    if network == "regtest":
        try:
            urllib.request.urlopen(REGTEST_MEMPOOL, timeout=0.5).close()
            return REGTEST_MEMPOOL
        except Exception:
            pass
    return DEFAULT_EXPLORERS.get(network, "")


class CoordinatorError(Exception):
    pass


# ================================================================ state
class State:
    """The coordinator's file. No secrets."""

    def __init__(self, path: str, network: str):
        self.path, self.network = path, network
        self.data = {"network": network, "vaults": []}
        if os.path.exists(path):
            with open(path) as f:
                self.data = json.load(f)
            if self.data.get("network") != network:
                raise CoordinatorError(f"{path} holds {self.data.get('network')} data, not {network}")
        self.data.setdefault("vaults", [])
        self.data.setdefault("wallet", None)
        self.data.setdefault("pending", [])
        self.data.setdefault("history", [])

    def save(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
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
        ref = str(ref)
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

    def record(self, kind: str, txid: str, note: str):
        self.data["history"].append(dict(kind=kind, txid=txid, note=note, time=int(time.time())))


# ================================================================ chain backends
def _opener(url: str):
    """No proxy for a node on this machine."""
    host = urllib.parse.urlparse(url).hostname or ""
    if host in ("127.0.0.1", "localhost", "::1") or host.startswith("192.168.") or host.startswith("10."):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener()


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

    def height(self):
        return None


class RPCBackend(Backend):
    """Your own Bitcoin Core node: cookie or user/password authentication."""

    def __init__(self, url, user=None, password=None, cookie=None):
        self.url = url.rstrip("/")
        if cookie:
            with open(cookie) as f:
                user, password = f.read().strip().split(":", 1)
        self.auth = base64.b64encode(f"{user}:{password}".encode()).decode() if user else None
        self.opener = _opener(url)

    def call(self, method, *params, wallet=None):
        body = json.dumps({"jsonrpc": "1.0", "id": "pqsb", "method": method, "params": list(params)}).encode()
        url = self.url + (f"/wallet/{urllib.parse.quote(wallet)}" if wallet else "")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        if self.auth:
            req.add_header("Authorization", "Basic " + self.auth)
        try:
            with self.opener.open(req, timeout=300) as r:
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
            return None

    def broadcast(self, raw_hex):
        return self.call("sendrawtransaction", raw_hex)

    def fee_rate(self):
        try:
            r = self.call("estimatesmartfee", 2)
            return r["feerate"] * 1e5 if "feerate" in r else None
        except CoordinatorError:
            return None

    def height(self):
        return self.call("getblockcount")


class EsploraBackend(Backend):
    """An Esplora server (your own, or a public one: it learns your addresses). PQSB vaults only."""

    def __init__(self, url):
        self.url = url.rstrip("/")
        self.opener = _opener(url)

    def _get(self, path):
        try:
            with self.opener.open(self.url + path, timeout=60) as r:
                return r.read()
        except urllib.error.URLError as e:
            raise CoordinatorError(f"Esplora {path}: {e}")

    def utxos(self, address):
        return [(u["txid"], u["vout"], u["value"], 1 if u["status"].get("confirmed") else 0)
                for u in json.loads(self._get(f"/address/{address}/utxo"))]

    def raw_tx(self, txid):
        return bytes.fromhex(self._get(f"/tx/{txid}/hex").decode())

    def broadcast(self, raw_hex):
        req = urllib.request.Request(self.url + "/tx", data=raw_hex.encode(), method="POST")
        try:
            with self.opener.open(req, timeout=60) as r:
                return r.read().decode().strip()
        except urllib.error.HTTPError as e:
            raise CoordinatorError(f"broadcast refused: {e.read().decode().strip()}")

    def fee_rate(self):
        try:
            return json.loads(self._get("/fee-estimates")).get("2")
        except Exception:
            return None

    def height(self):
        return int(self._get("/blocks/tip/height"))


def make_backend(network, rpc_url=None, rpc_user=None, rpc_password=None, rpc_cookie=None, esplora=None):
    if esplora:
        return EsploraBackend(esplora)
    url = rpc_url or f"http://127.0.0.1:{DEFAULT_RPC_PORTS[network]}"
    if rpc_user:
        return RPCBackend(url, rpc_user, rpc_password)
    cookie = rpc_cookie or os.path.expanduser(os.path.join("~/.bitcoin", COOKIE_DIRS[network], ".cookie"))
    return RPCBackend(url, cookie=cookie if os.path.exists(cookie) else None)


# ================================================================ QR in and out
def ur_parts(kind: str, payload: bytes, fragment: int = 120):
    """UR parts of a PSBT (kind crypto-psbt) or of bytes. Twice the parts of a multi-part UR, for a slow scanner."""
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
    return [enc.next_part().upper() for _ in range(1 if n == 1 else 2 * n)]


def qr_text(data: str) -> str:
    """A QR as text, two modules a character (half blocks)."""
    import io
    import qrcode
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, border=2)
    qr.add_data(data)
    qr.make(fit=True)
    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    return buf.getvalue()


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


@dataclass
class Scanned:
    """What was read from the device: kind is psbt, bytes, account (a UR crypto-account/output), or text."""
    kind: str
    data: object


def decode_text(lines) -> Scanned:
    """What the device showed: UR parts (any order, repeats fine), an xpub or descriptor, base64 or hex."""
    from seedsigner.helpers.ur2.ur_decoder import URDecoder
    lines = [l.strip() for l in (lines.splitlines() if isinstance(lines, str) else lines) if l.strip()]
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
            return Scanned("psbt", UR_PSBT.from_cbor(msg.cbor).data)
        if msg.type == "crypto-account":
            from urtypes.crypto import Account
            return Scanned("account", [d.descriptor() for d in Account.from_cbor(msg.cbor).output_descriptors])
        if msg.type == "crypto-output":
            from urtypes.crypto import Output
            return Scanned("account", [Output.from_cbor(msg.cbor).descriptor()])
        from urtypes.bytes import Bytes
        return Scanned("bytes", Bytes.from_cbor(msg.cbor).data)
    text = "".join(lines)
    if any(k in text for k in ("pub", "wpkh(", "tr(", "pkh(", "sh(")) and not text.startswith("cHNidP"):
        return Scanned("text", "\n".join(lines))
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        try:
            raw = base64.b64decode(text, validate=True)
        except Exception:
            raise CoordinatorError("not UR, base64, hex, an xpub or a descriptor")
    return Scanned("psbt" if raw.startswith(b"psbt\xff") else "bytes", raw)


def read_file(path) -> Scanned:
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith(b"psbt\xff"):
        return Scanned("psbt", raw)
    return decode_text(raw.decode())


def read_webcam(timeout=180, status=print) -> Scanned:
    """QR parts from a webcam until a UR completes (needs opencv-python and pyzbar). The camera runs in
    webcam_scan.py, its own process, so that it can show a preview window: on macOS a window needs a main thread,
    and the TUI has that one."""
    import subprocess
    cmd = [sys.executable, os.path.join(HERE, "webcam_scan.py"), "--timeout", str(timeout)]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, text=True)
    result = None
    try:
        for line in proc.stdout:
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if "status" in msg:
                status(msg["status"])
            elif "parts" in msg or "error" in msg:
                result = msg
                break
    finally:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    if result is None:
        raise CoordinatorError(f"the webcam scanner stopped (exit code {proc.returncode})")
    if "error" in result:
        raise CoordinatorError(result["error"])
    return decode_text(result["parts"])


# ================================================================ the xpub wallet
SCRIPT_BY_PURPOSE = {84: "wpkh({})", 49: "sh(wpkh({}))", 86: "tr({})", 44: "pkh({})"}


def descriptors_from_import(text_or_list, network: str) -> Tuple[str, str, str]:
    """(receive descriptor, change descriptor, fingerprint) from what SeedSigner exports: "[fp/84h/1h/0h]vpub..." (any
    SLIP-132 version), a single-sig descriptor, or the descriptors of a UR crypto-account (the first one is used)."""
    import re
    items = text_or_list if isinstance(text_or_list, list) else [text_or_list.strip()]
    s = items[0].strip().split("#")[0]
    m = re.search(r"\[([0-9a-fA-F]{8})((?:/\d+[h']?)*)\]([1-9A-HJ-NP-Za-km-z]{100,})", s)
    if not m:
        raise CoordinatorError("no [fingerprint/path]xpub in that text")
    fp, path, key = m.group(1).lower(), m.group(2).replace("'", "h"), m.group(3)
    if s.startswith("["):
        purpose = int(path.split("/")[1].rstrip("h")) if path else 84
        if purpose not in SCRIPT_BY_PURPOSE:
            raise CoordinatorError(f"purpose {purpose}' is not a single-sig wallet this coordinator supports")
        wrapper = SCRIPT_BY_PURPOSE[purpose]
    else:
        if "multi(" in s or "sortedmulti(" in s:
            raise CoordinatorError("only single-sig wallets are supported")
        prefix = s[:s.index("[")]
        if prefix not in ("wpkh(", "sh(wpkh(", "tr(", "pkh("):
            raise CoordinatorError(f"unsupported descriptor {prefix}...")
        wrapper = prefix + "{}" + ")" * prefix.count("(")
    hd = bip32.HDKey.from_string(key)
    if hd.is_private:
        raise CoordinatorError("that is a private key: give the xpub")
    key_str = f"[{fp}{path}]{hd.to_string(version=NETWORKS[network]['xpub'])}"
    return wrapper.format(key_str + "/0/*"), wrapper.format(key_str + "/1/*"), fp


class XpubWallet:
    """A watch-only descriptor wallet in Bitcoin Core, named after the coordinator's state file."""

    def __init__(self, rpc: RPCBackend, name: str):
        self.rpc, self.name = rpc, name

    def call(self, method, *params):
        return self.rpc.call(method, *params, wallet=self.name)

    def ensure_loaded(self):
        loaded = self.rpc.call("listwallets")
        if self.name in loaded:
            return
        try:
            self.rpc.call("loadwallet", self.name)
        except CoordinatorError:
            self.rpc.call("createwallet", self.name, True, True, "", False, True, True)

    def import_descriptors(self, receive: str, change: str, rescan_from=0):
        self.ensure_loaded()
        reqs = []
        for desc, internal in ((receive, False), (change, True)):
            info = self.rpc.call("getdescriptorinfo", desc)
            reqs.append({"desc": info["descriptor"], "active": True, "internal": internal, "range": [0, 999],
                         "timestamp": rescan_from, "next_index": 0})
        res = self.call("importdescriptors", reqs)
        bad = [r for r in res if not r.get("success")]
        if bad and "new range must include current range" in str(bad[0]):
            import re
            top = max(int(x) for x in re.findall(r"\[0,(\d+)\]", str(bad)))
            for r in reqs:
                r["range"] = [0, top + 1000]
            res = self.call("importdescriptors", reqs)
            bad = [r for r in res if not r.get("success")]
        if bad:
            raise CoordinatorError(f"importdescriptors: {bad[0].get('error', {}).get('message', bad[0])}")

    def watch_address(self, address: str, label: str, rescan_from=0):
        """For PQSB vaults: a separate watch-only wallet, so vault coins never mix with the xpub's coin control."""
        self.ensure_loaded()
        info = self.rpc.call("getdescriptorinfo", f"addr({address})")
        res = self.call("importdescriptors", [{"desc": info["descriptor"], "timestamp": rescan_from, "label": label}])
        if not res[0].get("success"):
            raise CoordinatorError(f"importdescriptors: {res[0].get('error')}")

    def balance(self) -> dict:
        b = self.call("getbalances")["mine"]
        return {k: round(v * 1e8) for k, v in b.items()}

    def utxos(self) -> List[dict]:
        out = []
        for u in self.call("listunspent", 0):
            out.append(dict(txid=u["txid"], vout=u["vout"], sats=round(u["amount"] * 1e8), confs=u["confirmations"],
                            address=u.get("address", ""), label=u.get("label", "")))
        return sorted(out, key=lambda u: (-u["confs"], u["txid"], u["vout"]))

    def new_address(self) -> str:
        return self.call("getnewaddress", "", "bech32")

    def transactions(self, n=100) -> List[dict]:
        txs = {}
        for t in self.call("listtransactions", "*", n, 0, True):
            e = txs.setdefault(t["txid"], dict(txid=t["txid"], sats=0, confs=t.get("confirmations", 0),
                                                time=t.get("time", 0), fee=0))
            e["sats"] += round(t["amount"] * 1e8)
            if "fee" in t:
                e["fee"] = round(t["fee"] * 1e8)
        return sorted(txs.values(), key=lambda t: -t["time"])

    def create_psbt(self, outputs: List[Tuple[str, int]], coins: Optional[List[Tuple[str, int]]], fee_rate: float,
                    send_max: bool = False) -> str:
        """A PSBT paying `outputs` [(address, sats)]. coins: the chosen inputs (coin control), or None for automatic.
        send_max: one output receives everything the chosen coins hold, less the fee."""
        if send_max:
            if len(outputs) != 1:
                raise CoordinatorError("send max takes one destination")
            if not coins:
                raise CoordinatorError("send max needs the coins to spend (select them)")
            total = sum(u["sats"] for u in self.utxos() if (u["txid"], u["vout"]) in set(coins))
            outputs = [(outputs[0][0], total)]
        outs = [{addr: f"{sats / 1e8:.8f}"} for addr, sats in outputs]
        opts = {"fee_rate": fee_rate, "add_inputs": coins is None, "change_type": "bech32", "include_watching": True}
        if send_max:
            opts["subtractFeeFromOutputs"] = [0]
        inputs = [{"txid": t, "vout": v} for t, v in coins or []]
        res = self.call("walletcreatefundedpsbt", inputs, outs, 0, opts, True)
        return res["psbt"]

    def finalize(self, ours_b64: str, signed_b64: str) -> Tuple[str, str]:
        combined = self.rpc.call("combinepsbt", [ours_b64, signed_b64])
        res = self.rpc.call("finalizepsbt", combined, True)
        if not res.get("complete"):
            raise CoordinatorError("the signed PSBT does not complete the transaction (missing signatures?)")
        txid = self.rpc.call("decoderawtransaction", res["hex"])["txid"]
        return res["hex"], txid


# ================================================================ the coordinator
@dataclass
class Pending:
    """A PSBT waiting for the device."""
    id: str
    kind: str                     # wallet | vault
    psbt: str                     # base64
    summary: str
    vault: Optional[str] = None
    created: int = 0
    signed_tx: Optional[str] = None
    txid: Optional[str] = None


class Coordinator:
    def __init__(self, state: State, backend: Optional[Backend], explorer: Optional[str] = None):
        self.state, self.backend = state, backend
        self.network = state.network
        self.explorer = (explorer or default_explorer(self.network)).rstrip("/")
        import hashlib
        stem = os.path.splitext(os.path.basename(state.path))[0]
        name = f"pqsb-{stem}-{hashlib.sha256(os.path.abspath(state.path).encode()).hexdigest()[:8]}"
        self.wallet = XpubWallet(backend, name) if isinstance(backend, RPCBackend) else None
        self.vault_watch = XpubWallet(backend, name + "-vaults") if isinstance(backend, RPCBackend) else None

    # ---- links
    def tx_url(self, txid: str) -> str:
        return f"{self.explorer}/tx/{txid}" if self.explorer else txid

    def address_url(self, address: str) -> str:
        return f"{self.explorer}/address/{address}" if self.explorer else address

    # ---- the xpub wallet
    def need_wallet(self) -> XpubWallet:
        if not self.wallet:
            raise CoordinatorError("the xpub wallet needs your own Bitcoin Core node (RPC)")
        if not self.state.data.get("wallet"):
            raise CoordinatorError("no xpub imported yet")
        self.wallet.ensure_loaded()
        return self.wallet

    def import_xpub(self, scanned) -> dict:
        if not self.wallet:
            raise CoordinatorError("the xpub wallet needs your own Bitcoin Core node (RPC)")
        if isinstance(scanned, Scanned):
            if scanned.kind not in ("text", "account"):
                raise CoordinatorError("that is not an xpub or a descriptor")
            scanned = scanned.data
        receive, change, fp = descriptors_from_import(scanned, self.network)
        self.wallet.import_descriptors(receive, change, rescan_from=0 if self.network == "regtest" else "now")
        self.state.data["wallet"] = dict(fingerprint=fp, receive=receive, change=change, name=self.wallet.name)
        self.state.save()
        return self.state.data["wallet"]

    def wallet_send(self, outputs, coins, fee_rate, send_max=False) -> Pending:
        w = self.need_wallet()
        b64 = w.create_psbt(outputs, coins, fee_rate, send_max)
        psbt = PSBT.from_string(b64)
        fee = psbt.fee()
        dests = ", ".join(f"{a} {s:,}" for a, s in outputs) if not send_max else f"{outputs[0][0]} (max)"
        summary = f"pay {dests}; {len(psbt.inputs)} coin(s), fee {fee:,} sats"
        return self._add_pending("wallet", b64, summary)

    # ---- PQSB vaults
    def import_vault(self, scanned) -> dict:
        if isinstance(scanned, Scanned):
            if scanned.kind != "bytes":
                raise CoordinatorError(f"that is not a PQSB vault export: it read {scanned.kind} {str(scanned.data)[:40]!r}")
            scanned = scanned.data
        try:
            vault = V.Vault.from_payload(scanned)
        except V.PQSBError as e:
            raise CoordinatorError(f"{e}: it read {len(scanned)} bytes starting {scanned[:8].hex()}")
        entry = self.state.add(vault)
        self.state.save()
        self.watch_vault(entry)
        return entry

    def watch_vault(self, entry) -> bool:
        """Best effort: the vault's address in a watch-only wallet of the node, so that its coins show in the node's
        history and the explorer. Vaults work without it (coins are found with scantxoutset)."""
        if not self.vault_watch:
            return False
        try:
            self.vault_watch.watch_address(entry["address"], f"PQSB {entry['label']}",
                                           rescan_from=0 if self.network == "regtest" else "now")
            return True
        except CoordinatorError:
            return False

    def refresh_vaults(self):
        if not self.backend:
            return
        for v in self.state.vaults:
            if v["status"] == "spent":
                continue
            us = self.backend.utxos(v["address"])
            v["utxo"] = list(us[0]) if us else None
            v["coins"] = len(us)
        self.state.save()

    def vault_spend(self, ref, outputs: List[Tuple[str, int]], change_ref=None, fee_rate=2.0,
                    send_all: Optional[str] = None, utxo=None) -> Pending:
        entry = self.state.find(ref)
        vault = State.vault_of(entry)
        if entry["status"] != "new":
            raise CoordinatorError(f"vault {entry['label']} is {entry['status']}: a vault is spent once")
        if utxo is None:
            us = self.backend.utxos(entry["address"]) if self.backend else []
            if not us:
                raise CoordinatorError(f"vault {entry['label']} has no coin yet: fund {entry['address']}")
            utxo = us[0][:3]
        txid, vout, amount = utxo
        outs = [(address_to_scriptpubkey(a).data, s, a) for a, s in outputs]
        change_entry = self.state.find(change_ref) if change_ref else None
        if change_entry:
            if change_entry is entry:
                raise CoordinatorError("the change vault must be another vault")
            if change_entry["status"] != "new" or change_entry.get("utxo") or change_entry.get("change_for"):
                raise CoordinatorError(f"vault {change_entry['label']} is not fresh: change needs an unused vault")
        if send_all:
            if change_entry:
                raise CoordinatorError("sending everything leaves no change: no change vault")
            outs.append((address_to_scriptpubkey(send_all).data, None, send_all))
        scripts = [o[0] for o in outs] + ([State.vault_of(change_entry).script_pubkey] if change_entry else [])
        fee = math.ceil(fee_rate * V.estimate_vsize(vault.level, scripts))
        fixed = sum(o[1] for o in outs if o[1] is not None)
        rest = amount - fixed - fee
        if send_all:
            outs = [(s, rest if v is None else v, a) for s, v, a in outs]
            rest = 0
        if rest < 0:
            raise CoordinatorError(f"the vault holds {amount:,} sats: {fixed:,} plus a fee of {fee:,} is more")
        change = None
        if rest >= DUST:
            if not change_entry:
                raise CoordinatorError(f"{rest:,} sats of change: choose a fresh vault for it, or send everything")
            change = (State.vault_of(change_entry), rest)
        elif rest:
            fee += rest
        if any(v < DUST for _, v, _ in outs):
            raise CoordinatorError("an output below dust")
        funding = self.backend.raw_tx(txid) if self.backend else None
        psbt = V.build_spend_psbt(vault, txid, vout, amount, [(s, v) for s, v, _ in outs], change=change,
                                  funding_tx=funding)
        b64 = base64.b64encode(psbt.serialize()).decode()
        entry.update(status="spending", utxo=[txid, vout, amount, None], psbt=b64)
        if change:
            change_entry["change_for"] = entry["label"]
        parts = [f"pay {a} {v:,}" for _, v, a in outs]
        if change:
            parts.append(f"change {change[1]:,} to vault {change_entry['label']}")
        summary = f"vault {entry['label']} (L{vault.level}, {amount:,} sats): " + "; ".join(parts) + \
                  f"; fee {fee:,}; ~{V.expected_tries(vault.level):,.0f} tries on the device"
        return self._add_pending("vault", b64, summary, vault=entry["label"])

    # ---- pending PSBTs
    def _add_pending(self, kind, b64, summary, vault=None) -> Pending:
        pid = f"{kind}-{int(time.time() * 1000) % 10**9}"
        p = Pending(pid, kind, b64, summary, vault=vault, created=int(time.time()))
        self.state.data["pending"].append(p.__dict__)
        self.state.save()
        return p

    def pending(self) -> List[Pending]:
        return [Pending(**p) for p in self.state.data["pending"]]

    def _pending_entry(self, pid) -> dict:
        for p in self.state.data["pending"]:
            if p["id"] == pid:
                return p
        raise CoordinatorError(f"no pending PSBT {pid}")

    def match_pending(self, signed: PSBT) -> dict:
        ins = sorted((i.txid.hex(), i.vout) for i in signed.inputs)
        for p in self.state.data["pending"]:
            if p.get("txid"):
                continue
            ours = PSBT.from_string(p["psbt"])
            if sorted((i.txid.hex(), i.vout) for i in ours.inputs) == ins:
                return p
        raise CoordinatorError("no pending PSBT spends those coins")

    def finalize(self, scanned_or_psbt, pid: Optional[str] = None) -> Pending:
        """Checks the PSBT the device returned and makes the transaction. Does not broadcast."""
        if isinstance(scanned_or_psbt, Scanned):
            if scanned_or_psbt.kind != "psbt":
                raise CoordinatorError("that is not a PSBT")
            raw = scanned_or_psbt.data
        elif isinstance(scanned_or_psbt, PSBT):
            raw = scanned_or_psbt.serialize()
        else:
            raw = scanned_or_psbt
        signed = PSBT.parse(raw)
        p = self._pending_entry(pid) if pid else self.match_pending(signed)
        ours = PSBT.from_string(p["psbt"])
        if [(o.value, o.script_pubkey.data) for o in ours.outputs] != [(o.value, o.script_pubkey.data) for o in signed.outputs]:
            raise CoordinatorError("the signed PSBT pays other outputs than the one built here")
        if p["kind"] == "vault":
            entry = self.state.find(p["vault"])
            raw_tx, txid = V.finalize(signed, State.vault_of(entry), amount=ours.inputs[0].witness_utxo.value)
            entry.update(spend_txid=txid, spend_tx=raw_tx.hex())
            p.update(signed_tx=raw_tx.hex(), txid=txid)
        else:
            if ours.tx.txid() != signed.tx.txid():
                raise CoordinatorError("the signed PSBT is for another transaction")
            hex_tx, txid = self.need_wallet().finalize(p["psbt"], base64.b64encode(raw).decode())
            p.update(signed_tx=hex_tx, txid=txid)
        self.state.save()
        return Pending(**p)

    def broadcast(self, pid: str) -> str:
        p = self._pending_entry(pid)
        if not p.get("signed_tx"):
            raise CoordinatorError("that PSBT is not signed and checked yet")
        txid = self.backend.broadcast(p["signed_tx"])
        if p["kind"] == "vault":
            self.state.find(p["vault"])["status"] = "spent"
        self.state.record(p["kind"], txid, p["summary"])
        self.state.data["pending"] = [x for x in self.state.data["pending"] if x["id"] != pid]
        self.state.save()
        return txid

    def discard(self, pid: str):
        """Drops a pending wallet PSBT. A vault's pending spend cannot be dropped: the device may have signed it."""
        p = self._pending_entry(pid)
        if p["kind"] == "vault":
            raise CoordinatorError("a vault's spend cannot be discarded: the device may already have shown its openings")
        self.state.data["pending"] = [x for x in self.state.data["pending"] if x["id"] != pid]
        self.state.save()

    # ---- regtest
    def mine(self, n=1) -> int:
        if not isinstance(self.backend, RPCBackend) or self.network != "regtest":
            raise CoordinatorError("mining is for regtest with RPC")
        addr = self.backend.call("getnewaddress", wallet="miner") if "miner" in self.backend.call("listwallets") \
            else "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
        self.backend.call("generatetoaddress", n, addr)
        return self.backend.height()
