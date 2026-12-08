#!/usr/bin/env python3
"""The PQSB coordinator's TUI. EXPERIMENTAL: regtest first.

    pip install textual qrcode Pillow embit urtypes
    python3 tools/pqsb_coordinator/tui.py --network regtest --rpc-user pqsb --rpc-password pqsb

Tabs:
  Wallet   import the SeedSigner's xpub (watch-only, in your Bitcoin Core), receive, coins with coin control, send
  Vaults   import PQSB vaults, fund one from the wallet, spend one (change to a fresh vault)
  Pending  PSBTs waiting for the SeedSigner: show the QR again, read the signed PSBT, broadcast
  History  what was broadcast, with block explorer links
Keys: r refresh, m mine a block (regtest), q quit.
"""
import argparse
import base64
import os
import sys
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import core                                                       # noqa: E402
from core import CoordinatorError, Scanned                        # noqa: E402

from rich.text import Text                                        # noqa: E402
from textual import on, work                                      # noqa: E402
from textual.app import App, ComposeResult                        # noqa: E402
from textual.binding import Binding                               # noqa: E402
from textual.containers import Horizontal, Vertical, VerticalScroll  # noqa: E402
from textual.screen import ModalScreen                            # noqa: E402
from textual.widgets import (Button, Checkbox, DataTable, Footer, Header, Input, Label, Static,  # noqa: E402
                             TabbedContent, TabPane, TextArea)

from seedsigner.pqsb import vault as V                            # noqa: E402

ERRORS = (CoordinatorError, V.PQSBError, ValueError)


# ================================================================ modal screens
class QRScreen(ModalScreen):
    """An animated QR for the SeedSigner to scan. Dismisses with "read" when the user goes on to read the result."""
    BINDINGS = [("escape", "dismiss_none", "Close"), ("plus", "bigger", "Bigger parts"), ("minus", "smaller", "Smaller parts")]
    DEFAULT_CSS = """
    QRScreen { align: center middle; }
    QRScreen > Vertical { width: auto; height: auto; max-height: 100%; border: thick $accent; background: $surface; padding: 0 1; }
    #qr { width: auto; height: auto; }
    #qrinfo { width: 80; }
    """

    def __init__(self, title: str, kind: str, payload: bytes, info: str = "", can_read: bool = True, gif_name: str = "qr"):
        super().__init__()
        self.title_text, self.kind, self.payload, self.info = title, kind, payload, info
        self.can_read, self.gif_name = can_read, gif_name
        self.fragment = 120
        self.i = 0
        self.parts = core.ur_parts(kind, payload, self.fragment)

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(Text(self.title_text, style="bold"))
            yield Static(id="qr")
            yield Static(self.info, id="qrinfo")
            with Horizontal():
                if self.can_read:
                    yield Button("Read signed PSBT", id="read", variant="primary")
                yield Button("Save GIF", id="gif")
                yield Button("Save base64", id="b64")
                yield Button("Close", id="close")

    def on_mount(self):
        self.tick()
        self.set_interval(0.35, self.tick)

    def tick(self):
        part = self.parts[self.i % len(self.parts)]
        self.query_one("#qr", Static).update(Text(core.qr_text(part) + f"part {self.i % len(self.parts) + 1}/{len(self.parts)}  (+/- part size)", no_wrap=True))
        self.i += 1

    def action_bigger(self):
        self.fragment = min(self.fragment + 40, 400)
        self.parts, self.i = core.ur_parts(self.kind, self.payload, self.fragment), 0

    def action_smaller(self):
        self.fragment = max(self.fragment - 40, 40)
        self.parts, self.i = core.ur_parts(self.kind, self.payload, self.fragment), 0

    def action_dismiss_none(self):
        self.dismiss(None)

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed):
        if event.button.id == "read":
            self.dismiss("read")
        elif event.button.id == "close":
            self.dismiss(None)
        elif event.button.id == "gif":
            path = os.path.abspath(f"{self.gif_name}.gif")
            core.write_gif(self.parts, path)
            self.notify(f"saved {path}: open it full screen and scan it")
        elif event.button.id == "b64":
            path = os.path.abspath(f"{self.gif_name}.txt")
            with open(path, "w") as f:
                f.write(base64.b64encode(self.payload).decode() + "\n")
            self.notify(f"saved {path}")


class ReadScreen(ModalScreen):
    """Reads what the SeedSigner shows: pasted UR parts / text, a file, or the webcam. Dismisses with a Scanned."""
    BINDINGS = [("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    ReadScreen { align: center middle; }
    ReadScreen > Vertical { width: 90; height: auto; border: thick $accent; background: $surface; padding: 1; }
    ReadScreen TextArea { height: 12; }
    """

    def __init__(self, title: str):
        super().__init__()
        self.title_text = title

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(Text(self.title_text, style="bold"))
            yield Label("Paste the QR contents (UR parts one a line, an xpub, base64 or hex), or a file path:")
            yield TextArea(id="paste")
            yield Input(placeholder="file path (optional)", id="path")
            yield Static(id="status")
            with Horizontal():
                yield Button("Read", id="read", variant="primary")
                yield Button("Webcam", id="webcam")
                yield Button("Cancel", id="cancel")

    def action_cancel(self):
        self.dismiss(None)

    @on(Button.Pressed, "#cancel")
    def cancel(self):
        self.dismiss(None)

    @on(Button.Pressed, "#read")
    def read(self):
        try:
            path = self.query_one("#path", Input).value.strip()
            if path:
                self.dismiss(core.read_file(os.path.expanduser(path)))
            else:
                self.dismiss(core.decode_text(self.query_one("#paste", TextArea).text))
        except (CoordinatorError, OSError, ValueError) as e:
            self.query_one("#status", Static).update(Text(str(e), style="red"))

    @on(Button.Pressed, "#webcam")
    def webcam(self):
        self.query_one("#status", Static).update("Point the webcam at the SeedSigner's QR...")
        self.scan()

    @work(thread=True, exclusive=True)
    def scan(self):
        try:
            got = core.read_webcam(status=lambda s: self.app.call_from_thread(self.query_one("#status", Static).update, s))
            self.app.call_from_thread(self.dismiss, got)
        except CoordinatorError as e:
            self.app.call_from_thread(self.query_one("#status", Static).update, Text(str(e), style="red"))


class ResultScreen(ModalScreen):
    """A checked transaction: broadcast it, then open it in the explorer."""
    DEFAULT_CSS = """
    ResultScreen { align: center middle; }
    ResultScreen > Vertical { width: 100; height: auto; border: thick $success; background: $surface; padding: 1; }
    """

    def __init__(self, pending: core.Pending, coordinator: core.Coordinator):
        super().__init__()
        self.p, self.c = pending, coordinator
        self.txid = None

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(Text("Signed and checked", style="bold green"))
            yield Static(f"{self.p.summary}\n\ntxid {self.p.txid}\n{len(self.p.signed_tx) // 2:,} bytes", id="info")
            with Horizontal():
                yield Button("Broadcast", id="broadcast", variant="success")
                yield Button("Open in explorer", id="open", disabled=True)
                yield Button("Close", id="close")

    @on(Button.Pressed, "#broadcast")
    def broadcast(self):
        try:
            self.txid = self.c.broadcast(self.p.id)
        except ERRORS as e:
            self.notify(str(e), severity="error")
            return
        self.query_one("#broadcast", Button).disabled = True
        self.query_one("#open", Button).disabled = False
        self.query_one("#info", Static).update(f"{self.p.summary}\n\nbroadcast: {self.txid}\n{self.c.tx_url(self.txid)}")
        self.app.refresh_all()

    @on(Button.Pressed, "#open")
    def open(self):
        webbrowser.open(self.c.tx_url(self.txid))

    @on(Button.Pressed, "#close")
    def close(self):
        self.dismiss(self.txid)


class InfoScreen(ModalScreen):
    DEFAULT_CSS = """
    InfoScreen { align: center middle; }
    InfoScreen > Vertical { width: auto; height: auto; border: thick $accent; background: $surface; padding: 0 1; }
    """
    BINDINGS = [("escape", "close", "Close"), ("c", "copy", "Copy")]

    def __init__(self, title: str, body: str, qr: str = None, copy: str = None):
        super().__init__()
        self.title_text, self.body, self.qr, self.copy_text = title, body, qr, copy

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Label(Text(self.title_text, style="bold"))
            if self.qr:
                yield Static(Text(core.qr_text(self.qr), no_wrap=True))
            yield Static(self.body)
            with Horizontal(classes="form"):
                if self.copy_text:
                    yield Button("Copy (c)", id="copy", variant="primary")
                yield Button("Close", id="close")

    def action_close(self):
        self.dismiss(None)

    @on(Button.Pressed, "#copy")
    def action_copy(self):
        if not self.copy_text:
            return
        copy_to_clipboard(self.app, self.copy_text)
        self.notify(f"copied {self.copy_text}")

    @on(Button.Pressed, "#close")
    def close(self):
        self.dismiss(None)


def copy_to_clipboard(app: App, text: str):
    """The TUI takes the mouse, so the terminal cannot select text in it. pbcopy on macOS; elsewhere the terminal's
    clipboard escape (OSC 52), which most terminals accept."""
    import shutil
    import subprocess
    if shutil.which("pbcopy"):
        subprocess.run(["pbcopy"], input=text.encode(), check=False)
    else:
        app.copy_to_clipboard(text)


# ================================================================ the app
class CoordinatorApp(App):
    TITLE = "PQSB coordinator"
    CSS = """
    TabPane { padding: 0 1; }
    DataTable { height: 1fr; min-height: 6; }
    .form { height: auto; }
    .form Input { width: 1fr; }
    .form Checkbox { width: auto; }
    .row { height: auto; }
    #wallet_info, #vault_info, #pending_info, #history_info { height: auto; padding: 0 0 1 0; }
    """
    BINDINGS = [Binding("r", "refresh", "Refresh"), Binding("m", "mine", "Mine a block (regtest)"),
                Binding("q", "quit", "Quit")]

    def __init__(self, coordinator: core.Coordinator):
        super().__init__()
        self.c = coordinator
        self.selected = set()            # coin control: (txid, vout)

    # ---- layout
    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent(initial="wallet"):
            with TabPane("Wallet", id="wallet"):
                yield Static(id="wallet_info")
                with Horizontal(classes="row"):
                    yield Button("Import xpub", id="import_xpub")
                    yield Button("Receive", id="receive")
                    yield Button("Select all", id="select_all")
                    yield Button("Clear selection", id="select_none")
                yield Label("Coins: Enter/click a row to select it for the next spend (coin control). None selected: automatic.")
                yield DataTable(id="utxos", cursor_type="row")
                with Horizontal(classes="form"):
                    yield Input(placeholder="pay to address", id="send_to")
                    yield Input(placeholder="sats", id="send_amount", type="integer")
                    yield Checkbox("max (selected coins)", id="send_max")
                    yield Input(value="2", placeholder="sat/vB", id="send_fee", type="number")
                    yield Button("Create PSBT", id="send", variant="primary")
            with TabPane("PQSB vaults", id="vaults"):
                yield Static(id="vault_info")
                with Horizontal(classes="row"):
                    yield Button("Import vault", id="import_vault")
                    yield Button("Address QR", id="vault_qr")
                yield DataTable(id="vault_table", cursor_type="row")
                yield Label("Fund the selected vault from the wallet (uses the wallet's coin control):")
                with Horizontal(classes="form"):
                    yield Input(placeholder="sats", id="fund_amount", type="integer")
                    yield Input(value="2", placeholder="sat/vB", id="fund_fee", type="number")
                    yield Button("Create funding PSBT", id="fund", variant="primary")
                yield Label("Spend the selected vault (once). Empty amount: send everything, no change.")
                with Horizontal(classes="form"):
                    yield Input(placeholder="pay to address", id="vspend_to")
                    yield Input(placeholder="sats", id="vspend_amount", type="integer")
                    yield Input(placeholder="change vault (e.g. 64/1)", id="vspend_change")
                    yield Input(value="2", placeholder="sat/vB", id="vspend_fee", type="number")
                    yield Button("Create vault spend", id="vspend", variant="primary")
            with TabPane("Pending", id="pending"):
                yield Static("PSBTs waiting for the SeedSigner.", id="pending_info")
                yield DataTable(id="pending_table", cursor_type="row")
                with Horizontal(classes="row"):
                    yield Button("Show QR", id="p_show")
                    yield Button("Read signed PSBT", id="p_read", variant="primary")
                    yield Button("Broadcast", id="p_broadcast")
                    yield Button("Discard", id="p_discard", variant="error")
            with TabPane("History", id="history"):
                yield Static(id="history_info")
                yield DataTable(id="history_table", cursor_type="row")
                with Horizontal(classes="row"):
                    yield Button("Open in explorer", id="h_open")
        yield Footer()

    def on_mount(self):
        self.query_one("#utxos", DataTable).add_columns("sel", "coin", "sats", "confs", "address")
        self.query_one("#vault_table", DataTable).add_columns("#", "vault", "level", "status", "sats", "address")
        self.query_one("#pending_table", DataTable).add_columns("id", "kind", "state", "summary")
        self.query_one("#history_table", DataTable).add_columns("txid", "what", "sats", "confs")
        self.refresh_all()

    # ---- refresh
    def refresh_all(self):
        try:
            h = self.c.backend.height() if self.c.backend else None
        except ERRORS:
            h = None
        self.sub_title = f"{self.c.network}" + (f", block {h}" if h is not None else ", node unreachable") + \
            (f"  explorer {self.c.explorer}" if self.c.explorer else "")
        for f in (self.refresh_wallet, self.refresh_vaults, self.refresh_pending, self.refresh_history):
            try:
                f()
            except ERRORS as e:
                self.notify(str(e), severity="error")

    def refresh_wallet(self):
        info = self.query_one("#wallet_info", Static)
        table = self.query_one("#utxos", DataTable)
        table.clear()
        w = self.c.state.data.get("wallet")
        if not w:
            info.update("No xpub yet. On the SeedSigner: Seeds > (seed) > Export Xpub > Single Sig > Native Segwit, then Import xpub here.")
            return
        bal = self.c.need_wallet().balance()
        utxos = self.c.wallet.utxos()
        present = {(u["txid"], u["vout"]) for u in utxos}
        self.selected &= present
        for u in utxos:
            key = (u["txid"], u["vout"])
            table.add_row(Text("[x]" if key in self.selected else "[ ]"), f"{u['txid'][:12]}…:{u['vout']}", f"{u['sats']:,}",
                          str(u["confs"]), u["address"], key=f"{u['txid']}:{u['vout']}")
        self.update_wallet_info(w, bal, utxos)

    def update_wallet_info(self, w=None, bal=None, utxos=None):
        w = w or self.c.state.data.get("wallet")
        bal = bal or self.c.wallet.balance()
        utxos = utxos if utxos is not None else self.c.wallet.utxos()
        sel = [u for u in utxos if (u["txid"], u["vout"]) in self.selected]
        text = Text.assemble(("Wallet ", "bold"), f"{w['receive'].split(']')[0]}]  ", ("balance ", "bold"),
                             f"{bal['trusted']:,} sats",
                             f"  (+{bal['untrusted_pending']:,} unconfirmed)" if bal["untrusted_pending"] else "",
                             "\n", ("coin control: ", "bold"),
                             f"{len(sel)} coin(s), {sum(u['sats'] for u in sel):,} sats selected" if sel else "automatic (no coin selected)")
        self.query_one("#wallet_info", Static).update(text)

    def refresh_vaults(self):
        self.c.refresh_vaults()
        table = self.query_one("#vault_table", DataTable)
        table.clear()
        for n, v in enumerate(self.c.state.vaults, 1):
            sats = f"{v['utxo'][2]:,}" if v.get("utxo") and v["status"] != "spent" else "-"
            status = v["status"] + (f" (change of {v['change_for']})" if v.get("change_for") and v["status"] == "new" else "")
            table.add_row(str(n), v["label"], str(v["level"]), status, sats, v["address"], key=v["label"])
        self.query_one("#vault_info", Static).update(
            f"{len(self.c.state.vaults)} vault(s). Each vault is spent once; change goes to a fresh vault. "
            "On the SeedSigner: Tools > PQSB vault.")

    def refresh_pending(self):
        table = self.query_one("#pending_table", DataTable)
        table.clear()
        for p in self.c.pending():
            table.add_row(p.id, p.kind, "signed, checked" if p.txid else "waiting for device", p.summary, key=p.id)

    def refresh_history(self):
        table = self.query_one("#history_table", DataTable)
        table.clear()
        rows = {}
        if self.c.state.data.get("wallet") and self.c.wallet:
            for t in self.c.wallet.transactions():
                rows[t["txid"]] = [t["txid"], "wallet", f"{t['sats']:+,}", str(t["confs"])]
        for h in self.c.state.data["history"]:
            r = rows.setdefault(h["txid"], [h["txid"], "", "", "?"])
            r[1] = ("PQSB " if h["kind"] == "vault" else "") + h["note"][:90]
        for r in sorted(rows.values(), key=lambda r: int(r[3]) if r[3].isdigit() else -1):
            table.add_row(*r, key=r[0])
        self.query_one("#history_info", Static).update(f"Explorer: {self.c.explorer or '(none)'}. Select a row, then Open in explorer.")

    # ---- helpers
    def selected_row_key(self, table_id) -> str:
        table = self.query_one(table_id, DataTable)
        if table.row_count == 0:
            raise CoordinatorError("nothing selected")
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value

    def value(self, wid) -> str:
        return self.query_one(wid, Input).value.strip()

    def fee(self, wid) -> float:
        v = self.value(wid)
        return float(v) if v else 2.0

    def guard(self, fn, *a):
        try:
            return fn(*a)
        except ERRORS as e:
            self.notify(str(e), severity="error", timeout=8)

    def show_pending(self, p: core.Pending):
        self.refresh_all()
        raw = base64.b64decode(p.psbt)
        self.push_screen(QRScreen(f"Scan with the SeedSigner: {p.kind} spend", "crypto-psbt", raw, p.summary,
                                  gif_name=f"pqsb-{p.id}"),
                         lambda r: self.read_signed(p.id) if r == "read" else None)

    def read_signed(self, pid=None):
        def got(s):
            if s is None:
                return
            p = self.guard(self.c.finalize, s, pid)
            if p:
                self.refresh_all()
                self.push_screen(ResultScreen(p, self.c), lambda _: self.refresh_all())
        self.push_screen(ReadScreen("Read the signed PSBT from the SeedSigner"), got)

    # ---- actions
    def action_refresh(self):
        self.refresh_all()
        self.notify("refreshed")

    def action_mine(self):
        h = self.guard(self.c.mine, 1)
        if h:
            self.notify(f"mined: block {h}")
            self.refresh_all()

    @on(DataTable.RowSelected, "#utxos")
    def toggle_coin(self, event: DataTable.RowSelected):
        txid, vout = event.row_key.value.split(":")
        key = (txid, int(vout))
        self.selected ^= {key}
        event.data_table.update_cell(event.row_key, event.data_table.ordered_columns[0].key, Text("[x]" if key in self.selected else "[ ]"))
        self.guard(self.update_wallet_info)

    @on(Button.Pressed, "#select_all")
    def select_all(self):
        if self.c.state.data.get("wallet"):
            self.selected = {(u["txid"], u["vout"]) for u in self.c.wallet.utxos()}
            self.refresh_wallet()

    @on(Button.Pressed, "#select_none")
    def select_none(self):
        self.selected = set()
        self.guard(self.refresh_wallet)

    @on(Button.Pressed, "#import_xpub")
    def import_xpub(self):
        def got(s):
            if s is None:
                return
            w = self.guard(self.c.import_xpub, s)
            if w:
                self.notify(f"imported {w['fingerprint']}: {w['receive'][:60]}…")
                self.refresh_all()
        self.push_screen(ReadScreen("Import the SeedSigner's xpub (Export Xpub QR)"), got)

    @on(Button.Pressed, "#receive")
    def receive(self):
        addr = self.guard(lambda: self.c.need_wallet().new_address())
        if addr:
            self.push_screen(InfoScreen("Receive", f"{addr}\n{self.c.address_url(addr)}", qr=addr, copy=addr))

    @on(Button.Pressed, "#send")
    def send(self):
        def go():
            to, amount, send_max = self.value("#send_to"), self.value("#send_amount"), self.query_one("#send_max", Checkbox).value
            if not to or (not amount and not send_max):
                raise CoordinatorError("give an address and an amount (or max)")
            coins = sorted(self.selected) or None
            return self.c.wallet_send([(to, int(amount or 0))], coins, self.fee("#send_fee"), send_max)
        p = self.guard(go)
        if p:
            self.selected = set()
            self.show_pending(p)

    @on(Button.Pressed, "#import_vault")
    def import_vault(self):
        def got(s):
            if s is None:
                return
            e = self.guard(self.c.import_vault, s)
            if e:
                self.notify(f"vault {e['label']}: {e['address']}")
                self.refresh_all()
        self.push_screen(ReadScreen("Import a PQSB vault (Tools > PQSB vault > Export)"), got)

    @on(Button.Pressed, "#vault_qr")
    def vault_qr(self):
        label = self.guard(self.selected_row_key, "#vault_table")
        if label:
            v = self.c.state.find(label)
            self.push_screen(InfoScreen(f"Vault {label}", f"{v['address']}\n{self.c.address_url(v['address'])}", qr=v["address"], copy=v["address"]))

    @on(Button.Pressed, "#fund")
    def fund(self):
        def go():
            label = self.selected_row_key("#vault_table")
            v = self.c.state.find(label)
            if v["status"] != "new" or v.get("utxo"):
                raise CoordinatorError(f"vault {label} is not fresh: pay each vault once")
            amount = self.value("#fund_amount")
            if not amount:
                raise CoordinatorError("give the amount")
            return self.c.wallet_send([(v["address"], int(amount))], sorted(self.selected) or None, self.fee("#fund_fee"))
        p = self.guard(go)
        if p:
            self.selected = set()
            self.show_pending(p)

    @on(Button.Pressed, "#vspend")
    def vspend(self):
        def go():
            label = self.selected_row_key("#vault_table")
            to, amount, change = self.value("#vspend_to"), self.value("#vspend_amount"), self.value("#vspend_change")
            if not to:
                raise CoordinatorError("give the address to pay")
            if amount:
                return self.c.vault_spend(label, [(to, int(amount))], change_ref=change or None, fee_rate=self.fee("#vspend_fee"))
            return self.c.vault_spend(label, [], fee_rate=self.fee("#vspend_fee"), send_all=to)
        p = self.guard(go)
        if p:
            self.show_pending(p)

    @on(Button.Pressed, "#p_show")
    def p_show(self):
        pid = self.guard(self.selected_row_key, "#pending_table")
        if pid:
            self.show_pending(next(p for p in self.c.pending() if p.id == pid))

    @on(Button.Pressed, "#p_read")
    def p_read(self):
        pid = self.guard(self.selected_row_key, "#pending_table")
        if pid:
            self.read_signed(pid)

    @on(Button.Pressed, "#p_broadcast")
    def p_broadcast(self):
        pid = self.guard(self.selected_row_key, "#pending_table")
        if pid:
            p = next(p for p in self.c.pending() if p.id == pid)
            if not p.txid:
                self.notify("read the signed PSBT first", severity="warning")
                return
            self.push_screen(ResultScreen(p, self.c), lambda _: self.refresh_all())

    @on(Button.Pressed, "#p_discard")
    def p_discard(self):
        pid = self.guard(self.selected_row_key, "#pending_table")
        if pid and self.guard(self.c.discard, pid) is None:
            self.refresh_all()

    @on(Button.Pressed, "#h_open")
    def h_open(self):
        txid = self.guard(self.selected_row_key, "#history_table")
        if txid:
            url = self.c.tx_url(txid)
            webbrowser.open(url)
            self.notify(url)


def build_coordinator(args) -> core.Coordinator:
    path = args.state or os.path.expanduser(f"~/.pqsb-coordinator/{args.network}.json")
    state = core.State(path, args.network)
    backend = core.make_backend(args.network, args.rpc_url, args.rpc_user, args.rpc_password, args.rpc_cookie, args.esplora)
    return core.Coordinator(state, backend, args.explorer)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--network", default="regtest", choices=sorted(V.NETWORK_CODES))
    p.add_argument("--state", help="the state file (default ~/.pqsb-coordinator/NETWORK.json)")
    p.add_argument("--rpc-url"), p.add_argument("--rpc-user"), p.add_argument("--rpc-password"), p.add_argument("--rpc-cookie")
    p.add_argument("--esplora", help="Esplora instead of a node (PQSB vaults only; the xpub wallet needs a node)")
    p.add_argument("--explorer", help="block explorer base URL (default: the regtest explorer, or mempool.space)")
    args = p.parse_args(argv)
    try:
        CoordinatorApp(build_coordinator(args)).run()
    except CoordinatorError as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
