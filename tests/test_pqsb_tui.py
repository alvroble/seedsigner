"""The coordinator's TUI, driven like a user, against a live regtest node, with the simulated SeedSigner.

Runs only with the regtest network of tools/pqsb_coordinator/regtest up and PQSB_REGTEST=1:

    tools/pqsb_coordinator/regtest/regtest.sh up
    PQSB_REGTEST=1 pytest tests/test_pqsb_tui.py

The whole flow: import the xpub; fund the wallet from the node's miner; send with coin control; import two PQSB vaults;
fund one from the wallet; spend it with change to the other; every transaction mined and found by the block explorer.
"""
import asyncio
import importlib
import os
import sys
import time
import urllib.request

import pytest

pytest.importorskip("textual")
if not os.environ.get("PQSB_REGTEST"):
    pytest.skip("set PQSB_REGTEST=1 with the regtest network up", allow_module_level=True)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "pqsb_coordinator"))
core = importlib.import_module("core")
tui = importlib.import_module("tui")
sim = importlib.import_module("sim_seedsigner")

from textual.widgets import Button, DataTable, Input, TabbedContent, TextArea  # noqa: E402

RPC = os.environ.get("PQSB_RPC", "http://127.0.0.1:18443")
EXPLORER = os.environ.get("PQSB_EXPLORER", "http://127.0.0.1:3002")


def explorer_has(txid):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{EXPLORER}/tx/{txid}", timeout=30) as r:
        return r.status == 200 and txid in r.read().decode()


@pytest.fixture
def coordinator(tmp_path):
    state = core.State(str(tmp_path / f"tui{os.getpid()}.json"), "regtest")
    backend = core.RPCBackend(RPC, "pqsb", "pqsb")
    return core.Coordinator(state, backend, EXPLORER)


def test_tui_full_flow(coordinator):
    asyncio.run(_flow(coordinator))


async def _flow(c: core.Coordinator):
    device = sim.SimulatedSeedSigner(network="regtest")
    app = tui.CoordinatorApp(c)
    async with app.run_test(size=(220, 70)) as pilot:
        async def press(button_id):
            app.screen.query_one(f"#{button_id}", Button).press()
            await pilot.pause()

        async def paste(lines):
            app.screen.query_one("#paste", TextArea).text = "\n".join(lines)
            await press("read")

        async def tab(name):
            app.query_one(TabbedContent).active = name
            await pilot.pause()

        async def sign_and_broadcast():
            """The QR screen is up: the device scans it, signs, the coordinator reads it back and broadcasts."""
            await pilot.pause(0.5)
            qr = app.screen
            shots = os.environ.get("PQSB_TUI_SHOTS")
            if shots:
                app.save_screenshot(os.path.join(shots, f"qr-{len(os.listdir(shots))}.svg"))
            assert isinstance(qr, tui.QRScreen), (app.screen_stack, [n.message for n in app._notifications])
            signed = device.sign(qr.parts * 2, log=lambda m: None)
            await press("read")
            assert isinstance(app.screen, tui.ReadScreen)
            await paste(signed)
            assert isinstance(app.screen, tui.ResultScreen), app.screen
            await press("broadcast")
            txid = app.screen.txid
            assert txid
            await press("close")
            app.action_mine()
            await pilot.pause()
            return txid

        # 1. import the xpub the SeedSigner exports (UR crypto-account)
        await press("import_xpub")
        await paste(device.export_xpub("ur"))
        assert c.state.data["wallet"]["fingerprint"] == "73c5da0a"

        # 2. fund the wallet from the node's miner: two coins
        for btc in ("0.3", "0.2"):
            c.backend.call("sendtoaddress", c.wallet.new_address(), btc, wallet="miner")
        app.action_mine()
        await pilot.pause()
        table = app.query_one("#utxos", DataTable)
        assert table.row_count >= 2

        # 3. coin control: select the 0.2 coin only and send part of it
        utxos = c.wallet.utxos()
        row = next(i for i, u in enumerate(utxos) if u["sats"] == 20_000_000)
        table.move_cursor(row=row)
        table.action_select_cursor()
        await pilot.pause()
        coin = (utxos[row]["txid"], utxos[row]["vout"])
        if os.environ.get("PQSB_TUI_SHOTS"):
            app.save_screenshot(os.path.join(os.environ["PQSB_TUI_SHOTS"], "wallet.svg"))
        assert app.selected == {coin}
        dest = c.backend.call("getnewaddress", wallet="miner")
        app.query_one("#send_to", Input).value = dest
        app.query_one("#send_amount", Input).value = "5000000"
        await press("send")
        assert c.pending(), [n.message for n in app._notifications]
        p = c.pending()[-1]
        from embit.psbt import PSBT
        assert [(i.txid.hex(), i.vout) for i in PSBT.from_string(p.psbt).inputs] == [coin]
        send_txid = await sign_and_broadcast()

        # 4. two PQSB vaults
        await tab("vaults")
        # vaults are derived from the seed: on a chain that ran this test before, take indexes no run used
        base = int(time.time() * 10) % 1_000_000 * 2
        v0, v1 = f"64/{base}", f"64/{base + 1}"
        for index in (base, base + 1):
            await press("import_vault")
            await paste(device.export_vault(64, index))
        vt = app.query_one("#vault_table", DataTable)
        assert vt.row_count == 2

        # 5. fund vault #0 from the wallet
        vt.move_cursor(row=0)
        app.query_one("#fund_amount", Input).value = "10000000"
        await press("fund")
        fund_txid = await sign_and_broadcast()
        assert c.state.find(v0)["utxo"][2] == 10_000_000

        # 6. spend vault #0: part to the wallet, change to vault #1
        vt.move_cursor(row=0)
        back = c.wallet.new_address()
        app.query_one("#vspend_to", Input).value = back
        app.query_one("#vspend_amount", Input).value = "4000000"
        app.query_one("#vspend_change", Input).value = v1
        await press("vspend")
        spend_txid = await sign_and_broadcast()
        assert c.state.find(v0)["status"] == "spent"
        assert c.state.find(v1)["utxo"][2] > 5_990_000

        # 7. a second spend of vault #0 is refused
        vt.move_cursor(row=0)
        await press("vspend")
        assert len([p for p in c.pending() if p.kind == "vault"]) == 0

        # 8. history and the explorer
        await tab("history")
        ht = app.query_one("#history_table", DataTable)
        keys = {r.value for r in ht.rows}
        assert {send_txid, fund_txid, spend_txid} <= keys
        for txid in (send_txid, fund_txid, spend_txid):
            assert c.backend.call("getrawtransaction", txid, True)["confirmations"] >= 1
            assert explorer_has(txid)
        if os.environ.get("PQSB_TUI_SHOTS"):
            app.save_screenshot(os.path.join(os.environ["PQSB_TUI_SHOTS"], "history.svg"))
            await tab("vaults")
            app.save_screenshot(os.path.join(os.environ["PQSB_TUI_SHOTS"], "vaults.svg"))
