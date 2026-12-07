#!/usr/bin/env python3
"""The PQSB coordinator's command line. EXPERIMENTAL: regtest first, small amounts only. tui.py is the same with menus.

    C="python3 tools/pqsb_coordinator/pqsb_coordinator.py --network regtest --rpc-user pqsb --rpc-password pqsb"
    $C import-xpub                      # the SeedSigner's Export Xpub QR (paste UR parts, or --webcam)
    $C coins                            # the wallet's coins, for coin control
    $C send --to ADDR:SATS [--coin TXID:VOUT ...] [--max]
    $C import-vault                     # Tools > PQSB vault > Export
    $C vaults --refresh
    $C spend 64/0 --to ADDR:SATS --change-vault 64/1      # a PQSB vault spend
    $C read                             # the signed PSBT from the SeedSigner: checked, not yet broadcast
    $C broadcast PENDING_ID             # (or a vault: 64/0)
    $C mine                             # regtest: one block

See tools/pqsb_coordinator/README.md.
"""
import argparse
import base64
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import core                                                       # noqa: E402
from core import (CoordinatorError, State, decode_text, read_file, read_webcam, ur_parts,  # noqa: E402,F401
                  write_gif)
from seedsigner.pqsb import vault as V                            # noqa: E402


# ================================================================ terminal QR in and out
def show_terminal(parts, ms=400):
    """Loops the QR parts in the terminal until Ctrl-C."""
    try:
        i = 0
        while True:
            sys.stdout.write("\x1b[2J\x1b[H" + core.qr_text(parts[i % len(parts)]) +
                             f"part {i % len(parts) + 1}/{len(parts)}   Ctrl-C when the device has it\n")
            sys.stdout.flush()
            if len(parts) == 1:
                input()
                return
            time.sleep(ms / 1000)
            i += 1
    except (KeyboardInterrupt, EOFError):
        print()


def present(kind, payload, args, name):
    parts = ur_parts(kind, payload, args.fragment)
    if args.gif:
        path = args.gif if args.gif.endswith(".gif") else os.path.join(args.gif, name + ".gif")
        write_gif(parts, path)
        print(f"QR written to {path} ({len(parts)} frames): open it full screen and scan it with the SeedSigner.")
    if not args.no_show:
        show_terminal(parts)


def read_input(args) -> core.Scanned:
    if getattr(args, "webcam", False):
        return read_webcam()
    src = getattr(args, "input", None)
    if src and src != "-" and os.path.exists(src):
        return read_file(src)
    if src and src != "-":
        return decode_text([src])
    print("Paste what the device shows (UR parts one per line, an xpub, base64 or hex), then an empty line:")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if not line.strip():
            if lines:
                break
            continue
        lines.append(line)
        if line.lower().startswith("ur:"):
            try:
                return decode_text(lines)
            except CoordinatorError:
                continue
    return decode_text(lines)


def parse_outputs(specs):
    outs = []
    for spec in specs or []:
        addr, _, amount = spec.rpartition(":")
        if not addr or not amount.isdigit():
            raise CoordinatorError(f"--to takes ADDRESS:SATS, not {spec!r}")
        outs.append((addr, int(amount)))
    return outs


def show_pending(c, p, args):
    print(p.summary)
    print(f"pending {p.id}: scan it with the SeedSigner, then run `read`")
    if getattr(args, "out", None):
        with open(args.out, "w") as f:
            f.write(p.psbt + "\n")
        print(f"PSBT written to {args.out}")
    present("crypto-psbt", base64.b64decode(p.psbt), args, f"pqsb-{p.id}")


# ================================================================ commands
def run(args, c: core.Coordinator):
    st = c.state
    if args.cmd == "import-xpub":
        w = c.import_xpub(read_input(args))
        print(f"wallet {w['fingerprint']}: {w['receive']}")
    elif args.cmd == "receive":
        addr = c.need_wallet().new_address()
        print(addr)
        if sys.stdout.isatty():
            print(core.qr_text(addr))
    elif args.cmd == "coins":
        w = c.need_wallet()
        bal = w.balance()
        print(f"balance {bal['trusted']:,} sats (+{bal['untrusted_pending']:,} unconfirmed)")
        for u in w.utxos():
            print(f"  {u['txid']}:{u['vout']}  {u['sats']:>14,}  {u['confs']:>5} conf  {u['address']}")
    elif args.cmd == "send":
        coins = [(t, int(v)) for t, v in (x.rsplit(":", 1) for x in args.coin)] if args.coin else None
        p = c.wallet_send(parse_outputs(args.to), coins, args.fee_rate or 2.0, send_max=args.max)
        show_pending(c, p, args)
    elif args.cmd == "import-vault":
        e = c.import_vault(read_input(args))
        print(f"vault {e['label']} (level {e['level']}): {e['address']}")
    elif args.cmd == "vaults":
        if args.refresh:
            c.refresh_vaults()
        if not st.vaults:
            print("No vaults yet. Export one from the SeedSigner (Tools > PQSB vault) and run import-vault.")
        for n, v in enumerate(st.vaults, 1):
            bal = f"{v['utxo'][2]:,} sats" if v.get("utxo") else "-"
            extra = f" change of {v['change_for']}" if v.get("change_for") else ""
            print(f"{n:3}  {v['label']:<20} L{v['level']:<3} {v['status']:<9} {bal:>16}  {v['address']}{extra}")
    elif args.cmd == "spend":
        utxo = None
        if args.utxo:
            t, vout, sats = args.utxo.split(":")
            utxo = (t, int(vout), int(sats))
        p = c.vault_spend(args.vault, parse_outputs(args.to), change_ref=args.change_vault,
                          fee_rate=args.fee_rate or 2.0, send_all=args.send_all, utxo=utxo)
        show_pending(c, p, args)
    elif args.cmd == "pending":
        for p in c.pending():
            print(f"{p.id:<18} {p.kind:<7} {'signed ' + p.txid if p.txid else 'waiting for the device'}\n    {p.summary}")
    elif args.cmd == "show":
        p = next((p for p in c.pending() if p.id == args.ref or p.vault and p.vault.endswith(args.ref)), None)
        if not p:
            raise CoordinatorError(f"no pending PSBT {args.ref}")
        show_pending(c, p, args)
    elif args.cmd in ("read", "finalize"):
        p = c.finalize(read_input(args))
        print(f"Checked: txid {p.txid}, {len(p.signed_tx) // 2:,} bytes. `broadcast {p.id}` sends it.")
        if args.out:
            with open(args.out, "w") as f:
                f.write(p.signed_tx + "\n")
            print(f"transaction written to {args.out}")
    elif args.cmd == "broadcast":
        pid = args.ref
        if not any(p.id == pid for p in c.pending()):
            p = next((p for p in c.pending() if p.vault and (p.vault == args.ref or p.vault.endswith("/" + args.ref))), None)
            if not p:
                raise CoordinatorError(f"no pending PSBT {args.ref}")
            pid = p.id
        txid = c.broadcast(pid)
        print(f"broadcast {txid}\n{c.tx_url(txid)}")
    elif args.cmd == "history":
        for h in st.data["history"]:
            print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(h['time']))}  {h['kind']:<7} {c.tx_url(h['txid'])}\n    {h['note']}")
    elif args.cmd == "mine":
        print(f"block {c.mine(args.n)}")


def build_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--network", default="regtest", choices=sorted(V.NETWORK_CODES))
    p.add_argument("--state", help="the state file (default ~/.pqsb-coordinator/NETWORK.json)")
    p.add_argument("--rpc-url"), p.add_argument("--rpc-user"), p.add_argument("--rpc-password")
    p.add_argument("--rpc-cookie", help="Bitcoin Core's .cookie (default: ~/.bitcoin/<network>/.cookie)")
    p.add_argument("--esplora", help="an Esplora base URL instead of a node (PQSB vaults only)")
    p.add_argument("--explorer", help="block explorer base URL for links")
    p.add_argument("--gif", help="also write QRs as animated GIFs (a file, or a folder)")
    p.add_argument("--no-show", action="store_true", help="do not loop QRs in the terminal")
    p.add_argument("--fragment", type=int, default=120, help="UR fragment size: smaller is easier to scan")
    sub = p.add_subparsers(dest="cmd", required=True)

    def reader(s):
        s.add_argument("--input", help="UR text, an xpub, base64/hex, or a file (default: paste)")
        s.add_argument("--webcam", action="store_true")

    reader(sub.add_parser("import-xpub", help="import the SeedSigner's xpub as a watch-only wallet in your node"))
    sub.add_parser("receive", help="a new receive address")
    sub.add_parser("coins", help="the wallet's balance and coins")
    s = sub.add_parser("send", help="a wallet spend, with coin control")
    s.add_argument("--to", action="append", required=True, help="ADDRESS:SATS (with --max: ADDRESS:0)")
    s.add_argument("--coin", action="append", help="TXID:VOUT to spend (repeat); default: automatic")
    s.add_argument("--max", action="store_true", help="send everything the chosen coins hold, less the fee")
    s.add_argument("--fee-rate", type=float)
    s.add_argument("--out")
    reader(sub.add_parser("import-vault", help="read a vault the SeedSigner exported"))
    s = sub.add_parser("vaults", help="list the PQSB vaults")
    s.add_argument("--refresh", action="store_true", help="look up their coins")
    s = sub.add_parser("spend", help="spend a PQSB vault (once)")
    s.add_argument("vault")
    s.add_argument("--to", action="append", help="ADDRESS:SATS, repeatable")
    s.add_argument("--all", dest="send_all", metavar="ADDRESS", help="send everything to ADDRESS")
    s.add_argument("--change-vault", help="a fresh vault for the change")
    s.add_argument("--fee-rate", type=float)
    s.add_argument("--utxo", help="TXID:VOUT:SATS instead of looking it up")
    s.add_argument("--out", help="also write the PSBT (base64) here")
    sub.add_parser("pending", help="PSBTs waiting for the device")
    s = sub.add_parser("show", help="show a pending PSBT's QR again (by id or vault)")
    s.add_argument("ref"), s.add_argument("--out")
    for name in ("read", "finalize"):
        s = sub.add_parser(name, help="read the signed PSBT back and check it")
        reader(s)
        s.add_argument("--out", help="write the raw transaction here")
    s = sub.add_parser("broadcast", help="broadcast a checked spend (pending id, or vault)")
    s.add_argument("ref")
    sub.add_parser("history", help="what was broadcast, with explorer links")
    s = sub.add_parser("mine", help="regtest: mine blocks")
    s.add_argument("n", type=int, nargs="?", default=1)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    path = args.state or os.path.expanduser(f"~/.pqsb-coordinator/{args.network}.json")
    try:
        state = State(path, args.network)
        backend = core.make_backend(args.network, args.rpc_url, args.rpc_user, args.rpc_password, args.rpc_cookie,
                                    args.esplora)
        c = core.Coordinator(state, backend, args.explorer)
        run(args, c)
    except (CoordinatorError, V.PQSBError) as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
