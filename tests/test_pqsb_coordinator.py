"""The PQSB coordinator (tools/pqsb_coordinator) against the device code, through the same QR formats.

The whole round trip: the device exports a vault (UR bytes) -> the coordinator imports it and builds a PSBT (UR
crypto-psbt) -> SeedSigner's own QR decoder reads it -> the device signs -> the device's UR -> the coordinator
finalizes. With PQSB_VERIFIER set to the path of PQSB's verifier/target/release/qsb_verify, the transaction is also
checked by Bitcoin Core's consensus library.
"""
import importlib.util
import os
import subprocess

import pytest

# Must import test base before SeedSigner modules that touch hardware
import base  # noqa: F401
from embit import bip39
from embit.psbt import PSBT

from seedsigner.models.decode_qr import DecodeQR, DecodeQRStatus
from seedsigner.models.encode_qr import UrPsbtQrEncoder
from seedsigner.pqsb import vault as V
from seedsigner.pqsb.tx import parse_tx
from seedsigner.views.pqsb_views import UrBytesQrEncoder

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("pqsb_coordinator", os.path.join(HERE, "..", "tools", "pqsb_coordinator", "pqsb_coordinator.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

SEED = bip39.mnemonic_to_seed("abandon " * 11 + "about")
DEST = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"


def all_parts(encoder, limit=400):
    """Enough parts of a fountain encoder for any decoder."""
    return [encoder.next_part() for _ in range(min(limit, 3 * encoder.seq_len() + 5))]


def run(argv, state_path):
    C.main(["--network", "regtest", "--state", str(state_path), "--no-show"] + argv)


def test_round_trip(tmp_path, capsys):
    state = tmp_path / "state.json"
    v0, _ = V.device_vault(SEED, "regtest", 64, 0)
    v1, _ = V.device_vault(SEED, "regtest", 64, 1)

    # 1. the device exports two vaults; the coordinator reads the UR parts
    for v in (v0, v1):
        f = tmp_path / f"export{v.index}.txt"
        f.write_text("\n".join(all_parts(UrBytesQrEncoder(payload=v.to_payload()))))
        run(["import-vault", "--input", str(f)], state)
    out = capsys.readouterr().out
    assert v0.address in out and v1.address in out

    # 2. a spend of vault #0 with change to vault #1, its PSBT written and shown as a GIF
    amount = 200_000
    gif = tmp_path / "spend.gif"
    psbt_file = tmp_path / "spend.psbt"
    run(["--gif", str(gif), "spend", "64/0", "--utxo", f"{'ab' * 32}:1:{amount}", "--to", f"{DEST}:120000",
         "--change-vault", "64/1", "--fee-rate", "3", "--out", str(psbt_file)], state)
    assert gif.exists() and gif.stat().st_size > 1000
    psbt_b64 = psbt_file.read_text().strip()

    # a second, different spend of the same vault is refused
    with pytest.raises(SystemExit, match="spent once"):
        run(["spend", "64/0", "--utxo", f"{'ab' * 32}:1:{amount}", "--all", DEST], state)

    # 3. the device scans the coordinator's UR parts with SeedSigner's own decoder
    parts = C.ur_parts("crypto-psbt", PSBT.from_string(psbt_b64).serialize(), 120)
    decoder = DecodeQR()
    for p in parts * 2:
        if decoder.add_data(p) == DecodeQRStatus.COMPLETE:
            break
    assert decoder.is_complete
    psbt = decoder.get_psbt()
    assert V.is_pqsb_psbt(psbt)

    # 4. the device signs and shows the result as UR crypto-psbt
    summary, lock = V.parse_spend(psbt, SEED, "regtest")
    assert summary.change[0][0].index == 1 and summary.destinations == [(DEST, 120_000)]
    result = V.sign_spend(psbt, lock)
    returned = V.trim_signed(psbt)
    signed_file = tmp_path / "signed.txt"
    signed_file.write_text("\n".join(all_parts(UrPsbtQrEncoder(psbt=returned))))

    # 5. the coordinator reads it back and finalizes
    tx_file = tmp_path / "spend.hex"
    run(["finalize", "--input", str(signed_file), "--out", str(tx_file)], state)
    raw = bytes.fromhex(tx_file.read_text().strip())
    tx = parse_tx(raw)
    assert tx.txid() == result.txid
    assert sum(v for v, _ in tx.outputs) == amount - summary.fee
    st = C.State(str(state), "regtest")
    assert st.find("64/0")["spend_txid"] == result.txid
    assert st.find("64/1")["change_for"] == v0.label

    # 6. Bitcoin Core's consensus library, when built
    verifier = os.environ.get("PQSB_VERIFIER")
    if verifier:
        line = f"{v0.script_pubkey.hex()} {amount} {raw.hex()} 0\n"
        assert subprocess.run([verifier], input=line, capture_output=True, text=True).stdout.strip() == "1"
        tx.outputs[0] = (tx.outputs[0][0] + 1, tx.outputs[0][1])        # one satoshi more: refused
        line = f"{v0.script_pubkey.hex()} {amount} {tx.serialize().hex()} 0\n"
        assert subprocess.run([verifier], input=line, capture_output=True, text=True).stdout.strip() == "0"


def test_finalize_refuses_changed_outputs(tmp_path):
    state = tmp_path / "state.json"
    v0, lock = V.device_vault(SEED, "regtest", 64, 0)
    f = tmp_path / "export.txt"
    f.write_text("\n".join(all_parts(UrBytesQrEncoder(payload=v0.to_payload()))))
    run(["import-vault", "--input", str(f)], state)
    psbt_file = tmp_path / "spend.psbt"
    run(["spend", "1", "--utxo", f"{'cd' * 32}:0:100000", "--all", DEST, "--fee-rate", "2", "--out", str(psbt_file)], state)

    psbt = PSBT.from_string(psbt_file.read_text().strip())
    psbt.outputs[0].value -= 1000                                       # a device (or anyone) changing what is paid
    _, lock = V.parse_spend(psbt, SEED, "regtest")
    V.sign_spend(psbt, lock)
    signed = tmp_path / "signed.b64"
    signed.write_text(V.trim_signed(psbt).to_string())
    with pytest.raises(SystemExit, match="other outputs"):
        run(["finalize", "--input", str(signed)], state)
