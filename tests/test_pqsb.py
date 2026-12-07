"""PQSB (experimental): vault derivation, the PSBT fields, the signer, and the device flows.

Signing runs the real search at level 64, the real lengths of that level: about 57,000 tries, under a second here.
"""
import base64
from unittest.mock import patch

import pytest
from embit import bip39
from embit.psbt import PSBT
from embit.script import address_to_scriptpubkey

# Must import test base before the Controller
from base import FlowTest, FlowStep

from seedsigner.controller import Controller
from seedsigner.models.seed import Seed
from seedsigner.pqsb import model
from seedsigner.pqsb import vault as V
from seedsigner.pqsb.tx import parse_tx
from seedsigner.views import psbt_views, pqsb_views, scan_views, tools_views
from seedsigner.views.view import MainMenuView

MNEMONIC = "abandon " * 11 + "about"
SEED = bip39.mnemonic_to_seed(MNEMONIC)
OTHER_SEED = bip39.mnemonic_to_seed("zoo " * 11 + "wrong")
DEST = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
FUND_TXID = "11" * 32


def make_psbt(seed=SEED, network="main", level=64, index=0, change_index=1, amount=100_000, send=50_000):
    vault, _ = V.device_vault(seed, network, level, index)
    outputs = [(address_to_scriptpubkey(DEST).data, send)]
    change = None
    if change_index is not None:
        cvault, _ = V.device_vault(seed, network, level, change_index)
        fee = 2 * V.estimate_vsize(level, [outputs[0][0], cvault.script_pubkey])
        change = (cvault, amount - send - fee)
    psbt = V.build_spend_psbt(vault, FUND_TXID, 0, amount, outputs, change=change)
    return vault, PSBT.parse(psbt.serialize())


# ---------------------------------------------------------------- derivation and export
def test_derivation_is_deterministic_and_distinct():
    a, lock = V.device_vault(SEED, "main", 64, 0)
    b, _ = V.device_vault(SEED, "main", 64, 0)
    assert a == b
    assert V.device_vault(SEED, "main", 64, 1)[0].script != a.script
    assert V.device_vault(SEED, "main", 72, 0)[0].script != a.script
    assert V.device_vault(SEED, "test", 64, 0)[0].script != a.script
    assert V.device_vault(OTHER_SEED, "main", 64, 0)[0].script != a.script
    assert a.address.startswith("bc1q") and len(a.script) == 1985
    lock.check_setup()                                     # the scalars meet the key generation rules
    assert a.pubkey == lock.pub


def test_vault_export_roundtrip_and_refusals():
    vault, _ = V.device_vault(SEED, "regtest", 80, 7)
    assert V.Vault.from_payload(vault.to_payload()) == vault
    with pytest.raises(V.PQSBError):
        V.Vault.from_payload(b"not a vault")
    with pytest.raises(V.PQSBError):
        V.Vault.from_payload(vault.to_payload()[:-1])


def test_estimate_vsize_is_an_upper_bound():
    vault, psbt = make_psbt()
    summary, lock = V.parse_spend(psbt, SEED, "main")
    result = V.sign_spend(psbt, lock)
    assert summary.vsize - 1 <= result.vsize <= summary.vsize


# ---------------------------------------------------------------- the device's checks
def test_parse_spend_summary():
    vault, psbt = make_psbt()
    s, _ = V.parse_spend(psbt, SEED, "main")
    assert s.vault == vault
    assert s.destinations == [(DEST, 50_000)]
    assert len(s.change) == 1 and s.change[0][0].index == 1
    assert s.fee == 100_000 - 50_000 - s.change_amount > 0


@pytest.mark.parametrize("tamper,reason", [
    ("other_seed", "another seed"),
    ("network", "device is set to"),
    ("script", "witness script"),
    ("utxo", "not at this vault"),
    ("change", "does not match"),
    ("change_self", "being spent"),
    ("overspend", "more than the vault"),
])
def test_parse_spend_refusals(tamper, reason):
    from embit.script import Script
    vault, psbt = make_psbt()
    seed, network = SEED, "main"
    if tamper == "other_seed":
        seed = OTHER_SEED
    elif tamper == "network":
        network = "test"
    elif tamper == "script":
        psbt.inputs[0].witness_script = Script(V.device_vault(SEED, "main", 64, 5)[0].script)
    elif tamper == "utxo":
        psbt.inputs[0].witness_utxo.script_pubkey = Script(V.device_vault(SEED, "main", 64, 5)[0].script_pubkey)
    elif tamper == "change":
        psbt.outputs[1].script_pubkey = address_to_scriptpubkey(DEST)
    elif tamper == "change_self":
        psbt.outputs[1].unknown = {V.KEY_VAULT: vault.ref()}
    elif tamper == "overspend":
        psbt.outputs[0].value = 10**8
    with pytest.raises(V.PQSBError, match=reason):
        V.parse_spend(psbt, seed, network)


# ---------------------------------------------------------------- signing
def test_sign_and_finalize():
    vault, psbt = make_psbt()
    _, lock = V.parse_spend(psbt, SEED, "main")
    result = V.sign_spend(psbt, lock)
    assert result.arrangements == 120
    assert result.locktime >= 500_000_000 and result.sequence & 0x80000000

    # What the device returns: the trimmed PSBT, through a serialization
    returned = PSBT.parse(V.trim_signed(psbt).serialize())
    assert returned.inputs[0].witness_script is None and returned.inputs[0].non_witness_utxo is None
    raw, txid = V.finalize(returned, vault)
    assert txid == result.txid
    tx = parse_tx(raw)
    assert tx.locktime == result.locktime
    ok, why, _ = model.run(vault.script, tx.inputs[0].witness[:-1], tx, 0, 100_000, legacy=False)
    assert ok, why

    # The same spend paying one satoshi more is refused by the script
    tx.outputs[0] = (tx.outputs[0][0] + 1, tx.outputs[0][1])
    ok, _, _ = model.run(vault.script, tx.inputs[0].witness[:-1], tx, 0, 100_000, legacy=False)
    assert not ok


def test_signing_is_deterministic():
    """Signing the same PSBT twice must give the same spend: no extra openings are shown."""
    _, p1 = make_psbt()
    _, p2 = make_psbt()
    _, lock = V.parse_spend(p1, SEED, "main")
    r1, r2 = V.sign_spend(p1, lock), V.sign_spend(p2, lock)
    assert r1.txid == r2.txid
    assert p1.inputs[0].final_scriptwitness.serialize() == p2.inputs[0].final_scriptwitness.serialize()


def test_search_progress_and_cancel():
    _, psbt = make_psbt()
    _, lock = V.parse_spend(psbt, SEED, "main")
    with pytest.raises(V.SearchCancelled):
        V.sign_spend(psbt, lock, progress=lambda tries: False)


def test_finalize_refuses_unsigned_or_other_vault():
    vault, psbt = make_psbt()
    with pytest.raises(V.PQSBError, match="not signed"):
        V.finalize(psbt, vault)
    _, lock = V.parse_spend(psbt, SEED, "main")
    V.sign_spend(psbt, lock)
    with pytest.raises(V.PQSBError, match="witness script"):
        V.finalize(psbt, V.device_vault(SEED, "main", 64, 9)[0])


# ---------------------------------------------------------------- device flows
class TestPQSBFlows(FlowTest):

    def test_vault_export_flow(self):
        controller = Controller.get_instance()
        controller.storage.set_pending_seed(Seed(mnemonic=MNEMONIC.split()))
        controller.storage.finalize_pending_seed()

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.TOOLS),
            FlowStep(tools_views.ToolsMenuView, button_data_selection=tools_views.ToolsMenuView.PQSB_VAULT),
            FlowStep(pqsb_views.PQSBVaultSelectSeedView, screen_return_value=0),
            FlowStep(pqsb_views.PQSBVaultLevelView, screen_return_value=0),
            FlowStep(pqsb_views.PQSBVaultIndexView, button_data_selection=pqsb_views.PQSBVaultIndexView.NEXT),
            FlowStep(pqsb_views.PQSBVaultIndexView, screen_return_value=2),          # vault #7
            FlowStep(pqsb_views.PQSBVaultDetailsView, button_data_selection=pqsb_views.PQSBVaultDetailsView.EXPORT),
            FlowStep(pqsb_views.PQSBVaultQRView),
            FlowStep(pqsb_views.PQSBVaultDetailsView),
        ])

    def test_vault_export_encoder_decodes(self):
        """The export QR decodes, with SeedSigner's own decoder, back to the vault."""
        from seedsigner.models.decode_qr import DecodeQR, DecodeQRStatus
        vault, _ = V.device_vault(SEED, "main", 64, 3)
        encoder = pqsb_views.UrBytesQrEncoder(payload=vault.to_payload())
        decoder = DecodeQR()
        for _ in range(200):
            if decoder.add_data(encoder.next_part()) == DecodeQRStatus.COMPLETE:
                break
        assert decoder.is_complete
        from urtypes.bytes import Bytes
        assert V.Vault.from_payload(Bytes.from_cbor(decoder.decoder.result_message().cbor).data) == vault

    def test_vault_export_without_seed(self):
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.TOOLS),
            FlowStep(tools_views.ToolsMenuView, button_data_selection=tools_views.ToolsMenuView.PQSB_VAULT),
            FlowStep(pqsb_views.PQSBVaultSelectSeedView, screen_return_value=0),
            FlowStep(tools_views.ToolsMenuView),
        ])

    def test_sign_flow(self):
        controller = Controller.get_instance()
        controller.storage.set_pending_seed(Seed(mnemonic=MNEMONIC.split()))
        controller.storage.finalize_pending_seed()
        vault, psbt = make_psbt()

        def load_psbt_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(base64.b64encode(psbt.serialize()).decode())

        with patch("seedsigner.views.pqsb_views.PQSBProgressThread"):
            self.run_sequence([
                FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
                FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
                FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
                FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
                FlowStep(pqsb_views.PQSBOverviewView, button_data_selection=pqsb_views.PQSBOverviewView.REVIEW),
                FlowStep(pqsb_views.PQSBOutputView, button_data_selection=pqsb_views.PQSBOutputView.NEXT),
                FlowStep(pqsb_views.PQSBOutputView, button_data_selection=pqsb_views.PQSBOutputView.NEXT),
                FlowStep(pqsb_views.PQSBOverviewView, button_data_selection=pqsb_views.PQSBOverviewView.SIGN),
                FlowStep(pqsb_views.PQSBSignView, screen_return_value=0),
                FlowStep(psbt_views.PSBTSignedQRDisplayView),
            ])

        raw, txid = V.finalize(PSBT.parse(controller.psbt.serialize()), vault)
        assert len(raw) > 1000

    def test_sign_flow_wrong_seed(self):
        controller = Controller.get_instance()
        controller.storage.set_pending_seed(Seed(mnemonic=("zoo " * 11 + "wrong").split()))
        controller.storage.finalize_pending_seed()
        _, psbt = make_psbt()

        def load_psbt_into_decoder(view: scan_views.ScanView):
            view.decoder.add_data(base64.b64encode(psbt.serialize()).decode())

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=load_psbt_into_decoder),
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
            FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
            FlowStep(pqsb_views.PQSBOverviewView, is_redirect=True),
            FlowStep(pqsb_views.PQSBErrorView),
            FlowStep(MainMenuView),
        ])
