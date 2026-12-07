#!/usr/bin/env python3
"""A simulated SeedSigner for testing the coordinator without the device. TEST SEEDS ONLY.

It runs SeedSigner's own code, not a copy: the QR encoders and decoder (models/encode_qr.py, decode_qr.py), the PSBT
checks and signing of PSBTParser for ordinary PSBTs, and the PQSB signer (pqsb/vault.py) for vault spends. Input and
output are the QR payloads the device would scan and show, as text: one UR part a line.

    sim_seedsigner.py --network regtest xpub                    # what Seeds > Export Xpub shows (UR crypto-account)
    sim_seedsigner.py --network regtest xpub --format text      # the static "[fp/84h/1h/0h]vpub..." form
    sim_seedsigner.py --network regtest vault --level 64 --index 0
    sim_seedsigner.py --network regtest sign < psbt.txt > signed.txt

The default mnemonic is BIP 39's "abandon ... about" test vector: never use it on mainnet.
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))

from seedsigner.models.decode_qr import DecodeQR, DecodeQRStatus                               # noqa: E402
from seedsigner.models.encode_qr import (StaticXpubQrEncoder, UrBytesQrEncoder,                # noqa: E402
                                         UrPsbtQrEncoder, UrXpubQrEncoder)
from seedsigner.models.psbt_parser import PSBTParser                                          # noqa: E402
from seedsigner.models.seed import Seed                                                       # noqa: E402
from seedsigner.models.settings_definition import SettingsConstants                          # noqa: E402
from seedsigner.pqsb import vault as V                                                        # noqa: E402

TEST_MNEMONIC = "abandon " * 11 + "about"
NETWORKS = {"main": SettingsConstants.MAINNET, "test": SettingsConstants.TESTNET, "regtest": SettingsConstants.REGTEST}


class SimulatedSeedSigner:
    def __init__(self, mnemonic: str = TEST_MNEMONIC, network: str = "regtest", passphrase: str = ""):
        self.seed = Seed(mnemonic=mnemonic.split(), passphrase=passphrase)
        self.network = network
        self.ss_network = NETWORKS[network]

    @staticmethod
    def _parts(encoder, limit=500):
        n = encoder.seq_len() if hasattr(encoder, "seq_len") else 1
        if n == 1:
            return [encoder.next_part()]
        return [encoder.next_part() for _ in range(min(limit, 3 * n + 5))]

    def export_xpub(self, fmt: str = "ur", account: int = 0):
        coin = "0" if self.network == "main" else "1"
        derivation = f"m/84h/{coin}h/{account}h"
        if fmt == "text":
            return [StaticXpubQrEncoder(seed=self.seed, derivation=derivation, network=self.ss_network,
                                        sig_type=SettingsConstants.SINGLE_SIG).next_part()]
        return self._parts(UrXpubQrEncoder(seed=self.seed, derivation=derivation, network=self.ss_network,
                                           sig_type=SettingsConstants.SINGLE_SIG, qr_density=SettingsConstants.DENSITY__HIGH))

    def export_vault(self, level: int, index: int):
        vault, _ = V.device_vault(self.seed.seed_bytes, self.network, level, index)
        return self._parts(UrBytesQrEncoder(payload=vault.to_payload(), qr_density=SettingsConstants.DENSITY__HIGH))

    def scan_psbt(self, parts):
        decoder = DecodeQR()
        for p in parts:
            p = p.strip()
            if p and decoder.add_data(p) == DecodeQRStatus.COMPLETE:
                break
        if not decoder.is_complete or not decoder.is_psbt:
            raise ValueError("no complete PSBT in that input")
        return decoder.get_psbt()

    def sign(self, parts, log=print):
        """Signs as the device does and returns the QR parts it would show."""
        psbt = self.scan_psbt(parts)
        if V.is_pqsb_psbt(psbt):
            embit_net = SettingsConstants.map_network_to_embit(self.ss_network)
            summary, lock = V.parse_spend(psbt, self.seed.seed_bytes, embit_net)
            log(f"PQSB vault #{summary.vault.index} L{summary.vault.level}: send {summary.spend_amount:,}, "
                f"change {summary.change_amount:,}, fee {summary.fee:,}; ~{summary.expected_tries:,.0f} tries expected")
            result = V.sign_spend(psbt, lock)
            log(f"found in {result.tries:,} tries, {result.seconds:.1f} s; txid {result.txid}")
            signed = V.trim_signed(psbt)
        else:
            parser = PSBTParser(psbt, seed=self.seed, network=self.ss_network)
            log(f"spend {parser.spend_amount:,}, change {parser.change_amount:,}, fee {parser.fee_amount:,}")
            before = PSBTParser.sig_count(psbt)
            psbt.sign_with(parser.root)
            signed = PSBTParser.trim(psbt)
            if PSBTParser.sig_count(signed) == before:
                raise ValueError("signing added no signature: is this the right seed?")
        return self._parts(UrPsbtQrEncoder(psbt=signed, qr_density=SettingsConstants.DENSITY__HIGH))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--network", default="regtest", choices=sorted(NETWORKS))
    p.add_argument("--mnemonic", default=os.environ.get("SIM_MNEMONIC", TEST_MNEMONIC))
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("xpub")
    s.add_argument("--format", default="ur", choices=["ur", "text"])
    s = sub.add_parser("vault")
    s.add_argument("--level", type=int, default=64)
    s.add_argument("--index", type=int, default=0)
    sub.add_parser("sign", help="reads the PSBT's QR parts on stdin")
    args = p.parse_args()
    if args.network == "main" and args.mnemonic.strip() == TEST_MNEMONIC.strip():
        sys.exit("refusing the public test mnemonic on mainnet")
    dev = SimulatedSeedSigner(args.mnemonic, args.network)
    if args.cmd == "xpub":
        out = dev.export_xpub(args.format)
    elif args.cmd == "vault":
        out = dev.export_vault(args.level, args.index)
    else:
        out = dev.sign(sys.stdin.read().split(), log=lambda m: print(m, file=sys.stderr))
    print("\n".join(out))


if __name__ == "__main__":
    main()
